package main

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/verdantflarehub/verdantflare-station-core/internal/serviceidentity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOperatorFileBoundary(t *testing.T) {
	calls := 0
	env := func(key string) string {
		if key == "STATION_DATABASE_URL" {
			calls++
		}
		return "invalid"
	}
	for _, args := range [][]string{nil, {"relative.json"}, {t.TempDir()}, {"/missing/identity-operation.json"}, {"one", "two"}} {
		if err := run(t.Context(), args, env); err == nil {
			t.Fatal("invalid file accepted")
		}
	}
	p := filepath.Join(t.TempDir(), "operation.json")
	for _, raw := range []string{`{"secret":"DO_NOT_LOG"}`, strings.Repeat("a", (16<<10)+1)} {
		if err := os.WriteFile(p, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if err := run(t.Context(), []string{p}, env); err == nil {
			t.Fatal("invalid operation accepted")
		}
	}
	if calls != 0 {
		t.Fatal("invalid operation consulted database configuration")
	}
}

// Uses a disposable database and a production CLI executable, never a live
// registry or a real user. The service credential is synthetic test material.
func TestOperatorExecutableEnrollmentAndRevocation(t *testing.T) {
	ctx := t.Context()
	pool := testdb.New(t)
	station := uuid.Must(uuid.NewV7()).String()
	if err := migrations.Apply(ctx, pool, station); err != nil {
		t.Fatal(err)
	}
	binary := os.Getenv("IDENTITY_ADMIN_TEST_BINARY")
	if binary == "" {
		t.Fatal("production operator binary required")
	}
	route := "/internal/identity/desktop-oauth/v1/register"
	receiver := "core"
	secret := serviceidentity.SecretPrefix + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{42}, 32))
	digest, err := serviceidentity.DigestSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	input := map[string]any{"schema_version": 1, "receiver": receiver, "station_id": station, "action": "enroll", "key_id": "fixture-cli-key", "token_sha256": hex.EncodeToString(digest[:]), "not_before": time.Now().UTC().Add(-time.Minute), "expires_at": time.Now().UTC().Add(time.Hour), "routes": []any{map[string]any{"method": "POST", "path": route}}}
	p := filepath.Join(t.TempDir(), "operation.json")
	execute := func(wantSuccess bool) {
		t.Helper()
		raw, _ := json.Marshal(input)
		if err := os.WriteFile(p, raw, 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(ctx, binary, p)
		cmd.Env = append(os.Environ(), "STATION_ID="+station, "STATION_DATABASE_URL="+operatorTestDatabaseURL(pool))
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		if wantSuccess {
			if err != nil || stdout.String() != "identity_service_operation_complete\n" || stderr.Len() != 0 {
				t.Fatal("operator executable did not complete")
			}
		} else if err == nil || stdout.Len() != 0 || stderr.String() != "identity service operation failed\n" {
			t.Fatal("operator failure changed safe output")
		}
	}
	execute(true)
	registry, err := serviceidentity.New(pool, station, receiver)
	if err != nil {
		t.Fatal(err)
	}
	auth := func(path string) error {
		r := httptest.NewRequest("POST", "https://receiver.example.invalid"+path, nil)
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
		r.Header.Set("Authorization", "Bearer "+secret)
		r.Header.Set("X-Service-Key-Id", "fixture-cli-key")
		_, err := registry.Authenticate(ctx, r)
		return err
	}
	if auth(route) != nil {
		t.Fatal("CLI registration did not authorize original service route")
	}
	if !errors.Is(auth("/identity/admin/external-mappings/v1"), serviceidentity.ErrDenied) {
		t.Fatal("CLI expanded route scope")
	}
	execute(false)
	input = map[string]any{"schema_version": 1, "receiver": receiver, "station_id": station, "action": "revoke", "key_id": "fixture-cli-key"}
	execute(true)
	if !errors.Is(auth(route), serviceidentity.ErrDenied) {
		t.Fatal("CLI revocation did not reject subsequent call")
	}
	execute(true)
}

func operatorTestDatabaseURL(pool *pgxpool.Pool) string {
	cfg := pool.Config()
	u, err := url.Parse(cfg.ConnString())
	if err == nil && (u.Scheme == "postgres" || u.Scheme == "postgresql") {
		u.Path = "/" + cfg.ConnConfig.Database
		u.RawPath = ""
		q := u.Query()
		q.Del("database")
		q.Del("dbname")
		u.RawQuery = q.Encode()
		return u.String()
	}
	return cfg.ConnString() + " dbname=" + cfg.ConnConfig.Database
}
