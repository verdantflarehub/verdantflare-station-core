package gateway

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
)

func TestSelfMCPCredentialHTTP(t *testing.T) {
	ctx := context.Background()
	pool := testdb.New(t)
	station := uuid.Must(uuid.NewV7()).String()
	if err := migrations.Apply(ctx, pool, station); err != nil {
		t.Fatal(err)
	}
	svc, err := identity.New(pool, station, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.SetMCPCredentialEncryptionKey([]byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	password := secret()
	admin, err := svc.Bootstrap(ctx, "bootstrap", identity.BootstrapRequest{Username: "owner", Password: password, OrganizationName: "Test"})
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.Must(uuid.NewV7()).String()
	if _, err = pool.Exec(ctx, `INSERT INTO station.users(user_id,username,password_hash) SELECT $1,'member-http',password_hash FROM station.users WHERE user_id=$2`, id, admin.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO station.memberships(user_id,organization_id,role) VALUES($1,$2,'member')`, id, admin.OrganizationID); err != nil {
		t.Fatal(err)
	}
	member, err := svc.Login(ctx, "login", identity.LoginRequest{Username: "member-http", Password: password})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Identity: svc, Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))}
	key := uuid.NewString()
	call := func(method, path, token, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", key)
		r.Header.Set("If-Match", `"1"`)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	body := `{"label":"WorkBuddy","client_id":"workbuddy","ttl_days":30}`
	w := call("POST", selfMCPCredentialsPath, member.AccessToken, body)
	if w.Code != 201 {
		t.Fatal("member issuance failed", w.Code)
	}
	var created identity.MCPCredentialCreation
	if json.Unmarshal(w.Body.Bytes(), &created) != nil || created.Secret == "" {
		t.Fatal("missing one-time response")
	}
	if w := call("POST", selfMCPCredentialsPath, member.AccessToken, body); w.Code != 200 || strings.Contains(w.Body.String(), created.Secret) {
		t.Fatal("retry response leaked secret or failed", w.Code)
	}
	if w := call("GET", selfMCPCredentialsPath, member.AccessToken, ""); w.Code != 200 || strings.Contains(w.Body.String(), created.Secret) {
		t.Fatal("metadata list failed", w.Code)
	}
	if w := call("GET", "/identity/business-me", created.Secret, ""); w.Code != 200 {
		t.Fatal("business credential resolution failed", w.Code)
	}
	for _, path := range []string{"/identity/me", "/catalog/apps", "/api/v1/resources/gpu", "/api/v1/proxies"} {
		if w := call("GET", path, created.Secret, ""); w.Code != 403 {
			t.Fatal("business credential reached management", path, w.Code)
		}
	}
	if w := call("POST", selfMCPCredentialsPath, created.Secret, body); w.Code != 403 {
		t.Fatal("recursive issuance accepted", w.Code)
	}
	if w := call("POST", selfMCPCredentialsPath, member.AccessToken, `{"label":"x","label":"y","client_id":"workbuddy","ttl_days":30}`); w.Code != 400 {
		t.Fatal("duplicate key accepted", w.Code)
	}
	if w := call("POST", selfMCPCredentialsPath+"/"+created.Credential.ID+"/revoke", member.AccessToken, "{}"); w.Code != 200 {
		t.Fatal("revoke failed", w.Code)
	}
	if w := call("GET", "/identity/business-me", created.Secret, ""); w.Code != 401 {
		t.Fatal("revoked credential accepted", w.Code)
	}
}
