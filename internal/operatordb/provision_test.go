package operatordb

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

type recordingDB struct {
	stmts []string
}

func (r *recordingDB) Exec(_ context.Context, sql string, _ ...any) (pgconn.CommandTag, error) {
	r.stmts = append(r.stmts, sql)
	return pgconn.CommandTag{}, nil
}

type recordingSecrets struct {
	upserted map[string]map[string]string
	deleted  []string
	failOnce bool
}

func (s *recordingSecrets) UpsertSecret(_ context.Context, ns, name string, data map[string]string) error {
	if s.failOnce {
		s.failOnce = false
		return errors.New("k8s api transient error")
	}
	if s.upserted == nil {
		s.upserted = map[string]map[string]string{}
	}
	s.upserted[ns+"/"+name] = data
	return nil
}

func (s *recordingSecrets) DeleteSecret(_ context.Context, ns, name string) error {
	s.deleted = append(s.deleted, ns+"/"+name)
	return nil
}

func TestSchemaAndRoleNameValidation(t *testing.T) {
	got, err := SchemaAndRoleName("image-sr")
	if err != nil || got != "app_image_sr" {
		t.Fatalf("expected app_image_sr, got %q %v", got, err)
	}
	if len(got) > MaxPGIdentifierBytes {
		t.Fatalf("identifier exceeded 63 bytes: %d", len(got))
	}
	// Reject underscores (collision source), uppercase, SQL injection, and >59 chars (>63 total).
	for _, bad := range []string{"", "image_sr", "Image-SR", "app;drop", strings.Repeat("a", 60)} {
		if _, err := SchemaAndRoleName(bad); !errors.Is(err, ErrInvalidAppID) {
			t.Fatalf("expected ErrInvalidAppID for %q, got %v", bad, err)
		}
	}
}

func TestProvisionRetryAndD3RevokeAndPurge(t *testing.T) {
	db := &recordingDB{}
	sec := &recordingSecrets{failOnce: true}
	cfg := ConnConfig{Host: "station-db.verdantflare-station.svc", Port: "5432", Database: "station"}

	// First attempt fails at Secret write -> retry succeeds idempotently without dropping schema.
	if _, err := Provision(context.Background(), db, sec, cfg, "verdantflare-app", "image-sr"); err == nil {
		t.Fatal("expected first Secret write failure")
	}
	res, err := Provision(context.Background(), db, sec, cfg, "verdantflare-app", "image-sr")
	if err != nil {
		t.Fatalf("retry provision failed: %v", err)
	}
	if res.Schema != "app_image_sr" || res.Role != "app_image_sr" || res.SecretName != "image-sr-db-secret" {
		t.Fatalf("unexpected provision result: %+v", res)
	}
	data := sec.upserted["verdantflare-app/image-sr-db-secret"]
	if data["PGUSER"] != "app_image_sr" || data["PGSCHEMA"] != "app_image_sr" || len(data["PGPASSWORD"]) < 43 {
		t.Fatalf("invalid secret payload: user=%s schema=%s passLen=%d", data["PGUSER"], data["PGSCHEMA"], len(data["PGPASSWORD"]))
	}
	joined := strings.Join(db.stmts, "\n")
	for _, want := range []string{"scram-sha-256", "CONNECTION LIMIT 5", "REVOKE ALL ON SCHEMA public", "REVOKE ALL ON SCHEMA station", "search_path = \"app_image_sr\", pg_catalog"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing expected SQL clause %q", want)
		}
	}

	// Default remove (purgeData=false): NOLOGIN + terminate sessions + delete Secret, NO DROP SCHEMA.
	db.stmts = nil
	if err := Revoke(context.Background(), db, sec, "verdantflare-app", "image-sr", false); err != nil {
		t.Fatalf("default revoke failed: %v", err)
	}
	defaultSQL := strings.Join(db.stmts, "\n")
	if !strings.Contains(defaultSQL, "NOLOGIN") || !strings.Contains(defaultSQL, "pg_terminate_backend") {
		t.Fatalf("default revoke missing NOLOGIN or terminate: %s", defaultSQL)
	}
	if strings.Contains(defaultSQL, "DROP SCHEMA") || strings.Contains(defaultSQL, "DROP ROLE") {
		t.Fatalf("default revoke must preserve schema and role: %s", defaultSQL)
	}

	// Explicit purgeData=true: drops schema, owned objects, AND role (A05).
	db.stmts = nil
	if err := Revoke(context.Background(), db, sec, "verdantflare-app", "image-sr", true); err != nil {
		t.Fatalf("purge revoke failed: %v", err)
	}
	purgeSQL := strings.Join(db.stmts, "\n")
	for _, want := range []string{"DROP SCHEMA IF EXISTS \"app_image_sr\" CASCADE", "DROP OWNED BY \"app_image_sr\"", "DROP ROLE \"app_image_sr\""} {
		if !strings.Contains(purgeSQL, want) {
			t.Fatalf("purge revoke missing %q: %s", want, purgeSQL)
		}
	}
}

func TestKubernetesSecretsDeleteNotFoundIdempotent(t *testing.T) {
	srv := newSecretNotFoundTestServer(t)
	defer srv.Close()
	ks := &KubernetesSecrets{client: srv.Client(), baseURL: srv.URL}
	if err := ks.DeleteSecret(context.Background(), "verdantflare-app", "video-minimax-h3-character-swap-db-secret"); err != nil {
		t.Fatalf("expected 404 Secret delete to succeed idempotently, got %v", err)
	}
}
