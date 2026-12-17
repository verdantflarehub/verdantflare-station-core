package operations

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/verdantflarehub/verdantflare-station-core/internal/operatordb"
	"strings"
	"testing"
)

type recordingOperatorDB struct {
	sql     []string
	secret  bool
	failure bool
}

func (d *recordingOperatorDB) Exec(_ context.Context, sql string, _ ...any) (pgconn.CommandTag, error) {
	d.sql = append(d.sql, sql)
	return pgconn.NewCommandTag("OK"), nil
}
func (d *recordingOperatorDB) UpsertSecret(context.Context, string, string, map[string]string) error {
	if d.failure {
		return errors.New("secret unavailable")
	}
	d.secret = true
	return nil
}
func (d *recordingOperatorDB) DeleteSecret(context.Context, string, string) error {
	d.secret = false
	return nil
}
func (d *recordingOperatorDB) Provision(ctx context.Context, id string) error {
	_, err := operatordb.Provision(ctx, d, d, operatordb.ConnConfig{}, "verdantflare-app", id)
	return err
}
func (d *recordingOperatorDB) Revoke(ctx context.Context, id string, purge bool) error {
	return operatordb.Revoke(ctx, d, d, "verdantflare-app", id, purge)
}
func TestTelaOperatorDatabase(t *testing.T) {
	ctx := context.Background()
	db := &recordingOperatorDB{}
	s := &Service{OperatorDB: db}
	for _, id := range []string{"tela-worker", "tela-control", "tela-test"} {
		if isOperatorApp(id) {
			t.Fatalf("unexpected operator %q", id)
		}
	}
	for _, action := range []string{"install", "upgrade", "remove"} {
		db.sql = nil
		if err := s.prepareOperatorDatabase(ctx, "tela", action, false); err != nil {
			t.Fatal(err)
		}
		sql := strings.Join(db.sql, "\n")
		if !strings.Contains(sql, "app_tela") || strings.Contains(sql, "DROP SCHEMA") || db.secret != (action != "remove") {
			t.Fatalf("invalid Tela lifecycle for %s", action)
		}
	}
	db.failure = true
	if err := s.prepareOperatorDatabase(ctx, "tela", "install", false); err == nil {
		t.Fatal("missing Tela credentials should block installation")
	}
}

func TestOperatorDatabaseLifecycle(t *testing.T) {
	ctx := context.Background()
	d := &recordingOperatorDB{}
	s := &Service{OperatorDB: d}
	for _, action := range []string{"install", "upgrade", "remove", "install", "delete"} {
		d.sql = nil
		if err := s.prepareOperatorDatabase(ctx, "image-sr", action, false); err != nil {
			t.Fatal(err)
		}
		sql := strings.Join(d.sql, "\n")
		if action == "remove" || action == "delete" {
			if d.secret || !strings.Contains(sql, "NOLOGIN") || strings.Contains(sql, "DROP SCHEMA") {
				t.Fatal("default remove failed")
			}
		} else if !d.secret || !strings.Contains(sql, "WITH LOGIN") {
			t.Fatal("install/reinstall failed")
		}
	}
	d.sql = nil
	if err := s.prepareOperatorDatabase(ctx, "image-sr", "remove", true); err != nil {
		t.Fatal(err)
	}
	sql := strings.Join(d.sql, "\n")
	for _, stmt := range []string{"DROP SCHEMA", "DROP OWNED BY", "DROP ROLE"} {
		if !strings.Contains(sql, stmt) {
			t.Fatal("purge missing", stmt)
		}
	}
	d.sql = nil
	if err := s.prepareOperatorDatabase(ctx, "other", "install", false); err != nil || len(d.sql) != 0 {
		t.Fatal("non operator affected")
	}
	d.failure = true
	if err := s.prepareOperatorDatabase(ctx, "image-sr", "install", false); err == nil {
		t.Fatal("secret failure ignored")
	}
	s.OperatorDB = nil
	if err := s.prepareOperatorDatabase(ctx, "image-sr", "install", false); err == nil {
		t.Fatal("missing provisioner accepted")
	}
}
func TestPurgeIsPartOfCommandHash(t *testing.T) {
	c := Command{AppID: "image-sr", Action: "delete"}
	a := commandHash(c, nil)
	c.PurgeData = true
	if a == commandHash(c, nil) {
		t.Fatal("purge missing from idempotency hash")
	}
}
