package migrations

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
)

func TestServingBridgeAcrossBindingMigration(t *testing.T) {
	ctx := context.Background()
	pool := testdb.New(t)
	station := uuid.Must(uuid.NewV7()).String()
	all, err := load()
	if err != nil {
		t.Fatal(err)
	}
	const prior = 33
	const next = prior + 1
	all = all[:next]
	if err := apply(ctx, pool, station, all[:prior]); err != nil {
		t.Fatal(err)
	}
	checkKnownSchema := func(stage string) {
		t.Helper()
		if err := check(ctx, pool, station, all, prior); err != nil {
			t.Fatalf("bridge not ready %s: %v", stage, err)
		}
	}
	checkKnownSchema("before migration")
	if err := check(ctx, pool, station, all, next); err == nil {
		t.Fatal("strict command admitted pre-migration schema")
	}

	blocked, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocked.Rollback(ctx)
	if _, err := blocked.Exec(ctx, `LOCK TABLE station.runtime_app_executions IN ACCESS SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	var pgErr *pgconn.PgError
	if err := apply(ctx, pool, station, all); !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Fatalf("migration did not fail promptly on locked table: %v", err)
	}
	checkKnownSchema("after migration lock timeout")
	if err := blocked.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := apply(ctx, pool, station, all); err != nil {
		t.Fatal(err)
	}
	checkKnownSchema("after successful migration")
	if err := check(ctx, pool, station, all, next); err != nil {
		t.Fatal(err)
	}
	if err := check(ctx, pool, uuid.Must(uuid.NewV7()).String(), all, prior); err == nil {
		t.Fatal("bridge accepted a foreign station")
	}
	if err := check(ctx, pool, station, all[:prior], prior); err == nil {
		t.Fatal("old executable accepted a schema outside its embedded history")
	}
	if _, err := pool.Exec(ctx, `UPDATE station.schema_migrations SET checksum='tampered' WHERE version=34`); err != nil {
		t.Fatal(err)
	}
	if err := check(ctx, pool, station, all, prior); err == nil {
		t.Fatal("bridge accepted a changed checksum")
	}
}
