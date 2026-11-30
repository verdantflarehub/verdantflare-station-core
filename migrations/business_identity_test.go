package migrations

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
)

func TestBusinessIdentityUpgradePreservesExistingAdministrator(t *testing.T) {
	ctx := t.Context()
	pool := testdb.New(t)
	station := uuid.Must(uuid.NewV7()).String()
	all, err := load()
	if err != nil || len(all) < 25 || all[24].name != "0025_business_identity.sql" {
		t.Fatal("business identity migration missing", err)
	}
	if _, err = pool.Exec(ctx, `CREATE SCHEMA station; CREATE TABLE station.schema_migrations(
 version integer PRIMARY KEY,name text NOT NULL,checksum text NOT NULL,applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	for _, m := range all[:24] {
		if _, err = pool.Exec(ctx, m.sql); err != nil {
			t.Fatal("previous schema could not be created", err)
		}
		if _, err = pool.Exec(ctx, "INSERT INTO station.schema_migrations(version,name,checksum) VALUES($1,$2,$3)", m.version, m.name, m.checksum); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = pool.Exec(ctx, "INSERT INTO station.configuration(singleton,station_id,contracts_major) VALUES(true,$1,1)", station); err != nil {
		t.Fatal(err)
	}
	auth, err := identity.New(pool, station, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := auth.Bootstrap(ctx, "pre-upgrade-bootstrap", identity.BootstrapRequest{Username: "fixture", Password: "fixture-password", OrganizationName: "fixture-org"})
	if err != nil {
		t.Fatal(err)
	}
	var oldHash string
	if err = pool.QueryRow(ctx, "SELECT password_hash FROM station.users WHERE user_id=$1", admin.UserID).Scan(&oldHash); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = Apply(ctx, pool, station); err != nil {
			t.Fatal("forward migration failed", err)
		}
	}
	var hash, kind, role string
	var provider, subject *string
	if err = pool.QueryRow(ctx, `SELECT u.password_hash,u.identity_kind,u.provider_ref,u.provider_subject_ref,m.role
 FROM station.users u JOIN station.memberships m USING(user_id)
 WHERE u.user_id=$1 AND m.organization_id=$2`, admin.UserID, admin.OrganizationID).Scan(&hash, &kind, &provider, &subject, &role); err != nil || hash != oldHash || kind != "local_password" || provider != nil || subject != nil || role != "admin" {
		t.Fatal("upgrade changed an existing administrator identity", err)
	}
	if _, err = auth.Me(ctx, "post-upgrade-session", admin.AccessToken); err != nil {
		t.Fatal("existing session rejected after upgrade", err)
	}
	if _, err = auth.Login(ctx, "post-upgrade-login", identity.LoginRequest{Username: "fixture", Password: "fixture-password", OrganizationID: admin.OrganizationID}); err != nil {
		t.Fatal("existing administrator password no longer works", err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = history(ctx, tx, all[:24]); err == nil {
		t.Fatal("old binary accepted the new identity schema")
	}
}
