package migrations

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
)

func TestDatabaseGrantsUpgrade41(t *testing.T) {
	ctx := t.Context()
	pool := testdb.New(t)
	all, err := load()
	if err != nil {
		t.Fatal(err)
	}
	station, org, user := uuid.NewString(), uuid.NewString(), uuid.NewString()
	if err = apply(ctx, pool, station, all[:41]); err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, e := pool.Exec(ctx, sql, args...); e != nil {
			t.Fatal(e)
		}
	}
	exec("INSERT INTO station.organizations(organization_id,name) VALUES($1,'sample')", org)
	exec("INSERT INTO station.users(user_id,username,password_hash) VALUES($1,'grant-test','disabled')", user)
	app := "upgrade" + strings.ReplaceAll(uuid.NewString(), "-", "")
	role := "app_" + app
	exec("CREATE ROLE " + role + " LOGIN")
	t.Cleanup(func() {
		if _, err := pool.Exec(context.Background(), "DROP SCHEMA "+role+"; DROP ROLE "+role); err != nil {
			t.Error(err)
		}
	})
	exec("CREATE SCHEMA " + role + " AUTHORIZATION " + role)
	for _, entry := range []struct{ app, state string }{{app, "installed"}, {app, "removed"}, {app + "other", "installed"}} {
		exec(`INSERT INTO station.app_installations(installation_id,created_by,organization_id,station_id,app_id,app_version,state) VALUES($1,$2,$3,$4,$5,'1.0.0',$6)`, uuid.NewString(), user, org, station, entry.app, entry.state)
	}
	for range 2 {
		if err = Apply(ctx, pool, station); err != nil {
			t.Fatal(err)
		}
		var count, valid int
		err = pool.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE i.app_id=$1 AND i.state='installed' AND g.scope='own.readwrite' AND g.permission='database' AND g.granted_by=i.created_by AND g.revoked_at IS NULL)
 FROM station.app_resource_grants g JOIN station.app_installations i USING(installation_id)`, app).Scan(&count, &valid)
		if err != nil || count != 1 || valid != 1 {
			t.Fatalf("unexpected grant count %d valid %d error %v", count, valid, err)
		}
	}
}
