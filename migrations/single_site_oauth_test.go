package migrations

import (
	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
	"testing"
)

func TestSiteOAuthUpgradeFrom40(t *testing.T) {
	ctx := t.Context()
	db := testdb.New(t)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	station, user, org := uuid.NewString(), uuid.NewString(), uuid.NewString()
	all, err := load()
	must(err)
	must(apply(ctx, db, station, all[:40]))
	_, err = db.Exec(ctx, `INSERT INTO station.users(user_id,username,password_hash) VALUES($1,'existing','fixture')`, user)
	must(err)
	_, err = db.Exec(ctx, `INSERT INTO station.organizations(organization_id,name) VALUES($1,'existing')`, org)
	must(err)
	_, err = db.Exec(ctx, `INSERT INTO station.memberships(user_id,organization_id,role) VALUES($1,$2,'member')`, user, org)
	must(err)
	must(Apply(ctx, db, station))
	must(Apply(ctx, db, station))
	must(Check(ctx, db, station))
	var ok bool
	must(db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM station.memberships WHERE user_id=$1 AND organization_id=$2 AND role='member' AND active)
 AND NOT EXISTS(SELECT FROM station.mcp_oauth_grants)
 AND NOT EXISTS(SELECT FROM station.mcp_oauth_clients)
 AND NOT EXISTS(SELECT FROM station.mcp_oauth_tokens)`, user, org).Scan(&ok))
	if !ok {
		t.Fatal("upgrade changed membership or created unsolicited grants")
	}
}
