package operations

import (
	"context"
	"strings"
	"testing"

	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
)

const retentionFixture = `CREATE TEMP TABLE app_operations (
 operation_id int PRIMARY KEY,station_id text DEFAULT 'here',organization_id text DEFAULT 'org',
 app_id text DEFAULT 'image-mcp',installation_id int DEFAULT 1,app_version text DEFAULT '0.1.0',
 action text DEFAULT 'upgrade',status text DEFAULT 'failed',updated_at timestamptz DEFAULT now()-interval '91 days',
 error_code text,error_message text,force_basis_operation_id int REFERENCES app_operations
);
CREATE TEMP TABLE app_installations (
 installation_id int PRIMARY KEY,station_id text DEFAULT 'here',organization_id text DEFAULT 'org',
 app_id text DEFAULT 'image-mcp',app_version text DEFAULT '0.2.0',state text DEFAULT 'installed',
 last_operation_id int REFERENCES app_operations
);
CREATE TEMP TABLE appcenter_operation_inputs(operation_id int PRIMARY KEY REFERENCES app_operations);
CREATE TEMP TABLE preinstalled_operation_bindings(operation_id int PRIMARY KEY REFERENCES app_operations);
INSERT INTO app_operations(operation_id) SELECT generate_series(1,10);
UPDATE app_operations SET status='succeeded',app_version='0.2.0' WHERE operation_id=2;
UPDATE app_operations SET status='succeeded',app_version='0.3.0',updated_at=now()-interval '90 days 1 hour' WHERE operation_id=3;
UPDATE app_operations SET status='running' WHERE operation_id=4;
UPDATE app_operations SET action='restart' WHERE operation_id=5;
UPDATE app_operations SET station_id='other' WHERE operation_id=6;
UPDATE app_operations SET updated_at=now()-interval '2160 hours',force_basis_operation_id=7 WHERE operation_id=8;
INSERT INTO preinstalled_operation_bindings VALUES (9);
INSERT INTO app_installations(installation_id,last_operation_id) VALUES (1,10);
INSERT INTO appcenter_operation_inputs SELECT operation_id FROM app_operations;
INSERT INTO app_operations(operation_id,app_id,installation_id,updated_at)
 SELECT n,'other-app',2,now()-n*interval '1 day' FROM generate_series(11,22) n;
INSERT INTO app_installations(installation_id,app_id) VALUES (2,'other-app');`

func TestUpdateLogRetention(t *testing.T) {
	ctx := context.Background()
	db := testdb.New(t)
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, retentionFixture); err != nil {
		t.Fatal(err)
	}
	temp := func(sql string) string { return strings.ReplaceAll(sql, "station.", "pg_temp.") }
	for _, want := range []int64{1, 0} {
		tag, err := tx.Exec(ctx, temp(pruneUpdateLogSQL), "here")
		if err != nil || tag.RowsAffected() != want {
			t.Fatalf("deleted %d want %d: %v", tag.RowsAffected(), want, err)
		}
	}
	var inputs int
	if err = tx.QueryRow(ctx, "SELECT count(*) FROM pg_temp.appcenter_operation_inputs WHERE operation_id<>1").Scan(&inputs); err != nil || inputs != 9 {
		t.Fatal(inputs, err)
	}
	for app, want := range map[string]int{"image-mcp": 1, "other-app": 10} {
		rows, err := tx.Query(ctx, temp(updateLogSQL), "here", "org", app)
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for rows.Next() {
			vals, err := rows.Values()
			if err != nil {
				t.Fatal(err)
			}
			if app == "image-mcp" && vals[2] != "0.3.0" {
				t.Fatalf("lost preceding version: %v", vals)
			}
			count++
		}
		if rows.Err() != nil || count != want {
			t.Fatalf("%s: %d want %d: %v", app, count, want, rows.Err())
		}
	}
}
