package operations

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/verdantflarehub/verdantflare-station-core/internal/catalog"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/operatordb"
	pb "github.com/verdantflarehub/verdantflare-station-core/internal/runtimev1"
	"google.golang.org/grpc"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sigs.k8s.io/yaml"
	"strings"
	"testing"
	"time"
)

type grantSecrets map[string]map[string]string

func (d grantSecrets) ReadPassword(_ context.Context, _, key string) (string, error) {
	return d[key]["PGPASSWORD"], nil
}
func (d grantSecrets) UpsertSecret(_ context.Context, _, key string, data map[string]string) error {
	d[key] = data
	return nil
}
func (d grantSecrets) DeleteSecret(_ context.Context, _, key string) error {
	delete(d, key)
	return nil
}

type grantRuntime struct {
	pb.AppRuntimeClient
	status string
}

func (r grantRuntime) Reconcile(_ context.Context, in *pb.AppRequest, _ ...grpc.CallOption) (*pb.AppProgress, error) {
	p := &pb.AppProgress{OperationId: in.OperationId, Status: r.status, Phase: "completed"}
	if p.Status == "failed" {
		p.Phase = "deleting"
		p.ErrorCode = "INTERNAL"
		p.ErrorMessage = "fixture failure"
	}
	if p.Status == "running" {
		p.Phase = "deleting"
	}
	return p, nil
}

func TestDatabaseGrantLifecycle(t *testing.T) {
	port := os.Getenv("VF_ISOLATED_PG_PORT")
	if port == "" {
		t.Skip("requires isolated loopback postgres cluster")
	}
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := pgxpool.ParseConfig("postgres://postgres@127.0.0.1:" + port + "/postgres?sslmode=disable")
	must(err)
	admin, err := pgxpool.NewWithConfig(ctx, cfg)
	must(err)
	defer admin.Close()
	var studio func(string, string, string)
	if binary := os.Getenv("VF_STUDIO_TEST_BINARY"); binary != "" {
		c := exec.CommandContext(ctx, binary, "-test.run=^TestDatabaseRepairDiscovery$")
		c.Dir = os.Getenv("VF_STUDIO_WEB_DIR")
		c.Env = append(os.Environ(), "VF_GRANT_STDIN=1", "GIN_MODE=release")
		stdin, e := c.StdinPipe()
		must(e)
		stdout, e := c.StdoutPipe()
		must(e)
		must(c.Start())
		scan := bufio.NewScanner(stdout)
		if !scan.Scan() || scan.Text() != "ready" {
			t.Fatal("Studio not ready", scan.Text())
		}
		t.Log("ready Core PID", os.Getpid(), "Studio PID", c.Process.Pid)
		defer func() {
			stdin.Close()
			for scan.Scan() {
				t.Log(scan.Text())
			}
			must(c.Wait())
		}()
		studio = func(url, app, fail string) {
			must(json.NewEncoder(stdin).Encode([]string{url, app, fail}))
			if !scan.Scan() || !strings.HasPrefix(scan.Text(), "verified ") {
				t.Fatal("invoke failed", scan.Text())
			}
			t.Log("Core PID", os.Getpid(), "Studio PID", c.Process.Pid, app, scan.Text())
		}
	}
	key := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	db := "granttest_" + key
	_, err = admin.Exec(ctx, "CREATE DATABASE "+db)
	must(err)
	defer func() {
		_, e := admin.Exec(ctx, "DROP DATABASE "+db+" WITH (FORCE)")
		if e != nil {
			t.Error(e)
		}
		_, e = admin.Exec(ctx, "DROP ROLE IF EXISTS app_sample_"+key)
		if e != nil {
			t.Error(e)
		}
	}()
	cfg.ConnConfig.Database = db
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	must(err)
	defer pool.Close()
	run := func(sql string, args ...any) { t.Helper(); _, err := pool.Exec(ctx, sql, args...); must(err) }
	run(`CREATE SCHEMA station;
 CREATE TABLE station.users(user_id uuid primary key);
 CREATE TABLE station.app_installations(installation_id uuid primary key, created_by uuid, organization_id uuid,station_id uuid,app_id text,app_version text,state text,last_operation_id uuid,revision bigint default 1,updated_at timestamptz);
 CREATE TABLE station.app_operations(operation_id uuid primary key,request_id text default 'test',user_id uuid,organization_id uuid,station_id uuid,app_id text,app_version text,action text,phase text default 'checking',downloaded_bytes bigint default 0,accepted_at timestamptz default now(),deadline_at timestamptz,download_progress_at timestamptz,expected_workload_uid text default '',installation_id uuid,purge_data bool default false,status text,updated_at timestamptz,total_bytes bigint,error_code text,error_message text,request_hash bytea,idempotency_key text,force_basis_operation_id uuid);
 CREATE TABLE station.appcenter_operation_inputs(operation_id uuid,prepared jsonb,execution jsonb);
 CREATE TABLE station.preinstalled_operation_bindings(operation_id uuid,binding jsonb);
 CREATE SCHEMA other_app;
 CREATE TABLE other_app.private(v int);`)
	migration, err := os.ReadFile("../../migrations/0042_app_resource_grants.sql")
	must(err)
	run(string(migration))
	u := identity.IdentityContext{OrganizationID: uuid.NewString(), UserID: uuid.NewString()}
	sid, id := uuid.NewString(), uuid.NewString()
	app := "sample-" + key
	role, _ := operatordb.SchemaAndRoleName(app)

	run("INSERT INTO station.users VALUES ($1)", u.UserID)
	install := func() {
		run(`INSERT INTO station.app_installations(installation_id,created_by,organization_id,station_id,app_id,app_version,state) VALUES ($1,$2,$3,$4,$5,'1.0.0','installed')`, id, u.UserID, u.OrganizationID, sid, app)
	}
	install()
	chart := filepath.Join(t.TempDir(), "Chart.yaml")
	must(os.WriteFile(chart, []byte(fmt.Sprintf("apiVersion: v2\nname: %s\nversion: 1.0.0\nappVersion: 1.0.0\nannotations:\n  verdantflare.com/capabilities: '[\"database.own.readwrite.tasks\"]'\n", app)), 0600))
	raw, e := os.ReadFile(chart)
	must(e)
	var meta struct {
		Name        string
		Annotations map[string]string
	}
	must(yaml.Unmarshal(raw, &meta))
	var caps []string
	must(json.Unmarshal([]byte(meta.Annotations["verdantflare.com/capabilities"]), &caps))
	t.Log("Chart", string(raw))
	market := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "apps.yaml") {
			fmt.Fprintf(w, "schemaVersion: 2\ngeneratedAt: \"2026-12-18T00:00:00Z\"\nrevision: sha256:%s\nitems:\n  - appId: %s\n    displayName: Sample\n    groupId: video\n    brand: vf\n    version: 1.0.0\n    description: Test\n    capabilities: []\n    chart: oci://registry.verdantflare.ai/charts/%s\n    chartVersion: 1.0.0\n", strings.Repeat("c", 64), app, app)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"appId": app, "version": "1.0.0", "capabilities": caps, "chart": map[string]any{"ociRef": "oci://registry.verdantflare.ai/charts/" + app, "name": app, "version": "1.0.0", "packageSizeBytes": 1024, "manifestDigest": "sha256:" + strings.Repeat("a", 64), "packageDigest": "sha256:" + strings.Repeat("b", 64)}})
	}))
	defer market.Close()
	cat, err := catalog.LoadMarket(ctx, catalog.MarketConfig{BaseURL: market.URL, Token: "fixture", CacheFile: t.TempDir() + "/cache", HTTPClient: market.Client()}, nil)
	must(err)
	secrets := grantSecrets{}
	provisioner := &operatordb.Provisioner{Pool: pool, Secrets: secrets, Config: operatordb.ConnConfig{Host: "127.0.0.1", Port: port, Database: db}}
	s := &Service{Pool: pool, StationID: sid, OperatorDB: provisioner, Catalog: cat}
	if !s.databaseRequested(app, "1.0.0") || s.databaseRequested(app, "1.0.1") || s.databaseRequested("other", "1.0.0") {
		t.Fatal("release mismatch")
	}
	t.Log("new app", app, "installation", id, "correct version only")
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			items, e := s.DatabaseAccessList(ctx, u)
			if e != nil {
				http.Error(w, "failed", 503)
				return
			}
			json.NewEncoder(w).Encode(items)
			return
		}
		var in struct {
			AppID string `json:"appId"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		if e := s.RepairDatabase(ctx, u, in.AppID); e != nil {
			w.WriteHeader(409)
			json.NewEncoder(w).Encode(map[string]string{"message": DatabaseFailure(e)})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"status": "verified", "appId": in.AppID})
	}))
	defer endpoint.Close()
	invoke := func(target, fail string) {
		t.Helper()
		if studio != nil {
			studio(endpoint.URL, target, fail)
			return
		}
		err := s.RepairDatabase(ctx, u, target)
		if fail == "" {
			must(err)
		} else if err == nil || !strings.Contains(DatabaseFailure(err), fail) {
			t.Fatal("missing failure", fail)
		}
	}
	control := uuid.NewString()
	run("INSERT INTO station.app_installations(installation_id,created_by,organization_id,station_id,app_id,app_version,state) VALUES ($1,$2,$3,$4,$5,'1.0.0','installed')", control, u.UserID, u.OrganizationID, sid, app+"-control")
	rows, e := s.DatabaseAccessList(ctx, u)
	must(e)
	t.Log("app and control before", rows)
	if len(rows) != 2 || !rows[0].Requested || rows[0].Granted || rows[1].Granted || rows[1].Requested {
		t.Fatal(rows)
	}
	if browser := os.Getenv("VF_GRANT_BROWSER"); browser != "" {
		cmd := exec.Command(os.Getenv("VF_GRANT_PY"), browser, endpoint.URL, app)
		out, e := cmd.CombinedOutput()
		t.Log(string(out))
		must(e)
		rows, e = s.DatabaseAccessList(ctx, u)
		must(e)
		t.Log("app and control after", rows)
		if !rows[0].Granted || rows[1].Granted {
			t.Fatal(rows)
		}
		// An independent installation without a grant tests the MCP first-grant path.
		invoke(app+"-control", "")
		must(provisioner.Revoke(ctx, app+"-control", true))
	}
	invoke("absent-"+key, "未安装")
	invoke(app, "")
	password := secrets[app+"-db-secret"]["PGPASSWORD"]
	connect := func() (*pgx.Conn, error) {
		c := cfg.ConnConfig.Copy()
		c.User = role
		c.Password = password
		return pgx.ConnectConfig(ctx, c)
	}
	old, err := connect()
	must(err)
	defer old.Close(ctx)
	_, err = old.Exec(ctx, "CREATE TABLE original(v int); INSERT INTO original VALUES(42)")
	must(err)
	if _, err = old.Exec(ctx, "SELECT * FROM other_app.private"); err == nil {
		t.Fatal("cross schema read")
	}
	t.Log("cross schema read denied")
	check := func() {
		t.Helper()
		c, e := connect()
		must(e)
		defer c.Close(ctx)
		for _, client := range []*pgx.Conn{old, c} {
			var value int
			var user string
			must(client.QueryRow(ctx, "UPDATE original SET v=v RETURNING v,current_user").Scan(&value, &user))
			if value != 42 || user != role {
				t.Fatal("invalid principal/data")
			}
		}
		t.Log("read/write old and new", role, 42)
	}
	check()
	run("REVOKE ALL ON SCHEMA " + role + " FROM " + role)
	if _, err = old.Exec(ctx, "CREATE TABLE "+role+".broken(x int)"); err == nil {
		t.Fatal("schema not broken")
	}
	t.Log("schema write fault confirmed")
	invoke(app, "")
	check()
	run("ALTER ROLE " + role + " PASSWORD NULL")
	t.Log("password removed")
	if c, err := connect(); err == nil {
		c.Close(ctx)
		t.Fatal("login not broken")
	}
	t.Log("password fault confirmed")
	invoke(app, "")
	check()
	for range 2 {
		invoke(app, "")
	}
	if password != secrets[app+"-db-secret"]["PGPASSWORD"] || len(secrets) != 1 {
		t.Fatal("credential rotation")
	}
	var count int
	must(pool.QueryRow(ctx, "SELECT count(*) FROM station.app_resource_grants WHERE installation_id=$1", id).Scan(&count))
	if count != 1 {
		t.Fatal(count)
	}
	t.Log("one grant, one secret, password unchanged")
	run("ALTER ROLE " + role + " SET default_transaction_read_only=on")
	invoke(app, "schema create denied")
	run("ALTER ROLE " + role + " RESET default_transaction_read_only")
	run("REVOKE CONNECT ON DATABASE " + db + " FROM public")
	invoke(app, "login failed")
	run("GRANT CONNECT ON DATABASE " + db + " TO public")
	check()
	var last string
	for _, phase := range []string{"stop", "restart", "upgrade", "running", "failed", "timeout", "succeeded"} {
		action, status := phase, "succeeded"
		if phase == "running" || phase == "failed" || phase == "timeout" || phase == "succeeded" {
			action, status = "delete", phase
		}
		deadline := time.Now().Add(time.Minute)
		if phase == "timeout" {
			deadline = time.Now().Add(-time.Minute)
		}
		last = uuid.NewString()
		run(`INSERT INTO station.app_operations(operation_id,user_id,organization_id,station_id,app_id,app_version,action,status,installation_id,deadline_at) VALUES($1,$2,$3,$4,$5,'1.0.0',$6,'accepted',$7,$8)`, last, u.UserID, u.OrganizationID, sid, app, action, id, deadline)
		run("UPDATE station.app_installations SET last_operation_id=$1 WHERE installation_id=$2", last, id)
		ok, e := s.DispatchOne(ctx, grantRuntime{status: status})
		must(e)
		if !ok {
			t.Fatal("no dispatch")
		}
		var got string
		must(pool.QueryRow(ctx, "SELECT status FROM station.app_operations WHERE operation_id=$1", last).Scan(&got))
		t.Log(phase, last, got)
		if phase == "timeout" {
			status = "failed"
		}
		if got != status {
			t.Fatal("unexpected status")
		}
		if phase == "running" {
			run("UPDATE station.app_operations SET status='failed' WHERE operation_id=$1", last)
		}
		var valid bool
		must(pool.QueryRow(ctx, hasGrantSQL, id).Scan(&valid))
		if valid != (phase != "succeeded") {
			t.Fatal("wrong grant state")
		}
		if valid {
			check()
		}
	}
	if old.Ping(ctx) == nil {
		t.Fatal("old session still active")
	}
	if c, e := connect(); e == nil {
		c.Close(ctx)
		t.Fatal("new login allowed")
	}
	if len(secrets) != 0 {
		t.Fatal("credential remained")
	}
	must(pool.QueryRow(ctx, "SELECT v FROM "+role+".original").Scan(&count))
	if count != 42 {
		t.Fatal(count)
	}
	previous := id
	id = uuid.NewString()
	install()
	invoke(app, "")
	tx, err := pool.Begin(ctx)
	must(err)
	must(s.revokeRemoved(ctx, tx, previous, last, app, false))
	must(tx.Commit(ctx))
	password = secrets[app+"-db-secret"]["PGPASSWORD"]
	c, err := connect()
	must(err)
	defer c.Close(ctx)
	must(c.QueryRow(ctx, "SELECT v FROM original").Scan(&count))
	if count != 42 {
		t.Fatal(count)
	}
	t.Log("removed role denied, original data preserved, late receipt ignored", id)
}
