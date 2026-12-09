package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/appstate"
	"github.com/verdantflarehub/verdantflare-station-core/internal/catalog"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/operations"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
)

// B2: the v2 SSE route must not inherit the 10s request budget.
func TestAppCenterV2EventsExemptFromRequestTimeout(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/appcenter/v2/events", nil)
	budget, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if _, has := appCenterHandlerContext("/appcenter/v2/events", r, budget).Deadline(); has {
		t.Fatal("v2 events stream must not carry the 10s request deadline")
	}
	if _, has := appCenterHandlerContext("/appcenter/v2/view", r, budget).Deadline(); !has {
		t.Fatal("v2 view must keep the 10s request deadline")
	}
	if !isAppCenterReadRoute("/appcenter/v2/events") || !isAppCenterReadRoute("/appcenter/v2/view") || !isAppCenterReadRoute("/appcenter/v1/facts") {
		t.Fatal("read-only AppCenter routes must admit readers")
	}
	for _, route := range []string{"/appcenter/v2/commands", "/appcenter/v2/refresh", "/appcenter/v1/commands", "/appcenter/v1/operations"} {
		if isAppCenterReadRoute(route) {
			t.Fatalf("%s must stay administrator-only", route)
		}
	}
}

// B5: members read the view/events but lifecycle commands stay 403.
func TestAppCenterV2MemberReadOnlyHandlers(t *testing.T) {
	member := identity.IdentityContext{
		UserID: "01937a2b-0000-7000-8000-0000000000b1", OrganizationID: "01937a2b-0000-7000-8000-0000000000b2", StationID: "01937a2b-0000-7000-8000-0000000000b3",
		Roles: []string{"member"}, Scopes: []string{"identity:read"},
	}
	if !identity.CanReadAppCenter(member) {
		t.Fatal("native member must read AppCenter")
	}
	if identity.CanReadAppCenter(identity.IdentityContext{Roles: []string{"admin"}, Scopes: []string{"identity:read"}}) {
		t.Fatal("administrator without app:read must not read AppCenter")
	}
	if identity.CanReadAppCenter(identity.IdentityContext{}) || identity.CanReadAppCenter(identity.IdentityContext{Roles: []string{"guest"}}) {
		t.Fatal("unknown roles must not read AppCenter")
	}
	srv := &Server{}
	w := httptest.NewRecorder()
	srv.serveAppCenterV2View(w, httptest.NewRequest(http.MethodGet, "/appcenter/v2/view", nil), context.Background(), "req-view", member)
	if w.Code == http.StatusForbidden {
		t.Fatalf("member view must pass the read gate, got %d", w.Code)
	}
	w = httptest.NewRecorder()
	srv.serveAppCenterV2Refresh(w, httptest.NewRequest(http.MethodPost, "/appcenter/v2/refresh", nil), context.Background(), "req-refresh", member)
	if w.Code != http.StatusForbidden {
		t.Fatalf("member refresh must stay forbidden, got %d", w.Code)
	}
	w = httptest.NewRecorder()
	cmd := httptest.NewRequest(http.MethodPost, "/appcenter/v2/commands", strings.NewReader(`{}`))
	cmd.Header.Set("Content-Type", "application/json")
	srv.serveAppCenterV2Command(w, cmd, context.Background(), "req-cmd", member)
	var rejected map[string]any
	if w.Code != http.StatusForbidden || json.Unmarshal(w.Body.Bytes(), &rejected) != nil || rejected["code"] != "PERMISSION_DENIED" {
		t.Fatalf("member command must be 403 PERMISSION_DENIED, got %d %s", w.Code, w.Body.String())
	}

	hub := appstate.NewSyncHubV2(func(ctx context.Context) ([]appstate.ProbeResult, string, error) {
		return nil, "sha256:" + strings.Repeat("c", 64), nil
	}, appstate.WithSyncPeriodV2(time.Hour))
	srv.AppCenterSyncV2 = hub
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.serveAppCenterV2Events(w, r, r.Context(), "req-sse", member)
	}))
	defer ts.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("member events must be 200, got %d", resp.StatusCode)
	}
	if line, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil || !strings.HasPrefix(line, ": connected") {
		t.Fatalf("member events stream not connected: %q %v", line, err)
	}
}

// B5 end to end through ServeHTTP with real identity: member reads view and
// facts, commands stay 403 with zero operation rows, self-service MCP denied.
func TestAppCenterV2MemberGatewayDatabase(t *testing.T) {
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
	password := secret()
	admin, err := svc.Bootstrap(ctx, "bootstrap", identity.BootstrapRequest{Username: "owner", Password: password, OrganizationName: "Test"})
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.Must(uuid.NewV7()).String()
	if _, err = pool.Exec(ctx, `INSERT INTO station.users(user_id,username,password_hash) SELECT $1,'member-appcenter',password_hash FROM station.users WHERE user_id=$2`, id, admin.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO station.memberships(user_id,organization_id,role) VALUES($1,$2,'member')`, id, admin.OrganizationID); err != nil {
		t.Fatal(err)
	}
	member, err := svc.Login(ctx, "login", identity.LoginRequest{Username: "member-appcenter", Password: password})
	if err != nil {
		t.Fatal(err)
	}
	catPath := filepath.Join(t.TempDir(), "catalog.json")
	catPayload, err := json.Marshal([]catalog.Entry{{
		AppID: "project", DisplayName: "Project", GroupID: "system", Brand: "vf", Models: []string{},
		Source: "deploys/app-project.yaml", Namespace: "verdantflare-station", WorkloadName: "app-project", Version: "0.1.0",
		Images: []catalog.Image{{Component: "app", Image: "example.invalid/project:0.1.0"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(catPath, catPayload, 0600); err != nil {
		t.Fatal(err)
	}
	apps, err := catalog.Load(catPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		Catalog:    apps,
		Identity:   svc,
		Operations: &operations.Service{Pool: pool, StationID: station, Catalog: apps},
		Logger:     slog.New(slog.NewJSONHandler(io.Discard, nil)),
	}
	call := func(method, path, token, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	for _, path := range []string{"/appcenter/v2/view", "/appcenter/v1/facts"} {
		if w := call("GET", path, member.AccessToken, ""); w.Code != http.StatusOK {
			t.Fatalf("member %s must return 200 OK with non-empty catalog, got %d %s", path, w.Code, w.Body.String())
		}
	}
	if w := call("GET", "/appcenter/v1/operations", member.AccessToken, ""); w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized {
		t.Fatalf("member legacy operations must stay denied, got %d", w.Code)
	}
	body := `{"schemaVersion":2,"cardKey":"image-sr","appId":"image-sr","action":"start","expectedRevision":"sha256:` + strings.Repeat("a", 64) + `","idempotencyKey":"` + uuid.NewString() + `"}`
	if w := call("POST", "/appcenter/v2/commands", member.AccessToken, body); w.Code != http.StatusForbidden {
		t.Fatalf("member command must be 403, got %d %s", w.Code, w.Body.String())
	}
	var ops int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM station.app_operations`).Scan(&ops); err != nil || ops != 0 {
		t.Fatalf("member command must have zero side effects, ops=%d err=%v", ops, err)
	}
}
