package gateway

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
)

func TestResourcesGPULeasesRBACForwardingAndErrors(t *testing.T) {
	const (
		stationID = "01900000-0000-7000-8000-000000000001"
		adminUser = "01900000-0000-7000-8000-000000000002"
		memberUsr = "01900000-0000-7000-8000-000000000099"
		orgID     = "01900000-0000-7000-8000-000000000003"
		holdID    = "01900000-0000-7000-8000-00000000aaaa"
		leaseID   = "01900000-0000-7000-8000-00000000bbbb"
	)
	resToken := strings.Repeat("r", 32)
	runtimeToken := strings.Repeat("g", 32)

	type call struct {
		method, path, query string
		body                map[string]any
	}
	var calls []call
	rtSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+runtimeToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		c := call{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery}
		_ = json.NewDecoder(r.Body).Decode(&c.body)
		calls = append(calls, c)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/internal/v1/gpu-scheduler/holds":
			_, _ = w.Write([]byte(`{"holds":[{"hold_id":"` + holdID + `","state":"active"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/internal/v1/gpu-scheduler/holds":
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":{"code":"CONFLICT","message":"CONFLICT"}}`))
		default:
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer rtSrv.Close()
	gpuCtrl, err := NewRuntimeControl(rtSrv.URL, runtimeToken)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		Identity:            &identity.Service{StationID: stationID},
		Logger:              slog.New(slog.NewTextHandler(io.Discard, nil)),
		GPUSchedulerControl: gpuCtrl,
		AppAccess: &AppAccess{
			resourcesToken: resToken,
			manager: func(ctx context.Context, userID, org string, fn func(context.Context) error) error {
				if org != orgID || userID != adminUser {
					return identity.Denied
				}
				return fn(ctx)
			},
			member: func(ctx context.Context, userID, org string, fn func(context.Context) error) error {
				if org != orgID || (userID != adminUser && userID != memberUsr) {
					return identity.Denied
				}
				return fn(ctx)
			},
		},
	}
	do := func(method, path, userID, body string) (int, map[string]any) {
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Authorization", "Bearer "+resToken)
		req.Header.Set("X-User-Id", userID)
		req.Header.Set("X-Organization-Id", orgID)
		req.Header.Set("X-Station-Id", stationID)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	const base = "/internal/v1/resources/gpu-leases"

	// Members list holds and learn they cannot manage; managers can.
	code, out := do(http.MethodGet, base, memberUsr, "")
	if code != 200 || out["viewer_can_manage"] != false || calls[len(calls)-1].path != "/internal/v1/gpu-scheduler/holds" {
		t.Fatalf("member list: %d %+v", code, out)
	}
	if code, out = do(http.MethodGet, base, adminUser, ""); code != 200 || out["viewer_can_manage"] != true {
		t.Fatalf("admin list: %d %+v", code, out)
	}
	if code, _ = do(http.MethodGet, base+"?state=active", adminUser, ""); code != 400 {
		t.Fatalf("query strings must be rejected: %d", code)
	}

	// Members may read details but never write; Runtime is not called for denied writes.
	if code, _ = do(http.MethodPost, base+"/detail", memberUsr, `{"hold_id":"`+holdID+`"}`); code != 200 || calls[len(calls)-1].path != "/internal/v1/gpu-scheduler/holds/"+holdID {
		t.Fatalf("member detail: %d", code)
	}
	before := len(calls)
	for _, action := range []string{"release", "force-clear", "patch", "create", "lease-patch", "lease-terminate"} {
		if code, _ = do(http.MethodPost, base+"/"+action, memberUsr, `{"hold_id":"`+holdID+`"}`); code != 403 {
			t.Fatalf("member %s must be 403, got %d", action, code)
		}
	}
	if len(calls) != before {
		t.Fatal("denied writes must not reach Runtime")
	}

	// Manager writes forward the authenticated actor, never a body-supplied one.
	if code, _ = do(http.MethodPost, base+"/release", adminUser, `{"hold_id":"`+holdID+`","reason":"done"}`); code != 200 {
		t.Fatalf("release: %d", code)
	}
	last := calls[len(calls)-1]
	if last.method != http.MethodPost || last.path != "/internal/v1/gpu-scheduler/holds/"+holdID+"/release" || last.body["actor_user_id"] != adminUser {
		t.Fatalf("release forward: %+v", last)
	}
	if code, _ = do(http.MethodPost, base+"/release", adminUser, `{"hold_id":"`+holdID+`","actor_user_id":"someone-else"}`); code != 400 {
		t.Fatalf("unknown body fields must be rejected: %d", code)
	}
	if code, _ = do(http.MethodPost, base+"/patch", adminUser, `{"hold_id":"`+holdID+`","version":3,"budget_mib":25416}`); code != 200 {
		t.Fatalf("patch: %d", code)
	}
	last = calls[len(calls)-1]
	if last.method != http.MethodPatch || last.body["budget_mib"] != float64(25416) || last.body["version"] != float64(3) {
		t.Fatalf("patch forward: %+v", last)
	}
	if code, _ = do(http.MethodPost, base+"/patch", adminUser, `{"hold_id":"`+holdID+`"}`); code != 400 {
		t.Fatalf("patch without version must be 400: %d", code)
	}
	if code, _ = do(http.MethodPost, base+"/lease-terminate", adminUser, `{"lease_id":"`+leaseID+`","reason":"stuck"}`); code != 200 {
		t.Fatalf("terminate: %d", code)
	}
	if last = calls[len(calls)-1]; last.path != "/internal/v1/gpu-scheduler/leases/"+leaseID+"/terminate" {
		t.Fatalf("terminate forward: %+v", last)
	}
	if code, _ = do(http.MethodPost, base+"/lease-terminate", adminUser, `{"lease_id":"../snapshot"}`); code != 400 {
		t.Fatalf("non-uuid ids must be rejected: %d", code)
	}
	if code, _ = do(http.MethodPost, base+"/suggest", memberUsr, `{"holder_app_id":"world-stage-ue5","config_key":"rev 1"}`); code != 200 {
		t.Fatalf("suggest: %d", code)
	}
	if last = calls[len(calls)-1]; last.path != "/internal/v1/gpu-scheduler/holds/suggest" || !strings.Contains(last.query, "config_key=rev+1") {
		t.Fatalf("suggest forward: %+v", last)
	}

	// Runtime rejections keep their status and code.
	code, out = do(http.MethodPost, base+"/create", adminUser, `{"holder_app_id":"app-music","idempotency_key":"k1","budget_mib":20000}`)
	if code != 409 || out["code"] != "CONFLICT" {
		t.Fatalf("create conflict: %d %+v", code, out)
	}
	if last = calls[len(calls)-1]; last.body["actor_user_id"] != adminUser || last.body["holder_app_id"] != "app-music" {
		t.Fatalf("create forward: %+v", last)
	}
	if code, _ = do(http.MethodPost, base+"/unknown", adminUser, `{}`); code == 200 {
		t.Fatal("unknown action must not succeed")
	}
}

func TestGPULeaseRequestersCollectsDistinctIDs(t *testing.T) {
	const a, b = "01900000-0000-7000-8000-000000000002", "01900000-0000-7000-8000-000000000003"
	raw := []byte(`{"holds":[{"requested_by":"` + a + `"},{"requested_by":"` + a + `"},{"requested_by":"` + b + `"},{"requested_by":"not-a-uuid"}],"hold":{"requested_by":""}}`)
	got := gpuLeaseRequesters(raw)
	if len(got) != 2 {
		t.Fatalf("requesters = %v, want two distinct IDs", got)
	}
}
