package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/operations"
	pb "github.com/verdantflarehub/verdantflare-station-core/internal/runtimev1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type gwStubRuntime struct {
	pb.AppCenterRuntimeClient
	calls int
	resp  *pb.AppSnapshotResponse
	err   error
}

func (s *gwStubRuntime) SnapshotApp(ctx context.Context, in *pb.AppSnapshotRequest, opts ...grpc.CallOption) (*pb.AppSnapshotResponse, error) {
	s.calls++
	return s.resp, s.err
}

func TestServeAppSnapshotStatusMappingsAndGuards(t *testing.T) {
	actor := identity.IdentityContext{
		UserID:         "11111111-1111-4111-8111-111111111111",
		OrganizationID: "22222222-2222-4222-8222-222222222222",
		StationID:      "33333333-3333-4333-8333-333333333333",
		Roles:          []string{"admin"},
		Scopes:         []string{"app:read", "app:manage"},
	}
	rt := &gwStubRuntime{}
	srv := &Server{
		Operations: &operations.Service{
			StationID:        actor.StationID,
			AppCenterRuntime: rt,
			SnapshotInstallationLookup: func(ctx context.Context, orgID, stationID, appID string) (operations.Installation, error) {
				if appID == "missing-app" {
					return operations.Installation{}, operations.ErrAppNotInstalled
				}
				return operations.Installation{
					InstallationID: "01950000-0000-7000-8000-000000000001",
					AppID:          appID,
					AppVersion:     "0.1.24",
					StationID:      stationID,
					OrganizationID: orgID,
					State:          "installed",
				}, nil
			},
		},
	}

	// Non-admin -> 403, 0 RPC
	w := httptest.NewRecorder()
	srv.serveAppSnapshot(w, httptest.NewRequest("GET", "/api/v1/apps/chatgpt/snapshot", nil), context.Background(), "req-1", identity.IdentityContext{Roles: []string{"member"}, Scopes: []string{"app:read"}}, "chatgpt")
	if w.Code != http.StatusForbidden || rt.calls != 0 {
		t.Fatalf("expected 403 with 0 RPC calls, got %d / %d", w.Code, rt.calls)
	}

	// Query string -> 400 INVALID_REQUEST
	w = httptest.NewRecorder()
	srv.serveAppSnapshot(w, httptest.NewRequest("GET", "/api/v1/apps/chatgpt/snapshot?ns=other", nil), context.Background(), "req-2", actor, "chatgpt")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for query string, got %d", w.Code)
	}

	// Invalid app_id -> 400 INVALID_APP_ID
	w = httptest.NewRecorder()
	srv.serveAppSnapshot(w, httptest.NewRequest("GET", "/api/v1/apps/BAD_ID/snapshot", nil), context.Background(), "req-3", actor, "BAD_ID")
	var errResp ErrorResponse
	_ = json.Unmarshal(w.Body.Bytes(), &errResp)
	if w.Code != http.StatusBadRequest || errResp.Code != "INVALID_APP_ID" {
		t.Fatalf("expected 400 INVALID_APP_ID, got %d / %+v", w.Code, errResp)
	}

	// Not installed -> 404 APP_NOT_INSTALLED, 0 RPC
	w = httptest.NewRecorder()
	srv.serveAppSnapshot(w, httptest.NewRequest("GET", "/api/v1/apps/missing-app/snapshot", nil), context.Background(), "req-4", actor, "missing-app")
	_ = json.Unmarshal(w.Body.Bytes(), &errResp)
	if w.Code != http.StatusNotFound || errResp.Code != "APP_NOT_INSTALLED" || rt.calls != 0 {
		t.Fatalf("expected 404 APP_NOT_INSTALLED with 0 RPC, got %d / %+v / %d", w.Code, errResp, rt.calls)
	}

	// Runtime Unimplemented -> 501 SNAPSHOT_UNSUPPORTED
	rt.err = status.Error(codes.Unimplemented, "old runtime")
	w = httptest.NewRecorder()
	srv.serveAppSnapshot(w, httptest.NewRequest("GET", "/api/v1/apps/chatgpt/snapshot", nil), context.Background(), "req-5", actor, "chatgpt")
	_ = json.Unmarshal(w.Body.Bytes(), &errResp)
	if w.Code != http.StatusNotImplemented || errResp.Code != "SNAPSHOT_UNSUPPORTED" {
		t.Fatalf("expected 501 SNAPSHOT_UNSUPPORTED, got %d / %+v", w.Code, errResp)
	}
}
