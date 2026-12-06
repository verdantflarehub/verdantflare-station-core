package gateway

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/operations"
	pb "github.com/verdantflarehub/verdantflare-station-core/internal/runtimev1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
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

func TestServeAppSnapshotLegacyDescriptorTwoLayerHTTP(t *testing.T) {
	// Register a gRPC service descriptor containing ONLY legacy methods (no SnapshotApp).
	type legacyOnly interface{}
	legacyDesc := &grpc.ServiceDesc{
		ServiceName: pb.AppCenterRuntime_ServiceDesc.ServiceName,
		HandlerType: (*legacyOnly)(nil),
		Methods: []grpc.MethodDesc{
			{MethodName: "ReconcileBound", Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				return &pb.AppProgress{}, nil
			}},
			{MethodName: "InspectBound", Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				return &pb.AppCenterObservation{}, nil
			}},
		},
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	grpcSrv := grpc.NewServer()
	grpcSrv.RegisterService(legacyDesc, struct{}{})
	go func() { _ = grpcSrv.Serve(lis) }()
	defer grpcSrv.Stop()

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	actor := identity.IdentityContext{
		UserID:         "11111111-1111-4111-8111-111111111111",
		OrganizationID: "22222222-2222-4222-8222-222222222222",
		StationID:      "33333333-3333-4333-8333-333333333333",
		Roles:          []string{"admin"},
		Scopes:         []string{"app:read", "app:manage"},
	}
	coreSrv := &Server{
		Operations: &operations.Service{
			StationID:        actor.StationID,
			AppCenterRuntime: pb.NewAppCenterRuntimeClient(conn),
			SnapshotInstallationLookup: func(ctx context.Context, orgID, stationID, appID string) (operations.Installation, error) {
				return operations.Installation{InstallationID: "01950000-0000-7000-8000-000000000001", AppID: appID, AppVersion: "0.1.24", StationID: stationID, OrganizationID: orgID, State: "installed"}, nil
			},
		},
	}
	coreHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		coreSrv.serveAppSnapshot(w, r, r.Context(), "req-legacy", actor, "chatgpt")
	}))
	defer coreHTTP.Close()

	// Layer 1 (Core HTTP) + Layer 2 (Studio-equivalent HTTP forwarding proxy preserving 501 SNAPSHOT_UNSUPPORTED)
	studioHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp, err := http.Get(coreHTTP.URL + "/api/v1/apps/chatgpt/snapshot")
		if err != nil {
			t.Fatalf("proxy to core: %v", err)
		}
		defer resp.Body.Close()
		var body ErrorResponse
		_ = json.NewDecoder(resp.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		_ = json.NewEncoder(w).Encode(body)
	}))
	defer studioHTTP.Close()

	resp, err := http.Get(studioHTTP.URL + "/studio/appcenter/v1/apps/chatgpt/snapshot")
	if err != nil {
		t.Fatalf("call studio: %v", err)
	}
	defer resp.Body.Close()
	var errResp ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	if resp.StatusCode != http.StatusNotImplemented || errResp.Code != "SNAPSHOT_UNSUPPORTED" {
		t.Fatalf("expected 501 SNAPSHOT_UNSUPPORTED across 2 HTTP layers, got %d / %+v", resp.StatusCode, errResp)
	}
	t.Logf("legacy_descriptor_2layer_http: status=%d code=%s", resp.StatusCode, errResp.Code)
}
