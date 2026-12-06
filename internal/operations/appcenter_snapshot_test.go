package operations

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"

	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	pb "github.com/verdantflarehub/verdantflare-station-core/internal/runtimev1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

type stubSnapshotRuntime struct {
	pb.AppCenterRuntimeClient
	calls int
	resp  *pb.AppSnapshotResponse
	err   error
}

func (s *stubSnapshotRuntime) SnapshotApp(ctx context.Context, in *pb.AppSnapshotRequest, opts ...grpc.CallOption) (*pb.AppSnapshotResponse, error) {
	s.calls++
	return s.resp, s.err
}

func testAdminActor() identity.IdentityContext {
	return identity.IdentityContext{
		UserID:         "11111111-1111-4111-8111-111111111111",
		OrganizationID: "22222222-2222-4222-8222-222222222222",
		StationID:      "33333333-3333-4333-8333-333333333333",
		Roles:          []string{"admin"},
		Scopes:         []string{"app:read", "app:manage"},
	}
}

func TestSnapshotAppPermissionsZeroRPC(t *testing.T) {
	rt := &stubSnapshotRuntime{}
	svc := &Service{
		StationID:        "33333333-3333-4333-8333-333333333333",
		AppCenterRuntime: rt,
		SnapshotInstallationLookup: func(ctx context.Context, orgID, stationID, appID string) (Installation, error) {
			return Installation{InstallationID: "01950000-0000-7000-8000-000000000001", AppID: appID, AppVersion: "0.1.24", StationID: stationID, OrganizationID: orgID, State: "installed"}, nil
		},
	}

	cases := []identity.IdentityContext{
		{OrganizationID: "22222222-2222-4222-8222-222222222222", Roles: []string{"member"}, Scopes: []string{"app:read", "app:manage"}},
		{OrganizationID: "22222222-2222-4222-8222-222222222222", Roles: []string{"admin"}, Scopes: []string{"app:read"}},
		{OrganizationID: "22222222-2222-4222-8222-222222222222", Roles: []string{"admin"}, Scopes: []string{"app:manage"}},
	}
	for _, actor := range cases {
		if _, err := svc.SnapshotApp(context.Background(), actor, "chatgpt"); !errors.Is(err, identity.Denied) {
			t.Fatalf("expected identity.Denied, got: %v", err)
		}
	}
	if rt.calls != 0 {
		t.Fatalf("expected 0 runtime RPC calls on permission denial, got %d", rt.calls)
	}
}

func TestSnapshotAppIsolationRemovedCrossOrgCrossStationZeroRPC(t *testing.T) {
	actor := testAdminActor()
	cases := []struct {
		name string
		inst Installation
	}{
		{
			name: "cross_organization",
			inst: Installation{InstallationID: "01950000-0000-7000-8000-000000000001", AppID: "chatgpt", AppVersion: "0.1.24", StationID: actor.StationID, OrganizationID: "99999999-9999-4999-8999-999999999999", State: "installed"},
		},
		{
			name: "cross_station",
			inst: Installation{InstallationID: "01950000-0000-7000-8000-000000000002", AppID: "chatgpt", AppVersion: "0.1.24", StationID: "88888888-8888-4888-8888-888888888888", OrganizationID: actor.OrganizationID, State: "installed"},
		},
		{
			name: "removed_installation",
			inst: Installation{InstallationID: "01950000-0000-7000-8000-000000000003", AppID: "chatgpt", AppVersion: "0.1.24", StationID: actor.StationID, OrganizationID: actor.OrganizationID, State: "removed"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := &stubSnapshotRuntime{}
			svc := &Service{
				StationID:        actor.StationID,
				AppCenterRuntime: rt,
				SnapshotInstallationLookup: func(ctx context.Context, orgID, stationID, appID string) (Installation, error) {
					return tc.inst, nil
				},
			}
			if _, err := svc.SnapshotApp(context.Background(), actor, "chatgpt"); !errors.Is(err, ErrAppNotInstalled) {
				t.Fatalf("%s: expected ErrAppNotInstalled, got %v", tc.name, err)
			}
			if rt.calls != 0 {
				t.Fatalf("%s: expected 0 runtime RPC calls, got %d", tc.name, rt.calls)
			}
			t.Logf("%s: status=404 code=APP_NOT_INSTALLED runtime_rpc_calls=%d", tc.name, rt.calls)
		})
	}
}

func TestSnapshotAppStrictProjectionAndErrors(t *testing.T) {
	actor := testAdminActor()
	instID := "01950000-0000-7000-8000-000000000001"
	validJSON, _ := json.Marshal(map[string]any{
		"schemaVersion":  1,
		"app":            "chatgpt",
		"installationId": instID,
		"category":       "channel",
		"namespace":      "verdantflare-app",
		"workload":       "chatgpt-channel",
		"replicas":       1,
		"takenAt":        "2026-12-06T15:00:00Z",
		"pods":           []any{},
		"workloadRefs":   map[string]any{"pvcs": []any{}, "secrets": []string{"chatgpt-secret"}},
		"activity":       map[string]any{"schema_version": 1, "scope": "installation", "active_count": 1, "submitted_count": 5},
		"registry": map[string]any{
			"kind":   "channel",
			"source": "etcd_readonly",
			"instances": []map[string]any{{
				"generation":     1,
				"execution_url":  "http://user:pass@chatgpt-channel:8000/v1/execute",
				"version":        "0.1.24",
				"schema_version": 1,
				"capabilities":   2,
			}},
			"status": map[string]any{"state": "enabled", "reason_code": "ok", "revision": 3},
		},
	})

	rt := &stubSnapshotRuntime{
		resp: &pb.AppSnapshotResponse{SchemaVersion: 1, TakenAt: "2026-12-06T15:00:00Z", SnapshotJson: validJSON},
	}
	svc := &Service{
		StationID:        actor.StationID,
		AppCenterRuntime: rt,
		SnapshotInstallationLookup: func(ctx context.Context, orgID, stationID, appID string) (Installation, error) {
			return Installation{InstallationID: instID, AppID: appID, AppVersion: "0.1.24", StationID: stationID, OrganizationID: orgID, State: "installed"}, nil
		},
	}

	snap, err := svc.SnapshotApp(context.Background(), actor, "chatgpt")
	if err != nil {
		t.Fatalf("SnapshotApp valid failed: %v", err)
	}
	if snap.App != "chatgpt" || snap.Registry.Instances[0].ExecutionURL != "http://chatgpt-channel:8000/v1/execute" {
		t.Fatalf("unexpected projected snapshot: %+v", snap)
	}

	// Unknown sensitive field rejected with ErrSnapshotInvalidPayload
	badJSON := []byte(`{"schemaVersion":1,"app":"chatgpt","installationId":"` + instID + `","secretData":"LEAK"}`)
	rt.resp = &pb.AppSnapshotResponse{SchemaVersion: 1, TakenAt: "2026-12-06T15:00:00Z", SnapshotJson: badJSON}
	if _, err := svc.SnapshotApp(context.Background(), actor, "chatgpt"); !errors.Is(err, ErrSnapshotInvalidPayload) {
		t.Fatalf("expected ErrSnapshotInvalidPayload for unknown field, got: %v", err)
	}

	// FailedPrecondition -> ErrSnapshotBindingMismatch
	rt.resp = nil
	rt.err = status.Error(codes.FailedPrecondition, "mismatch")
	if _, err := svc.SnapshotApp(context.Background(), actor, "chatgpt"); !errors.Is(err, ErrSnapshotBindingMismatch) {
		t.Fatalf("expected ErrSnapshotBindingMismatch, got: %v", err)
	}

	// Unavailable -> ErrSnapshotUnavailable
	rt.err = status.Error(codes.Unavailable, "down")
	if _, err := svc.SnapshotApp(context.Background(), actor, "chatgpt"); !errors.Is(err, ErrSnapshotUnavailable) {
		t.Fatalf("expected ErrSnapshotUnavailable, got: %v", err)
	}
}

type legacyRuntimeServer struct {
	pb.UnimplementedAppCenterRuntimeServer
}

func TestSnapshotAppLegacyRuntimeUnimplementedTransport(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := grpc.NewServer()
	pb.RegisterAppCenterRuntimeServer(srv, &legacyRuntimeServer{})
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	actor := testAdminActor()
	svc := &Service{
		StationID:        actor.StationID,
		AppCenterRuntime: pb.NewAppCenterRuntimeClient(conn),
		SnapshotInstallationLookup: func(ctx context.Context, orgID, stationID, appID string) (Installation, error) {
			return Installation{InstallationID: "01950000-0000-7000-8000-000000000001", AppID: appID, AppVersion: "0.1.24", StationID: stationID, OrganizationID: orgID, State: "installed"}, nil
		},
	}

	if _, err := svc.SnapshotApp(context.Background(), actor, "chatgpt"); !errors.Is(err, ErrSnapshotUnsupported) {
		t.Fatalf("expected ErrSnapshotUnsupported from legacy runtime over gRPC, got: %v", err)
	}
}
