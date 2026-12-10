package operations

import (
	"context"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/appcenter"
	"github.com/verdantflarehub/verdantflare-station-core/internal/appstate"
	"github.com/verdantflarehub/verdantflare-station-core/internal/catalog"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	pb "github.com/verdantflarehub/verdantflare-station-core/internal/runtimev1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type v2RuntimeMock struct {
	pb.AppCenterRuntimeClient
	workloadState map[string]string
	workloadUID   map[string]string
	inspections   []*pb.AppCenterInspection
	reconciles    []*pb.AppCenterRequest
}

func (m *v2RuntimeMock) InspectBound(_ context.Context, in *pb.AppCenterInspection, _ ...grpc.CallOption) (*pb.AppCenterObservation, error) {
	m.inspections = append(m.inspections, proto.Clone(in).(*pb.AppCenterInspection))
	st := m.workloadState[in.AppId]
	if st == "" {
		st = "absent"
	}
	if in.Action == "install" {
		if st != "absent" {
			return nil, status.Error(codes.FailedPrecondition, "Install requires an absent workload")
		}
		return &pb.AppCenterObservation{SchemaVersion: in.SchemaVersion, TemplateDigest: in.TemplateDigest, Namespace: "verdantflare-app", WorkloadName: in.AppId, State: "absent"}, nil
	}
	if in.SchemaVersion == appCenterAbsentDeleteSchemaVersion {
		if in.Action != "delete" || st != "absent" {
			return nil, status.Error(codes.FailedPrecondition, "Absent delete requires an absent workload")
		}
		return &pb.AppCenterObservation{SchemaVersion: appCenterAbsentDeleteSchemaVersion, TemplateDigest: in.TemplateDigest, Namespace: "verdantflare-app", WorkloadName: in.AppId, State: "absent"}, nil
	}
	if st == "absent" {
		return nil, status.Error(codes.FailedPrecondition, "Installed workload is missing")
	}
	uid := m.workloadUID[in.AppId]
	if uid == "" {
		uid = "00000000-0000-4000-8000-000000000099"
	}
	return &pb.AppCenterObservation{SchemaVersion: in.SchemaVersion, TemplateDigest: in.TemplateDigest, Namespace: "verdantflare-app", WorkloadName: in.AppId, State: st, WorkloadUid: uid}, nil
}

func (m *v2RuntimeMock) ReconcileBound(_ context.Context, in *pb.AppCenterRequest, _ ...grpc.CallOption) (*pb.AppProgress, error) {
	m.reconciles = append(m.reconciles, in)
	return &pb.AppProgress{OperationId: in.Command.OperationId, Status: "succeeded", Phase: "completed"}, nil
}

func newTestMarketCatalogV2(t *testing.T, enabledApps map[string]string) (*catalog.Service, *httptest.Server) {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/control/station/v2/apps.yaml":
			var items []map[string]any
			for appID, ver := range enabledApps {
				items = append(items, map[string]any{
					"appId":       appID,
					"displayName": appID,
					"groupId":     "video",
					"brand":       "github",
					"version":     ver,
				})
			}
			raw, _ := json.Marshal(map[string]any{
				"schemaVersion": 2,
				"generatedAt":   "2026-12-09T00:00:00Z",
				"revision":      "rev-1",
				"apps":          items,
			})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(raw)
		case strings.Contains(r.URL.Path, "/install-grant/"):
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/control/station/v2/apps/"), "/")
			raw, _ := json.Marshal(map[string]any{"appId": parts[0], "version": parts[2], "allowed": true})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(raw)
		case strings.HasPrefix(r.URL.Path, "/api/control/station/v2/apps/"):
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/control/station/v2/apps/"), "/")
			if len(parts) == 3 && parts[1] == "versions" {
				appID, ver := parts[0], parts[2]
				if enabledVer, ok := enabledApps[appID]; ok && enabledVer == ver {
					man := appcenter.Digest([]string{"manifest", appID, ver})
					pkg := appcenter.Digest([]string{"package", appID, ver})
					raw, _ := json.Marshal(map[string]any{
						"appId":   appID,
						"version": ver,
						"status":  "verified",
						"chart": map[string]any{
							"ociRef":           "oci://registry.verdantflare.ai/charts/" + appID,
							"name":             appID,
							"version":          ver,
							"appVersion":       ver,
							"manifestDigest":   man,
							"packageDigest":    pkg,
							"packageSizeBytes": 4096,
						},
					})
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(raw)
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	cat, err := catalog.LoadMarket(context.Background(), catalog.MarketConfig{
		BaseURL:    srv.URL,
		Token:      "test-market-token",
		HTTPClient: srv.Client(),
	}, nil)
	if err != nil {
		srv.Close()
		t.Fatalf("LoadMarket: %v", err)
	}
	return cat, srv
}

func TestAppCenterV2ProtectedBindingsAndDispatchInputAllActions(t *testing.T) {
	ctx := context.Background()
	enabled := map[string]string{
		"image-sr":                       "0.1.2",
		"video-minimax-h3-character-swap": "0.1.0",
	}
	cat, srv := newTestMarketCatalogV2(t, enabled)
	defer srv.Close()

	rt := &v2RuntimeMock{
		workloadState: map[string]string{
			"image-sr":                        "absent",
			"video-minimax-h3-fasth3":         "running",
			"video-minimax-h3-character-swap": "absent",
		},
		workloadUID: map[string]string{
			"image-sr":                "00000000-0000-4000-8000-000000000011",
			"video-minimax-h3-fasth3": "e0d24b98-6bd9-4587-8eb9-e75f323a5831",
		},
	}
	actor := identity.IdentityContext{
		UserID:         uuid.Must(uuid.NewV7()).String(),
		OrganizationID: uuid.Must(uuid.NewV7()).String(),
		StationID:      uuid.Must(uuid.NewV7()).String(),
		Roles:          []string{"admin"},
		Scopes:         []string{"app:read", "app:manage"},
	}
	source := &AppCenterAdmissionSource{Catalog: cat, Runtime: rt}
	instID := uuid.Must(uuid.NewV7()).String()

	verifyDispatch := func(name string, cmd Command, inst *Installation, fallback *catalog.Helm, allowIncomplete bool, forceBasis *string, wantGuardSchema uint32) {
		t.Helper()
		res, err := source.readWithOptions(ctx, actor, cmd, inst, fallback, allowIncomplete)
		if err != nil {
			t.Fatalf("%s admission failed: %v", name, err)
		}
		prepared, err := buildAppCenterV2Binding(cmd, inst, res.Execution, forceBasis)
		if err != nil {
			t.Fatalf("%s buildAppCenterV2Binding failed: %v", name, err)
		}
		preparedBytes, _ := json.Marshal(prepared)
		execBytes, _ := json.Marshal(res.Execution)
		hash := appCenterHash(prepared)
		row := &pb.AppRequest{
			OperationId:    uuid.Must(uuid.NewV7()).String(),
			RequestId:      cmd.RequestID,
			UserId:         actor.UserID,
			OrganizationId: cmd.OrganizationID,
			StationId:      cmd.StationID,
			AppId:          cmd.AppID,
			AppVersion:     cmd.AppVersion,
			Action:         cmd.Action,
			InstallationId: instID,
		}
		bound, err := appCenterDispatchInput(row, preparedBytes, execBytes, hash[:], cmd.IdempotencyKey)
		if err != nil {
			t.Fatalf("%s appCenterDispatchInput failed: %v", name, err)
		}
		if bound.Guard.SchemaVersion != wantGuardSchema {
			t.Fatalf("%s guard schemaVersion=%d, want %d", name, bound.Guard.SchemaVersion, wantGuardSchema)
		}
	}

	// 1. Fresh OCI operator install.
	verifyDispatch("install", Command{
		RequestID: "req-install", IdempotencyKey: "key-install-00001",
		OrganizationID: actor.OrganizationID, StationID: actor.StationID,
		AppID: "image-sr", AppVersion: "0.1.2", Action: "install",
	}, nil, nil, false, nil, 1)

	// 2. Installed lifecycle actions: stop, start, restart, upgrade, force upgrade, remove (with purgeData=true!).
	enabled["image-sr"] = "0.1.3"
	if err := cat.RefreshMarket(ctx); err != nil {
		t.Fatal(err)
	}
	installedSR := &Installation{
		InstallationID: instID, AppID: "image-sr", AppVersion: "0.1.2",
		StationID: actor.StationID, OrganizationID: actor.OrganizationID,
		State: "installed", DesiredState: "running", Revision: 3,
	}
	rt.workloadState["image-sr"] = "running"
	verifyDispatch("stop", Command{
		RequestID: "req-stop", IdempotencyKey: "key-stop-00000001",
		OrganizationID: actor.OrganizationID, StationID: actor.StationID,
		AppID: "image-sr", AppVersion: "0.1.2", Action: "stop",
	}, installedSR, nil, false, nil, 1)

	verifyDispatch("restart", Command{
		RequestID: "req-restart", IdempotencyKey: "key-restart-00001",
		OrganizationID: actor.OrganizationID, StationID: actor.StationID,
		AppID: "image-sr", AppVersion: "0.1.2", Action: "restart",
	}, installedSR, nil, false, nil, 1)

	verifyDispatch("upgrade", Command{
		RequestID: "req-upgrade", IdempotencyKey: "key-upgrade-00001",
		OrganizationID: actor.OrganizationID, StationID: actor.StationID,
		AppID: "image-sr", AppVersion: "0.1.3", Action: "upgrade",
	}, installedSR, nil, false, nil, 2)

	forceBasisID := uuid.Must(uuid.NewV7()).String()
	verifyDispatch("force-upgrade", Command{
		RequestID: "req-force-upg", IdempotencyKey: "key-force-upg-001",
		OrganizationID: actor.OrganizationID, StationID: actor.StationID,
		AppID: "image-sr", AppVersion: "0.1.3", Action: "upgrade",
	}, installedSR, nil, false, &forceBasisID, 5)

	rt.workloadState["image-sr"] = "stopped"
	verifyDispatch("start", Command{
		RequestID: "req-start", IdempotencyKey: "key-start-0000001",
		OrganizationID: actor.OrganizationID, StationID: actor.StationID,
		AppID: "image-sr", AppVersion: "0.1.2", Action: "start",
	}, installedSR, nil, false, nil, 1)

	// Remove with PurgeData=true must still encode valid command-core prepared JSON!
	verifyDispatch("remove-purge", Command{
		PurgeData: true, RequestID: "req-remove-sr", IdempotencyKey: "key-remove-sr-001",
		OrganizationID: actor.OrganizationID, StationID: actor.StationID,
		AppID: "image-sr", AppVersion: "0.1.2", Action: "delete",
	}, installedSR, nil, true, nil, 1)

	// 3. Hub-disabled installed app (enabled=false -> 404 in Market) removed using persisted fallback Helm digests.
	installedFastH3 := &Installation{
		InstallationID: instID, AppID: "video-minimax-h3-fasth3", AppVersion: "0.1.3",
		StationID: actor.StationID, OrganizationID: actor.OrganizationID,
		State: "installed", DesiredState: "running", Revision: 10,
	}
	fallbackFastH3 := &catalog.Helm{
		OCIRef:          "oci://registry.verdantflare.ai/charts/video-minimax-h3-fasth3",
		ChartName:       "video-minimax-h3-fasth3",
		ManifestDigest:  "sha256:93c7778fb5ed4900842fe8679fef0a3e05714817c438f7886682280d95128b9d",
		PackageDigest:   "sha256:07fb018fdb93a2908998ffbe347dbf0e3ca60653ddd4937bac414652c1035326",
		TargetNamespace: "verdantflare-app",
		ReleaseName:     "video-minimax-h3-fasth3",
	}
	verifyDispatch("remove-hub-disabled", Command{
		RequestID: "req-remove-fasth3", IdempotencyKey: "key-remove-fasth3",
		OrganizationID: actor.OrganizationID, StationID: actor.StationID,
		AppID: "video-minimax-h3-fasth3", AppVersion: "0.1.3", Action: "delete",
	}, installedFastH3, fallbackFastH3, true, nil, 1)

	// 4. Residual failed installation (INSTALL_INCOMPLETE) with absent K8s workload removed via protocol 6.
	failedSwap := &Installation{
		InstallationID: instID, AppID: "video-minimax-h3-character-swap", AppVersion: "0.1.0",
		StationID: actor.StationID, OrganizationID: actor.OrganizationID,
		State: "failed", DesiredState: "running", Revision: 5,
	}
	verifyDispatch("remove-failed-absent", Command{
		RequestID: "req-remove-swap", IdempotencyKey: "key-remove-swap01",
		OrganizationID: actor.OrganizationID, StationID: actor.StationID,
		AppID: "video-minimax-h3-character-swap", AppVersion: "0.1.0", Action: "delete",
	}, failedSwap, nil, true, nil, appCenterAbsentDeleteSchemaVersion)
}

type noopOperatorDB struct {
	provisions []string
	revokes    []string
}

func (n *noopOperatorDB) Provision(_ context.Context, appID string) error {
	n.provisions = append(n.provisions, appID)
	return nil
}

func (n *noopOperatorDB) Revoke(_ context.Context, appID string, purge bool) error {
	tag := appID
	if purge {
		tag += ":purge"
	}
	n.revokes = append(n.revokes, tag)
	return nil
}

func TestSubmitAppCenterV2DatabaseLifecycleAndWorkerDispatch(t *testing.T) {
	svc, actor, _, _ := transitionDatabase(t)
	ctx := context.Background()

	// Remove transitionDatabase's seed installation so we start clean.
	if _, err := svc.Pool.Exec(ctx, `UPDATE station.app_installations SET state='removed'`); err != nil {
		t.Fatal(err)
	}

	enabled := map[string]string{
		"image-sr":                        "0.1.2",
		"video-minimax-h3-fasth3":         "0.1.3",
		"video-minimax-h3-character-swap": "0.1.0",
	}
	cat, srv := newTestMarketCatalogV2(t, enabled)
	defer srv.Close()

	rt := &v2RuntimeMock{
		workloadState: map[string]string{
			"image-sr":                        "absent",
			"video-minimax-h3-fasth3":         "absent",
			"video-minimax-h3-character-swap": "absent",
		},
		workloadUID: map[string]string{},
	}
	opDB := &noopOperatorDB{}
	svc.Catalog = cat
	svc.OperatorDB = opDB
	svc.AppCenterRuntime = rt
	svc.AppCenterAdmissionSource = &AppCenterAdmissionSource{Catalog: cat, Runtime: rt}

	cardRev := func(appID string) string {
		t.Helper()
		view, err := svc.AppCenterViewV2(ctx, actor, "req-view", nil)
		if err != nil {
			t.Fatalf("AppCenterViewV2: %v", err)
		}
		for _, item := range view.Items {
			if item.CardKey == appID {
				return item.Revision
			}
		}
		t.Fatalf("card %s not found in v2 view", appID)
		return ""
	}

	strPtr := func(s string) *string { return &s }
	boolPtr := func(b bool) *bool { return &b }

	// 1. Install image-sr via SubmitAppCenterV2 -> verify appcenter_operation_inputs written & DispatchOne calls ReconcileBound (nil legacy client proves constrained=true!).
	v012 := "0.1.2"
	acc, rej := svc.SubmitAppCenterV2(ctx, actor, appcenter.CommandRequestV2{
		SchemaVersion: 2, RequestID: "req-1", IdempotencyKey: "v2-key-install-sr-1",
		CardKey: "image-sr", Action: "install", ExpectedRevision: cardRev("image-sr"), TargetVersion: &v012,
	}, nil)
	if rej != nil || acc == nil {
		t.Fatalf("install rejected: %+v", rej)
	}
	var inputCount int
	if err := svc.Pool.QueryRow(ctx, `SELECT count(*) FROM station.appcenter_operation_inputs WHERE operation_id=$1`, acc.OperationID).Scan(&inputCount); err != nil || inputCount != 1 {
		t.Fatalf("expected appcenter_operation_inputs row for install, got count=%d err=%v", inputCount, err)
	}
	if found, err := svc.DispatchOne(ctx, nil); !found || err != nil {
		t.Fatalf("DispatchOne install failed: found=%v err=%v", found, err)
	}
	rt.workloadState["image-sr"] = "running"
	rt.workloadUID["image-sr"] = uuid.NewString()

	// 2. Stop -> Start -> Restart -> Upgrade -> Remove (purgeData=true) on image-sr.
	for _, step := range []struct {
		action    string
		targetVer *string
		nextState string
	}{
		{"stop", nil, "stopped"},
		{"start", nil, "running"},
		{"restart", nil, "running"},
	} {
		accStep, rejStep := svc.SubmitAppCenterV2(ctx, actor, appcenter.CommandRequestV2{
			SchemaVersion: 2, RequestID: "req-" + step.action, IdempotencyKey: "v2-key-" + step.action + "-sr001",
			CardKey: "image-sr", Action: step.action, ExpectedRevision: cardRev("image-sr"), TargetVersion: step.targetVer,
		}, nil)
		if rejStep != nil {
			t.Fatalf("%s rejected: %+v", step.action, rejStep)
		}
		if found, err := svc.DispatchOne(ctx, nil); !found || err != nil {
			t.Fatalf("DispatchOne %s failed: found=%v err=%v", step.action, found, err)
		}
		if accStep.OperationID == "" {
			t.Fatalf("%s empty operationId", step.action)
		}
		rt.workloadState["image-sr"] = step.nextState
	}

	enabled["image-sr"] = "0.1.3"
	if err := cat.RefreshMarket(ctx); err != nil {
		t.Fatal(err)
	}
	accUpg, rejUpg := svc.SubmitAppCenterV2(ctx, actor, appcenter.CommandRequestV2{
		SchemaVersion: 2, RequestID: "req-upg", IdempotencyKey: "v2-key-upgrade-sr1",
		CardKey: "image-sr", Action: "upgrade", ExpectedRevision: cardRev("image-sr"), TargetVersion: strPtr("0.1.3"),
	}, nil)
	if rejUpg != nil || accUpg == nil {
		t.Fatalf("upgrade rejected: %+v", rejUpg)
	}
	if found, err := svc.DispatchOne(ctx, nil); !found || err != nil {
		t.Fatalf("DispatchOne upgrade failed: found=%v err=%v", found, err)
	}

	accRemSR, rejRemSR := svc.SubmitAppCenterV2(ctx, actor, appcenter.CommandRequestV2{
		SchemaVersion: 2, RequestID: "req-rem-sr", IdempotencyKey: "v2-key-remove-sr01",
		CardKey: "image-sr", Action: "remove", ExpectedRevision: cardRev("image-sr"),
		Options: &appcenter.CommandOptionsV2{PurgeData: boolPtr(true)},
	}, nil)
	if rejRemSR != nil || accRemSR == nil {
		t.Fatalf("remove image-sr rejected: %+v", rejRemSR)
	}
	if found, err := svc.DispatchOne(ctx, nil); !found || err != nil {
		t.Fatalf("DispatchOne remove image-sr failed: found=%v err=%v", found, err)
	}
	rt.workloadState["image-sr"] = "absent"

	// 3. Install fasth3, then disable it in Hub (enabled=false -> 404), and verify remove still succeeds via persisted appcenter_operation_inputs!
	accFH, rejFH := svc.SubmitAppCenterV2(ctx, actor, appcenter.CommandRequestV2{
		SchemaVersion: 2, RequestID: "req-inst-fh", IdempotencyKey: "v2-key-install-fh1",
		CardKey: "video-minimax-h3-fasth3", Action: "install", ExpectedRevision: cardRev("video-minimax-h3-fasth3"), TargetVersion: strPtr("0.1.3"),
	}, nil)
	if rejFH != nil || accFH == nil {
		t.Fatalf("install fasth3 rejected: %+v", rejFH)
	}
	if found, err := svc.DispatchOne(ctx, nil); !found || err != nil {
		t.Fatalf("DispatchOne install fasth3 failed: found=%v err=%v", found, err)
	}
	rt.workloadState["video-minimax-h3-fasth3"] = "running"
	rt.workloadUID["video-minimax-h3-fasth3"] = uuid.NewString()

	delete(enabled, "video-minimax-h3-fasth3")
	freshCat, freshSrv := newTestMarketCatalogV2(t, enabled)
	defer freshSrv.Close()
	svc.Catalog = freshCat
	svc.AppCenterAdmissionSource.Catalog = freshCat

	accRemFH, rejRemFH := svc.SubmitAppCenterV2(ctx, actor, appcenter.CommandRequestV2{
		SchemaVersion: 2, RequestID: "req-rem-fh", IdempotencyKey: "v2-key-remove-fh01",
		CardKey: "video-minimax-h3-fasth3", Action: "remove", ExpectedRevision: cardRev("video-minimax-h3-fasth3"),
	}, nil)
	if rejRemFH != nil || accRemFH == nil {
		t.Fatalf("remove Hub-disabled fasth3 rejected: %+v", rejRemFH)
	}
	if found, err := svc.DispatchOne(ctx, nil); !found || err != nil {
		t.Fatalf("DispatchOne remove Hub-disabled fasth3 failed: found=%v err=%v", found, err)
	}

	// 4. Residual failed installation (K8s absent) converges cleanly to not_installed on remove!
	swapInstID := uuid.Must(uuid.NewV7()).String()
	if _, err := svc.Pool.Exec(ctx, `INSERT INTO station.app_installations(installation_id,created_by,organization_id,station_id,app_id,app_version,state) VALUES($1,$2,$3,$4,'video-minimax-h3-character-swap','0.1.0','failed')`,
		swapInstID, actor.UserID, actor.OrganizationID, svc.StationID); err != nil {
		t.Fatal(err)
	}
	accRemSwap, rejRemSwap := svc.SubmitAppCenterV2(ctx, actor, appcenter.CommandRequestV2{
		SchemaVersion: 2, RequestID: "req-rem-swap", IdempotencyKey: "v2-key-remove-swp1",
		CardKey: "video-minimax-h3-character-swap", Action: "remove", ExpectedRevision: cardRev("video-minimax-h3-character-swap"),
	}, nil)
	if rejRemSwap != nil || accRemSwap == nil {
		t.Fatalf("remove failed character-swap rejected: %+v", rejRemSwap)
	}
	if found, err := svc.DispatchOne(ctx, nil); !found || err != nil {
		t.Fatalf("DispatchOne remove failed character-swap failed: found=%v err=%v", found, err)
	}
	finalView, err := svc.AppCenterViewV2(ctx, actor, "req-final", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range finalView.Items {
		if item.CardKey == "video-minimax-h3-character-swap" && item.State != "not_installed" {
			t.Fatalf("expected character-swap to converge to not_installed, got %s", item.State)
		}
	}
}

func TestAppCenterViewV2CatalogMetadataChineseGroupsAndSorting(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/control/station/v2/apps.yaml":
			w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
			_, _ = w.Write([]byte(`schemaVersion: 2
generatedAt: "2026-12-09T00:00:00Z"
revision: rev-v2-order
apps:
  - appId: project
    displayName: 项目管理
    sortOrder: 10
    groupId: system
    brand: vf
    iconRef: ""
    version: 0.1.74
    description: 集中管理剧集项目、镜头与资产。
  - appId: speech-mcp
    displayName: Speech MCP
    sortOrder: 1
    groupId: music
    brand: vf
    iconRef: brand:vf
    version: 0.2.16
    description: 统一调用角色对白与旁白生成。
  - appId: music-mcp
    displayName: Music MCP
    sortOrder: 0
    groupId: music
    brand: vf
    iconRef: brand:vf
    version: 0.12.13
    description: 统一调用音乐生成、分轨与母带全流程。
  - appId: blender
    displayName: Blender
    sortOrder: 5
    groupId: desktop
    brand: blender
    iconRef: ""
    version: 0.1.25
    description: 3D 数字片场建模与渲染。
  - appId: chatgpt
    displayName: ChatGPT
    sortOrder: 20
    groupId: channel
    brand: vf
    iconRef: ""
    version: 0.1.24
    description: OpenAI 渠道管理。
  - appId: higgsfield
    displayName: Higgsfield
    sortOrder: 10
    groupId: channel
    brand: vf
    iconRef: brand:higgsfield
    version: 0.5.23
    description: 管理 Higgsfield 会员授权与用量记录。
  - appId: video-minimax-h3-character-swap
    displayName: MiniMax H3 · 角色换人
    sortOrder: 20
    groupId: video
    brand: minimax
    iconRef: ""
    version: 0.1.0
    description: 视频角色主体替换算子。
  - appId: video-mcp
    displayName: Video MCP
    sortOrder: 0
    groupId: video
    brand: vf
    iconRef: brand:vf
    version: 0.17.120
    description: 统一视频工具与渠道。
  - appId: image-sr
    displayName: Kandinsky ImageSR 2.0
    sortOrder: 15
    groupId: image
    brand: github
    iconRef: ""
    version: 0.1.2
    description: 4K 细节增强超分算子。
  - appId: image-mcp
    displayName: Image MCP
    sortOrder: 0
    groupId: image
    brand: vf
    iconRef: brand:vf
    version: 0.2.108
    description: 生成图像、编辑画面与局部重绘。
`))
		case strings.HasPrefix(r.URL.Path, "/api/control/station/v2/apps/"):
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/control/station/v2/apps/"), "/")
			if len(parts) == 3 && parts[1] == "versions" {
				appID, ver := parts[0], parts[2]
				man := appcenter.Digest([]string{"manifest", appID, ver})
				pkg := appcenter.Digest([]string{"package", appID, ver})
				_ = json.NewEncoder(w).Encode(map[string]any{
					"appId": appID, "version": ver, "status": "verified",
					"chart": map[string]any{
						"ociRef": "oci://registry.verdantflare.ai/charts/" + appID,
						"name": appID, "version": ver, "appVersion": ver,
						"manifestDigest": man, "packageDigest": pkg, "packageSizeBytes": 4096,
					},
				})
				return
			}
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cat, err := catalog.LoadMarket(context.Background(), catalog.MarketConfig{
		BaseURL: srv.URL, Token: "tok", HTTPClient: srv.Client(),
	}, nil)
	if err != nil {
		t.Fatalf("LoadMarket: %v", err)
	}

	stationID := uuid.Must(uuid.NewV7()).String()
	actor := identity.IdentityContext{
		UserID:         uuid.Must(uuid.NewV7()).String(),
		OrganizationID: uuid.Must(uuid.NewV7()).String(),
		StationID:      stationID,
		Roles:          []string{"admin"},
		Scopes:         []string{"app:read", "app:manage"},
	}

	catalogItems := make([]catalog.SnapshotItem, 0, len(cat.Entries()))
	for _, e := range cat.Entries() {
		catalogItems = append(catalogItems, catalog.SnapshotItem{
			Item:       catalog.Item{Entry: e, ModelStatus: "not_required"},
			Registered: true,
		})
	}
	// Simulate a Hub-disabled residual installed app ("video-minimax-h3-fasth3").
	instByApp := map[string]Installation{
		"video-minimax-h3-fasth3": {
			InstallationID: uuid.Must(uuid.NewV7()).String(),
			OrganizationID: actor.OrganizationID,
			StationID:      stationID,
			AppID:          "video-minimax-h3-fasth3",
			AppVersion:     "0.1.3",
			State:          "installed",
			DesiredState:   "running",
			Revision:       10,
		},
	}

	svc := &Service{StationID: stationID, Catalog: cat}
	view := svc.projectAppCenterViewV2(
		actor, "req-v2-order-test", nil,
		catalogItems, map[string]appstate.MemoryView{}, instByApp,
		map[string]opRowV2{}, map[string]opRowV2{}, nil,
	)

	// 1. Validate complete serialized ViewV2 against strict v2/view JSON Schema.
	rawView, err := json.Marshal(view)
	if err != nil {
		t.Fatalf("marshal ViewV2: %v", err)
	}
	var decoded appcenter.ViewV2
	if err := appcenter.Decode(bytes.NewReader(rawView), "v2/view", 1<<20, &decoded); err != nil {
		t.Fatalf("ViewV2 failed v2/view JSON Schema: %v\nJSON: %s", err, string(rawView))
	}

	// 2. Verify canonical Chinese group labels and ascending Order (no bogus "apps" group).
	wantGroups := []appcenter.GroupV2{
		{ID: "image", Label: "图像", Order: 10},
		{ID: "music", Label: "音乐", Order: 20},
		{ID: "video", Label: "视频", Order: 30},
		{ID: "channel", Label: "渠道管理", Order: 35},
		{ID: "desktop", Label: "创作工具", Order: 40},
		{ID: "system", Label: "系统", Order: 50},
	}
	if !reflect.DeepEqual(view.Groups, wantGroups) {
		t.Fatalf("view.Groups = %+v, want %+v", view.Groups, wantGroups)
	}

	// 3. Verify items strictly ordered by (groupOrder, sortOrder, display.Name, cardKey).
	var gotOrder []string
	byKey := map[string]appcenter.CardV2{}
	for _, it := range view.Items {
		if err := appcenter.ValidateCardV2Semantics(it); err != nil {
			t.Fatalf("card %s failed semantics: %v", it.CardKey, err)
		}
		gotOrder = append(gotOrder, it.CardKey)
		byKey[it.CardKey] = it
	}
	wantOrder := []string{
		"image-mcp", "image-sr",
		"music-mcp", "speech-mcp",
		"video-mcp", "video-minimax-h3-character-swap", "video-minimax-h3-fasth3",
		"higgsfield", "chatgpt",
		"blender",
		"project",
	}
	if !reflect.DeepEqual(gotOrder, wantOrder) {
		t.Fatalf("view.Items order = %v, want %v", gotOrder, wantOrder)
	}

	// 4. Verify iconRef fallback (never nil/empty) and full Hub descriptions.
	for appID, wantIcon := range map[string]string{
		"image-mcp":                       "brand:vf",
		"image-sr":                        "brand:github",
		"music-mcp":                       "brand:vf",
		"video-minimax-h3-character-swap": "brand:minimax",
		"video-minimax-h3-fasth3":         "brand:minimax",
		"higgsfield":                      "brand:higgsfield",
		"chatgpt":                         "brand:chatgpt",
		"blender":                         "brand:blender",
		"project":                         "brand:vf",
	} {
		card := byKey[appID]
		if card.Display.IconRef == nil || *card.Display.IconRef != wantIcon {
			t.Fatalf("%s iconRef = %v, want %q", appID, card.Display.IconRef, wantIcon)
		}
	}
	if got := byKey["image-sr"].Display.Description; got != "4K 细节增强超分算子。" {
		t.Fatalf("image-sr description = %q, want Hub description", got)
	}
	if got := byKey["music-mcp"].Display.Description; got != "统一调用音乐生成、分轨与母带全流程。" {
		t.Fatalf("music-mcp description = %q, want Hub description", got)
	}
}

func TestProjectAppCenterViewV2StopTimeoutConvergesWithoutSSE(t *testing.T) {
	stationID := uuid.Must(uuid.NewV7()).String()
	instID := uuid.Must(uuid.NewV7()).String()
	actor := identity.IdentityContext{
		UserID:         uuid.Must(uuid.NewV7()).String(),
		OrganizationID: uuid.Must(uuid.NewV7()).String(),
		StationID:      stationID,
		Roles:          []string{"admin"},
		Scopes:         []string{"app:read", "app:manage"},
	}
	catalogItems := []catalog.SnapshotItem{{
		Item:       catalog.Item{Entry: catalog.Entry{AppID: "image-sr", DisplayName: "ImageSR", GroupID: "image", Brand: "vf", Version: "0.2.0"}, ModelStatus: "not_required"},
		Registered: true,
	}}
	instByApp := map[string]Installation{
		"image-sr": {
			InstallationID: instID,
			OrganizationID: actor.OrganizationID,
			StationID:      stationID,
			AppID:          "image-sr",
			AppVersion:     "0.2.0",
			State:          "installed",
			DesiredState:   "stopped",
			Revision:       3,
		},
	}
	errCode := "OPERATION_TIMEOUT"
	errMsg := "stop timed out waiting for active GPU lease"
	lastByApp := map[string]opRowV2{
		"image-sr": {
			OperationID:  uuid.Must(uuid.NewV7()).String(),
			AppID:        "image-sr",
			Action:       "stop",
			Status:       "failed",
			Phase:        "stopping",
			ErrorCode:    &errCode,
			ErrorMessage: &errMsg,
			UpdatedAt:    time.Date(2026, 12, 10, 7, 1, 0, 0, time.UTC),
		},
	}
	svc := &Service{StationID: stationID}

	// Phase 1: 0 SSE subscribers (syncHub == nil), workload still running/draining -> abnormal / STOP_FAILED.
	drainingViews := map[string]appstate.MemoryView{
		instID: {Runtime: appstate.Runtime{Quality: "known", State: "ready", ReasonCode: "READY"}},
	}
	v1 := svc.projectAppCenterViewV2(actor, "req-stop-draining", nil, catalogItems, drainingViews, instByApp, nil, lastByApp, nil)
	if len(v1.Items) != 1 || v1.Items[0].State != "abnormal" || v1.Items[0].StateReason == nil || *v1.Items[0].StateReason != "STOP_FAILED" {
		t.Fatalf("while workload is still running, timed-out stop must be abnormal/STOP_FAILED: %+v", v1.Items)
	}

	// Phase 2: 0 SSE subscribers (syncHub == nil), Runtime StoppedConvergence scaled workload to 0 and collector reported stopped -> converges to stopped + lastOperation.result=timed_out.
	stoppedViews := map[string]appstate.MemoryView{
		instID: {Runtime: appstate.Runtime{Quality: "known", State: "stopped", ReasonCode: "SCALED_TO_ZERO"}},
	}
	v2 := svc.projectAppCenterViewV2(actor, "req-stop-converged", nil, catalogItems, stoppedViews, instByApp, nil, lastByApp, nil)
	if len(v2.Items) != 1 || v2.Items[0].State != "stopped" || v2.Items[0].StateReason != nil {
		t.Fatalf("after collector reports stopped (0 SSE subscribers), card must converge to stopped: %+v", v2.Items)
	}
	if v2.Items[0].LastOperation == nil || v2.Items[0].LastOperation.Action != "stop" || v2.Items[0].LastOperation.Result != "timed_out" {
		t.Fatalf("converged card must preserve timed_out stop lastOperation: %+v", v2.Items[0].LastOperation)
	}
	if err := appcenter.ValidateCardV2Semantics(v2.Items[0]); err != nil {
		t.Fatalf("converged card failed semantics: %v", err)
	}
}

func TestProjectAppCenterViewV2IdentityConflictProjectsBindingConflict(t *testing.T) {
	stationID := uuid.Must(uuid.NewV7()).String()
	instID := uuid.Must(uuid.NewV7()).String()
	actor := identity.IdentityContext{
		UserID:         uuid.Must(uuid.NewV7()).String(),
		OrganizationID: uuid.Must(uuid.NewV7()).String(),
		StationID:      stationID,
		Roles:          []string{"admin"},
		Scopes:         []string{"app:read", "app:manage"},
	}
	catalogItems := []catalog.SnapshotItem{{
		Item:       catalog.Item{Entry: catalog.Entry{AppID: "world-dlss5", DisplayName: "DLSS 5", GroupID: "system", Brand: "vf", Version: "0.1.3"}, ModelStatus: "not_required"},
		Registered: true,
	}}
	instByApp := map[string]Installation{
		"world-dlss5": {
			InstallationID: instID,
			OrganizationID: actor.OrganizationID,
			StationID:      stationID,
			AppID:          "world-dlss5",
			AppVersion:     "0.1.3",
			State:          "installed",
			DesiredState:   "running",
			Revision:       2,
		},
	}
	svc := &Service{StationID: stationID}

	for _, reasonCode := range []string{"IDENTITY_CONFLICT", "MULTIPLE_WORKLOAD_BINDINGS"} {
		views := map[string]appstate.MemoryView{
			instID: {Runtime: appstate.Runtime{Quality: "unknown", State: "unknown", ReasonCode: reasonCode}},
		}
		view := svc.projectAppCenterViewV2(actor, "req-binding-conflict-"+reasonCode, nil, catalogItems, views, instByApp, nil, nil, nil)
		rawView, err := json.Marshal(view)
		if err != nil {
			t.Fatalf("marshal ViewV2 (%s): %v", reasonCode, err)
		}
		var decoded appcenter.ViewV2
		if err := appcenter.Decode(bytes.NewReader(rawView), "v2/view", 1<<20, &decoded); err != nil {
			t.Fatalf("ViewV2 (%s) failed v2/view JSON Schema: %v\nJSON: %s", reasonCode, err, string(rawView))
		}
		if len(view.Items) != 1 {
			t.Fatalf("expected 1 card (%s), got %d", reasonCode, len(view.Items))
		}
		card := view.Items[0]
		if err := appcenter.ValidateCardV2Semantics(card); err != nil {
			t.Fatalf("card (%s) failed semantics: %v", reasonCode, err)
		}
		if card.State != "abnormal" || card.StateReason == nil || *card.StateReason != "BINDING_CONFLICT" {
			t.Fatalf("reasonCode=%s projected state=%q stateReason=%v, want abnormal/BINDING_CONFLICT", reasonCode, card.State, card.StateReason)
		}
		hasRestart := false
		openEnabled := false
		var actionSpecs []string
		for i := range card.Actions {
			a := &card.Actions[i]
			if a.Kind == "restart" {
				hasRestart = true
			}
			if a.Kind == "open" && a.Enabled {
				openEnabled = true
			}
			if a.Enabled {
				actionSpecs = append(actionSpecs, a.Kind+":"+a.Variant+":"+a.Placement)
			}
		}
		if hasRestart {
			t.Fatalf("reasonCode=%s must not project generic restart action: %+v", reasonCode, card.Actions)
		}
		if openEnabled {
			t.Fatalf("reasonCode=%s must not project an enabled open action: %+v", reasonCode, card.Actions)
		}
		wantEnabled := []string{"install:adopt:primary", "remove:default:menu"}
		if !reflect.DeepEqual(actionSpecs, wantEnabled) || len(card.Actions) != 2 {
			t.Fatalf("reasonCode=%s actions = %+v (enabled=%v), want exactly %v", reasonCode, card.Actions, actionSpecs, wantEnabled)
		}
	}
}
