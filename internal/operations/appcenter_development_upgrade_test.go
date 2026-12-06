package operations

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/appcenter"
	"github.com/verdantflarehub/verdantflare-station-core/internal/catalog"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	pb "github.com/verdantflarehub/verdantflare-station-core/internal/runtimev1"
)

func TestDevelopmentUpgradeProjectionAndAdmission(t *testing.T) {
	ctx := context.Background()
	actor := identity.IdentityContext{
		StationID:      "01980000-0000-7000-8000-000000000001",
		OrganizationID: "01980000-0000-7000-8000-000000000002",
		Roles:          []string{"admin"}, Scopes: []string{"app:read", "app:manage"},
	}
	installed := Installation{
		StationID: actor.StationID, OrganizationID: actor.OrganizationID,
		InstallationID: "01980000-0000-7000-8000-000000000003", Revision: 19,
		AppID: "world-mcp", AppVersion: "0.1.9", State: "installed",
	}
	initial := DevelopmentUpgrade{
		StationID: actor.StationID, OrganizationID: actor.OrganizationID, InstallationID: installed.InstallationID,
		InstallationRevision: installed.Revision, AppID: installed.AppID,
		InstalledVersion: "0.1.9", CandidateVersion: "0.1.10",
		ManifestDigest: "sha256:" + strings.Repeat("a", 64), PackageDigest: "sha256:" + strings.Repeat("b", 64),
	}
	raw, err := json.Marshal(initial)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := ParseDevelopmentUpgrade(string(raw), actor.StationID)
	if err != nil || *grant != initial {
		t.Fatal(grant, err)
	}
	if _, err := ParseDevelopmentUpgrade(string(raw), "wrong-station"); err == nil {
		t.Fatal("accepted a grant copied from another Station")
	}
	if _, err := ParseDevelopmentUpgrade(strings.Replace(string(raw), `"appId":`, `"appId":"other","appId":`, 1), actor.StationID); err == nil {
		t.Fatal("duplicate JSON field accepted")
	}

	var baselineAuthorized, targetChanged atomic.Bool
	baselineAuthorized.Store(true)
	image := "registry.example/app:world-mcp-v0.1.10"
	prefix := "/api/control/station/v2/apps/world-mcp/versions/"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/control/station/v2/apps.yaml":
			fmt.Fprint(w, `{"schemaVersion":2,"items":[{"appId":"world-mcp","displayName":"World MCP","brand":"vf","groupId":"system","version":"0.1.9"}]}`)
		case prefix + "0.1.9", prefix + "0.1.10":
			version := strings.TrimPrefix(r.URL.Path, prefix)
			digest := grant.PackageDigest
			if version == grant.CandidateVersion && targetChanged.Load() {
				digest = "sha256:" + strings.Repeat("c", 64)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"appId": grant.AppID, "version": version, "status": "verified",
				"chart": map[string]any{
					"ociRef": "oci://registry.verdantflare.ai/charts/world-mcp", "name": grant.AppID,
					"appVersion": version, "version": version, "manifestDigest": grant.ManifestDigest,
					"packageDigest": digest, "packageSizeBytes": 4096,
				},
				"images": []catalog.Image{{Component: "server", Image: image}},
			})
		case prefix + "0.1.9/install-grant/" + actor.OrganizationID:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"appId": grant.AppID, "version": grant.InstalledVersion, "allowed": baselineAuthorized.Load(),
			})
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer server.Close()
	cat, err := catalog.LoadMarket(ctx, catalog.MarketConfig{BaseURL: server.URL, Token: "test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	runtime := &admissionRuntime{uid: uuid.NewString()}
	runtime.change = func(obs *pb.AppCenterObservation) {
		obs.SchemaVersion, obs.State, obs.WorkloadUid = 2, "running", runtime.uid
	}
	source := &AppCenterAdmissionSource{Catalog: cat, Runtime: runtime, DevelopmentUpgrade: grant}
	entry, _ := cat.Entry(installed.AppID)
	now := time.Now()
	fact := appcenter.Fact{
		AppID: installed.AppID, Origin: "installation", InstallationQuality: "known",
		Installation: &appcenter.Installation{
			InstallationID: installed.InstallationID, Revision: installed.Revision, AppVersion: installed.AppVersion, State: installed.State,
		},
		Operation: appcenter.Operation{Quality: "known"},
		Service:   appcenter.Service{State: "ready", Quality: "known", WorkloadUID: &runtime.uid, ObservedAt: &now},
		Catalog: &catalog.Item{Entry: entry, Deployment: catalog.Observation{
			UID: runtime.uid, ObservedAt: now, Images: []catalog.Image{{Component: "server", Image: image}},
			Ownership: map[string]string{"station.verdantflare.com/template-hash": strings.Repeat("b", 64)},
		}},
	}
	foreign := actor
	foreign.OrganizationID = uuid.NewString()
	foreignFact := fact
	source.projectCandidate(ctx, foreign, &foreignFact, false, now)
	if foreignFact.Catalog.Version != installed.AppVersion || len(foreignFact.Lifecycle.Candidates) != 0 {
		t.Fatal("candidate projected to another organization")
	}
	source.projectCandidate(ctx, actor, &fact, false, now)
	candidates := fact.Lifecycle.Candidates
	if fact.Catalog.Version != grant.CandidateVersion || len(candidates) != 1 ||
		!candidates[0].Enabled || candidates[0].Kind != "upgrade" || runtime.calls != 0 {
		t.Fatalf("wrong projection: version=%s candidates=%+v inspections=%d", fact.Catalog.Version, candidates, runtime.calls)
	}
	unchanged, _ := cat.Entry(installed.AppID)
	if unchanged.Version != installed.AppVersion {
		t.Fatal("development grant changed the shared catalog")
	}

	command := admissionCommand(actor, installed, "upgrade")
	command.AppVersion = grant.CandidateVersion
	result, err := source.Read(ctx, actor, command, &installed)
	if err != nil || result.Execution.PolicyRevision != fact.Lifecycle.PolicyRevision ||
		result.Execution.DevelopmentGrant == "" || result.Execution.TemplateDigest != grant.PackageDigest ||
		result.Execution.ReleaseDigest != grant.ManifestDigest || runtime.calls != 1 {
		t.Fatal(result, err, runtime.calls)
	}
	assertDenied := func(actor identity.IdentityContext, command Command, installed *Installation, want error) {
		t.Helper()
		_, err := source.Read(ctx, actor, command, installed)
		if !errors.Is(err, want) || runtime.calls != 1 {
			t.Fatal("denied request reached Runtime or returned the wrong outcome", err, runtime.calls)
		}
	}
	stale := installed
	stale.Revision++
	assertDenied(actor, command, &stale, ErrAppCenterBinding)
	install := command
	install.Action = "install"
	assertDenied(actor, install, nil, identity.Denied)
	baselineAuthorized.Store(false)
	assertDenied(actor, command, &installed, identity.Denied)
	baselineAuthorized.Store(true)
	targetChanged.Store(true)
	assertDenied(actor, command, &installed, appcenter.ErrUnavailable)
	source.DevelopmentUpgrade = nil
	assertDenied(actor, command, &installed, ErrAppCenterBinding)
}
