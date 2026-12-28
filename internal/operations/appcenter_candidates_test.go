package operations

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/verdantflarehub/verdantflare-station-core/internal/appcenter"
	"github.com/verdantflarehub/verdantflare-station-core/internal/catalog"
)

func TestAppCenterCandidatesUseLocalEvidence(t *testing.T) {
	for _, variant := range []string{"start", "stop", "restart", "degraded-stop", "install", "runtime-offline", "template-mismatch", "uid-mismatch", "missing-catalog", "stale", "foreign", "blocking", "policy-withdrawn", "runtime-unconfigured", "cancelled"} {
		t.Run(variant, func(t *testing.T) {
			s, actor, installed, policy, runtime := admissionFixture(t)
			now := time.Now()
			if variant == "stop" || variant == "restart" || variant == "degraded-stop" {
				policy.Actions = []string{"start", "install", "stop", "restart"}
				writeCommandPolicies(t, s, true, []AppCenterReleasePolicy{policy})
			}
			command := admissionCommand(actor, installed, "start")
			execution, err := s.resolve(context.Background(), actor, command, &installed)
			if err != nil {
				t.Fatal(err)
			}
			kind := "start"
			fact := appcenter.Fact{CardKey: "installation:" + installed.InstallationID, AppID: installed.AppID,
				Installation: &appcenter.Installation{InstallationID: installed.InstallationID, Revision: installed.Revision, AppVersion: installed.AppVersion, State: "installed"},
				Service:      appcenter.Service{State: "stopped", ObservedAt: &now, WorkloadUID: &runtime.uid}, Operation: appcenter.Operation{},
				Catalog: &catalog.Item{Entry: catalog.Entry{Version: installed.AppVersion, Namespace: "apps", WorkloadName: installed.AppID}, Deployment: catalog.Observation{UID: runtime.uid, Ownership: map[string]string{"station.verdantflare.com/template-hash": strings.TrimPrefix(execution.TemplateDigest, "sha256:")}}}}
			want := false
			switch variant {
			case "start":
				want = true
			case "stop":
				kind, fact.Service.State = "stop", "ready"
				want = true
			case "restart":
				kind, fact.Service.State = "restart", "ready"
				want = true
			case "degraded-stop":
				kind, fact.Service.State = "stop", "degraded"
				want = true
			case "install":
				kind, fact.CardKey, fact.Installation, fact.Service.State, fact.Service.WorkloadUID = "install", "catalog:"+installed.AppID, nil, "absent", nil
				want = true
			case "runtime-offline":
				runtime.err = errors.New("offline")
				want = true
			case "template-mismatch":
				fact.Catalog.Deployment.Ownership["station.verdantflare.com/template-hash"] = "!invalid"
			case "uid-mismatch":
				fact.Catalog.Deployment.UID = "different"
			case "missing-catalog":
				fact.Catalog = nil
			case "stale":
				at := now.Add(-15 * time.Second)
				fact.Service.ObservedAt = &at
			case "blocking":
				fact.Operation = appcenter.Operation{CanRead: true, Status: appcenter.Text("running")}
			case "policy-withdrawn":
				writeCommandPolicies(t, s, false, []AppCenterReleasePolicy{policy})
			case "runtime-unconfigured":
				s.Runtime = nil
			}
			fact.Lifecycle.Candidates = []appcenter.Candidate{{Kind: kind, AppVersion: installed.AppVersion}}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if variant == "cancelled" {
				cancel()
			}
			s.projectCandidate(ctx, actor, &fact, variant == "foreign", now)
			if runtime.calls != 0 || fact.Lifecycle.Candidates[0].Enabled != want {
				t.Fatal("candidate depended on live Runtime or ignored evidence", runtime.calls, fact.Lifecycle.Candidates[0])
			}
			if variant == "runtime-offline" {
				if _, err := s.Read(context.Background(), actor, command, &installed); err == nil || runtime.calls != 1 {
					t.Fatal("command admission skipped live preflight")
				}
			}
		})
	}
}

func TestAppCenterDiscardsUpgradeBelowObservedImage(t *testing.T) {
	source, actor, installed, _, runtime := admissionFixture(t)
	now := time.Now()
	target := catalog.Image{Component: "gateway", Image: "registry.example/app:google-flow-v0.3.13"}
	for _, test := range []struct {
		name, uid, image string
		wantCandidate    bool
		staleObservation bool
	}{
		{"older candidate", runtime.uid, "registry.example/app:google-flow-v0.3.14", false, false},
		{"same image reconciliation", runtime.uid, target.Image, true, false},
		{"forward upgrade", runtime.uid, "registry.example/app:google-flow-v0.3.12", true, false},
		{"different image family", runtime.uid, "registry.example/app:other-v0.3.14", true, false},
		{"stale workload identity", "different-uid", "registry.example/app:google-flow-v0.3.14", true, false},
		{"different observation time", runtime.uid, "registry.example/app:google-flow-v0.3.14", true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			observedAt := now
			if test.staleObservation {
				observedAt = now.Add(-time.Second)
			}
			fact := appcenter.Fact{CardKey: "installation:" + installed.InstallationID, AppID: installed.AppID,
				Installation: &appcenter.Installation{InstallationID: installed.InstallationID, AppVersion: "0.3.12", State: "installed"},
				Operation:    appcenter.Operation{},
				Service:      appcenter.Service{State: "ready", ObservedAt: &now, WorkloadUID: &runtime.uid},
				Catalog: &catalog.Item{Entry: catalog.Entry{Version: "0.3.13", Helm: &catalog.Helm{}, Images: []catalog.Image{target}},
					Deployment: catalog.Observation{UID: test.uid, ObservedAt: observedAt, Images: []catalog.Image{{Component: target.Component, Image: test.image}}}},
				Lifecycle: appcenter.Lifecycle{Candidates: []appcenter.Candidate{{Kind: "upgrade", AppVersion: "0.3.13"}, {Kind: "stop", AppVersion: "0.3.12"}}},
			}
			source.projectCandidate(context.Background(), actor, &fact, false, now)
			hasUpgrade, hasStop := false, false
			for _, candidate := range fact.Lifecycle.Candidates {
				hasUpgrade = hasUpgrade || candidate.Kind == "upgrade"
				hasStop = hasStop || candidate.Kind == "stop"
			}
			if hasUpgrade != test.wantCandidate || !hasStop || runtime.calls != 0 {
				t.Fatalf("unexpected projected candidates: %+v, runtime calls %d", fact.Lifecycle.Candidates, runtime.calls)
			}
		})
	}
}
