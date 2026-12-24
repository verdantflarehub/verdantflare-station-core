package appcenter

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAppCenterV2ContractFixtures(t *testing.T) {
	base := filepath.Join("testdata", "v2")

	// 1. Valid view fixture must pass schema + semantic validation.
	viewRaw, err := os.ReadFile(filepath.Join(base, "view.json"))
	if err != nil {
		t.Fatalf("read view.json: %v", err)
	}
	var view ViewV2
	if err := Decode(bytes.NewReader(viewRaw), "v2/view", 1<<20, &view); err != nil {
		t.Fatalf("valid v2 view rejected: %v", err)
	}
	if len(view.Items) != 6 {
		t.Fatalf("expected 6 cards in view fixture, got %d", len(view.Items))
	}
	for _, card := range view.Items {
		if err := ValidateCardV2Semantics(card); err != nil {
			t.Fatalf("valid fixture card %s failed semantic check: %v", card.CardKey, err)
		}
	}

	// 2. Invalid cards fixture: every entry must be rejected by schema or semantics.
	invalidRaw, err := os.ReadFile(filepath.Join(base, "cards-invalid.json"))
	if err != nil {
		t.Fatalf("read cards-invalid.json: %v", err)
	}
	var invalidDoc struct {
		Invalid []json.RawMessage `json:"invalid"`
	}
	if err := json.Unmarshal(invalidRaw, &invalidDoc); err != nil {
		t.Fatalf("unmarshal cards-invalid.json: %v", err)
	}
	if len(invalidDoc.Invalid) != 8 {
		t.Fatalf("expected 8 invalid card fixtures, got %d", len(invalidDoc.Invalid))
	}
	for i, raw := range invalidDoc.Invalid {
		var card CardV2
		schemaErr := Decode(bytes.NewReader(raw), "v2/card", 1<<20, &card)
		if schemaErr == nil {
			if semErr := ValidateCardV2Semantics(card); semErr == nil {
				t.Fatalf("invalid card fixture[%d] was unexpectedly accepted", i)
			}
		}
	}

	// 3. Events fixture: valid must pass, invalid must fail.
	eventsRaw, err := os.ReadFile(filepath.Join(base, "events.json"))
	if err != nil {
		t.Fatalf("read events.json: %v", err)
	}
	var eventsDoc struct {
		Valid   []json.RawMessage `json:"valid"`
		Invalid []json.RawMessage `json:"invalid"`
	}
	if err := json.Unmarshal(eventsRaw, &eventsDoc); err != nil {
		t.Fatalf("unmarshal events.json: %v", err)
	}
	for i, raw := range eventsDoc.Valid {
		var out map[string]any
		if err := Decode(bytes.NewReader(raw), "v2/events", 1<<20, &out); err != nil {
			t.Fatalf("valid event[%d] rejected: %v", i, err)
		}
	}
	for i, raw := range eventsDoc.Invalid {
		var out map[string]any
		if err := Decode(bytes.NewReader(raw), "v2/events", 1<<20, &out); err == nil {
			t.Fatalf("invalid event[%d] was unexpectedly accepted", i)
		}
	}

	// 4. Commands fixture: valid requests/responses must pass, invalid must fail.
	cmdRaw, err := os.ReadFile(filepath.Join(base, "commands.json"))
	if err != nil {
		t.Fatalf("read commands.json: %v", err)
	}
	var cmdDoc struct {
		Requests struct {
			Valid   []json.RawMessage `json:"valid"`
			Invalid []json.RawMessage `json:"invalid"`
		} `json:"requests"`
		Responses struct {
			Valid   []json.RawMessage `json:"valid"`
			Invalid []json.RawMessage `json:"invalid"`
		} `json:"responses"`
	}
	if err := json.Unmarshal(cmdRaw, &cmdDoc); err != nil {
		t.Fatalf("unmarshal commands.json: %v", err)
	}
	for i, raw := range cmdDoc.Requests.Valid {
		var req CommandRequestV2
		if err := Decode(bytes.NewReader(raw), "v2/command-request", 1<<20, &req); err != nil {
			t.Fatalf("valid command request[%d] rejected: %v", i, err)
		}
	}
	for i, raw := range cmdDoc.Requests.Invalid {
		var req CommandRequestV2
		if err := Decode(bytes.NewReader(raw), "v2/command-request", 1<<20, &req); err == nil {
			t.Fatalf("invalid command request[%d] unexpectedly accepted", i)
		}
	}
	for i, raw := range cmdDoc.Responses.Valid {
		var resp map[string]any
		if err := Decode(bytes.NewReader(raw), "v2/command-response", 1<<20, &resp); err != nil {
			t.Fatalf("valid command response[%d] rejected: %v", i, err)
		}
	}
	for i, raw := range cmdDoc.Responses.Invalid {
		var resp map[string]any
		if err := Decode(bytes.NewReader(raw), "v2/command-response", 1<<20, &resp); err == nil {
			t.Fatalf("invalid command response[%d] unexpectedly accepted", i)
		}
	}
}

func TestProjectCardV2StatesAndRules(t *testing.T) {
	baseDisplay := DisplayV2{
		Name: "ImageSR", Description: "Super Resolution", GroupID: "image", PublisherID: "verdantflare",
	}

	// Single transient probe failure must NOT flip running -> abnormal.
	runningCard := ProjectCardV2(CardV2Input{
		CardKey: "image-sr", AppID: "image-sr", Display: baseDisplay,
		Installed: true, InstallationState: "installed", InstalledVersion: "1.0.0", CandidateVersion: "1.0.0",
		DesiredState: "running", ProbeHealthy: false, ConsecutiveProbeFails: 1, CanManage: true,
		IsModelApp: true, StopGateEnabled: false,
	})
	if runningCard.State != "running" {
		t.Fatalf("expected running on 1 transient probe fail, got %s", runningCard.State)
	}
	// Stop must be hidden on model app when StopGateEnabled is false (§9.5).
	for _, a := range runningCard.Actions {
		if a.Kind == "stop" {
			t.Fatal("stop action must be hidden on model app before stop gate is enabled")
		}
	}

	// Two consecutive probe failures flip to abnormal / PROBE_FAILED with D1 Option A (open=primary, restart=inline).
	probeFailedCard := ProjectCardV2(CardV2Input{
		CardKey: "image-sr", AppID: "image-sr", Display: baseDisplay,
		Installed: true, InstallationState: "installed", InstalledVersion: "1.0.0", CandidateVersion: "1.0.0",
		DesiredState: "running", ProbeHealthy: false, ConsecutiveProbeFails: 2, CanManage: true,
	})
	if probeFailedCard.State != "abnormal" || probeFailedCard.StateReason == nil || *probeFailedCard.StateReason != "PROBE_FAILED" {
		t.Fatalf("expected abnormal/PROBE_FAILED, got %s/%v", probeFailedCard.State, probeFailedCard.StateReason)
	}
	if err := ValidateCardV2Semantics(probeFailedCard); err != nil {
		t.Fatalf("probeFailedCard failed semantics: %v", err)
	}
	raw, _ := json.Marshal(probeFailedCard)
	var decoded CardV2
	if err := Decode(bytes.NewReader(raw), "v2/card", 1<<20, &decoded); err != nil {
		t.Fatalf("projected abnormal card failed v2/card schema: %v", err)
	}

	// Stopped card: D1 Option A -> open=primary, start=inline.
	stoppedCard := ProjectCardV2(CardV2Input{
		CardKey: "image-sr", AppID: "image-sr", Display: baseDisplay,
		Installed: true, InstallationState: "installed", InstalledVersion: "1.0.0", CandidateVersion: "1.0.0",
		DesiredState: "stopped", CanManage: true,
	})
	if stoppedCard.State != "stopped" || len(stoppedCard.Actions) < 2 || stoppedCard.Actions[0].Kind != "open" || stoppedCard.Actions[0].Placement != "primary" || stoppedCard.Actions[1].Kind != "start" || stoppedCard.Actions[1].Placement != "inline" {
		t.Fatalf("stopped card violates D1 Option A: %+v", stoppedCard.Actions)
	}

	// Unconfirmed installations (pending first-time install, failed INSTALL_INCOMPLETE, unbound BINDING_CONFLICT)
	// must NOT fabricate installedVersion so My Apps excludes them and schema validation passes.
	pendingInstall := ProjectCardV2(CardV2Input{
		CardKey: "image-sr", AppID: "image-sr", Display: baseDisplay,
		Installed: true, InstallationState: "pending", InstalledVersion: "1.0.0", CandidateVersion: "1.0.0",
		DesiredState: "running", HasActiveOperation: true,
		ActiveOp: &ProgressV2{
			OperationID: "01937a2b-0000-7000-8000-000000000077", Verb: "installing", StepIndex: 1, Step: "downloading",
			DownloadedBytes: 0, StartedAt: "2026-12-10T05:00:00Z", DeadlineAt: "2026-12-10T05:30:00Z",
		},
		CanManage: true,
	})
	if pendingInstall.State != "processing" || pendingInstall.InstalledVersion != nil || pendingInstall.DesiredState != nil || len(pendingInstall.Actions) != 0 {
		t.Fatalf("first-time pending install must have installedVersion=nil, desiredState=nil, actions=[]: %+v", pendingInstall)
	}
	assertCardSchemaV2(t, pendingInstall)

	failedInstall := ProjectCardV2(CardV2Input{
		CardKey: "image-sr", AppID: "image-sr", Display: baseDisplay,
		Installed: true, InstallationState: "failed", InstalledVersion: "1.0.0", CandidateVersion: "1.0.0",
		DesiredState: "running", CanManage: true,
	})
	if failedInstall.State != "abnormal" || failedInstall.StateReason == nil || *failedInstall.StateReason != "INSTALL_INCOMPLETE" || failedInstall.InstalledVersion != nil {
		t.Fatalf("INSTALL_INCOMPLETE must not fabricate installedVersion: %+v", failedInstall)
	}
	assertCardSchemaV2(t, failedInstall)

	conflictCard := ProjectCardV2(CardV2Input{
		CardKey: "image-sr", AppID: "image-sr", Display: baseDisplay,
		Installed: false, BindingConflict: true, CandidateVersion: "1.0.0", CanManage: true,
	})
	if conflictCard.State != "abnormal" || conflictCard.StateReason == nil || *conflictCard.StateReason != "BINDING_CONFLICT" || conflictCard.InstalledVersion != nil || conflictCard.DesiredState == nil {
		t.Fatalf("unbound BINDING_CONFLICT must satisfy abnormal desiredState schema with installedVersion=nil: %+v", conflictCard)
	}
	assertCardSchemaV2(t, conflictCard)

	// ProjectLastOperationV2: failed + OPERATION_TIMEOUT -> timed_out.
	last := ProjectLastOperationV2("01937a2b-0000-7000-8000-000000000009", "stop", "failed", "OPERATION_TIMEOUT", "operation timed out", time.Date(2026, 12, 8, 6, 0, 0, 0, time.UTC))
	if last == nil || last.Result != "timed_out" || last.Action != "stop" {
		t.Fatalf("expected timed_out projection, got %+v", last)
	}
}

func TestCanonicalGroupsIconFallbackAndViewRevisionInvarianceV2(t *testing.T) {
	wantGroups := []struct {
		id    string
		label string
		order int
	}{
		{"image", "图像", 10},
		{"music", "音乐", 20},
		{"video", "视频", 30},
		{"channel", "渠道管理", 35},
		{"desktop", "创作工具", 40},
		{"system", "系统", 50},
	}
	for _, tc := range wantGroups {
		g, ok := CanonicalGroupV2(tc.id)
		if !ok || g.ID != tc.id || g.Label != tc.label || g.Order != tc.order {
			t.Fatalf("CanonicalGroupV2(%q) = (%+v, %v), want (%s, %s, %d)", tc.id, g, ok, tc.id, tc.label, tc.order)
		}
	}
	nonStd := NonCanonicalGroupV2("custom", 0)
	if nonStd.Order < 1000 {
		t.Fatalf("expected non-canonical group order >= 1000, got %d", nonStd.Order)
	}

	for _, tc := range []struct {
		raw, appID, brand, want string
	}{
		{"brand:higgsfield", "higgsfield", "vf", "brand:higgsfield"},
		{"", "chatgpt", "vf", "brand:chatgpt"},
		{"", "google-flow", "vf", "brand:google"},
		{"", "blender", "vf", "brand:blender"},
		{"", "comfyui", "vf", "brand:comfyui"},
		{"", "image-sr", "github", "brand:github"},
		{"", "video-minimax-h3-character-swap", "minimax", "brand:minimax"},
		{"", "video-minimax-h3-fasth3", "", "brand:minimax"},
		{"", "image-mcp", "vf", "brand:vf"},
		{"", "unknown-app", "", "brand:vf"},
	} {
		got := ResolveIconRefV2(tc.raw, tc.appID, tc.brand)
		if got == nil || *got != tc.want {
			t.Fatalf("ResolveIconRefV2(%q,%q,%q) = %v, want %q", tc.raw, tc.appID, tc.brand, got, tc.want)
		}
	}

	c1 := ProjectCardV2(CardV2Input{CardKey: "b-app", AppID: "b-app", Display: DisplayV2{Name: "B", Description: "B", GroupID: "video", PublisherID: "vf", IconRef: Text("brand:vf")}})
	c2 := ProjectCardV2(CardV2Input{CardKey: "a-app", AppID: "a-app", Display: DisplayV2{Name: "A", Description: "A", GroupID: "image", PublisherID: "vf", IconRef: Text("brand:vf")}})
	if ComputeViewRevisionV2([]CardV2{c1, c2}) != ComputeViewRevisionV2([]CardV2{c2, c1}) {
		t.Fatal("ComputeViewRevisionV2 must be invariant to slice ordering")
	}
}

func assertCardSchemaV2(t *testing.T, card CardV2) {
	t.Helper()
	if err := ValidateCardV2Semantics(card); err != nil {
		t.Fatalf("card failed v2 semantics: %v", err)
	}
	raw, _ := json.Marshal(card)
	var decoded CardV2
	if err := Decode(bytes.NewReader(raw), "v2/card", 1<<20, &decoded); err != nil {
		t.Fatalf("card failed v2/card schema: %v\n%s", err, raw)
	}
}

func TestProjectCardV2UpdateRequiresNewerVersion(t *testing.T) {
	for _, tc := range []struct {
		installed, candidate string
		want                 bool
	}{
		{"0.3.9", "0.3.8", false},
		{"0.13.0", "0.12.17", false},
		{"0.2.21", "0.2.20", false},
		{"0.18.7", "0.18.5", false},
		{"0.3.9", "0.3.9", false},
		{"0.3.9", "", false},
		{"0.3.9", "unknown", false},
		{"0.3.9", "0.3.10", true},
	} {
		for _, state := range []string{"running", "stopped", "failed"} {
			t.Run(tc.installed+"-to-"+tc.candidate+"/"+state, func(t *testing.T) {
				in := CardV2Input{
					CardKey: "image-mcp", AppID: "image-mcp",
					Display:   DisplayV2{Name: "Image", Description: "Image", GroupID: "image", PublisherID: "verdantflare"},
					Installed: true, InstallationState: "installed", InstalledVersion: tc.installed, CandidateVersion: tc.candidate,
					DesiredState: "running", CanManage: true, ForceUpgradeRequired: true,
					ProbeHealthy: state != "failed", UpgradeFailed: state == "failed",
				}
				if state == "stopped" {
					in.DesiredState = "stopped"
				}
				card := ProjectCardV2(in)
				assertCardSchemaV2(t, card)
				var hasUpgrade bool
				for _, action := range card.Actions {
					if action.Kind == "upgrade" {
						hasUpgrade = true
						if !action.Enabled || action.Options == nil || action.Options.ForceConfirmation == nil || !*action.Options.ForceConfirmation {
							t.Fatalf("lost eligible upgrade options: %+v", action)
						}
					}
				}
				if card.UpdateAvailable != tc.want || hasUpgrade != tc.want {
					t.Fatalf("updateAvailable=%t, upgrade action=%t, want both %t", card.UpdateAvailable, hasUpgrade, tc.want)
				}
			})
		}
	}
}

// B3: lifecycle-v2 §5.5 / acceptance S4 — a failed upgrade whose old version
// still runs healthy projects running + lastOperation.result=failed, keeping
// the update available; only an unhealthy service projects UPGRADE_FAILED.
func TestProjectCardV2UpgradeFailedRolledBackStaysRunning(t *testing.T) {
	display := DisplayV2{Name: "ImageSR", Description: "Super Resolution", GroupID: "image", PublisherID: "verdantflare"}
	last := ProjectLastOperationV2("01937a2b-0000-7000-8000-000000000010", "upgrade", "failed", "IMAGE_PULL_FAILED", "image pull timed out", time.Date(2026, 12, 10, 6, 0, 0, 0, time.UTC))
	base := CardV2Input{
		CardKey: "image-sr", AppID: "image-sr", Display: display,
		Installed: true, InstallationState: "installed", InstalledVersion: "1.0.0", CandidateVersion: "1.1.0",
		DesiredState: "running", LastOp: last, UpgradeFailed: true, CanManage: true, ProbeHealthy: true,
	}
	healthy := ProjectCardV2(base)
	if healthy.State != "running" || healthy.StateReason != nil || healthy.LastOperation == nil || healthy.LastOperation.Result != "failed" || healthy.LastOperation.Action != "upgrade" || !healthy.UpdateAvailable {
		t.Fatalf("rolled back healthy upgrade must stay running with failed lastOperation: %+v", healthy)
	}
	var hasUpgrade bool
	for _, a := range healthy.Actions {
		hasUpgrade = hasUpgrade || (a.Kind == "upgrade" && a.Enabled)
	}
	if !hasUpgrade || healthy.Actions[0].Kind != "open" || !healthy.Actions[0].Enabled {
		t.Fatalf("rolled back card must keep open primary and retry upgrade: %+v", healthy.Actions)
	}
	assertCardSchemaV2(t, healthy)

	broken := base
	broken.ProbeHealthy = false
	unhealthy := ProjectCardV2(broken)
	if unhealthy.State != "abnormal" || unhealthy.StateReason == nil || *unhealthy.StateReason != "UPGRADE_FAILED" {
		t.Fatalf("unhealthy failed upgrade must project UPGRADE_FAILED, got %s/%v", unhealthy.State, unhealthy.StateReason)
	}
	assertCardSchemaV2(t, unhealthy)
}

// B4: acceptance S4/S6 and fixtures/view.json — INSTALL_INCOMPLETE keeps the
// D1 open primary entry (disabled, truthful reason), retry install inline and
// remove in the menu, with no restart.
func TestProjectCardV2InstallIncompleteActions(t *testing.T) {
	display := DisplayV2{Name: "FaceFusion", Description: "Face", GroupID: "image", PublisherID: "verdantflare"}
	for _, canManage := range []bool{true, false} {
		card := ProjectCardV2(CardV2Input{
			CardKey: "face-fusion", AppID: "face-fusion", Display: display,
			Installed: true, InstallationState: "failed", DesiredState: "running", CanManage: canManage, ProbeHealthy: true, SupportsPurgeData: true,
		})
		if card.State != "abnormal" || card.StateReason == nil || *card.StateReason != "INSTALL_INCOMPLETE" {
			t.Fatalf("expected INSTALL_INCOMPLETE, got %s/%v", card.State, card.StateReason)
		}
		if len(card.Actions) != 3 {
			t.Fatalf("INSTALL_INCOMPLETE must expose open+install+remove only: %+v", card.Actions)
		}
		open, install, remove := card.Actions[0], card.Actions[1], card.Actions[2]
		if open.Kind != "open" || open.Placement != "primary" || open.Enabled || open.ReasonCode == nil || *open.ReasonCode != "INSTALL_INCOMPLETE" {
			t.Fatalf("open must be primary read-only entry with INSTALL_INCOMPLETE reason: %+v", open)
		}
		if install.Kind != "install" || install.Variant != "retry" || install.Placement != "inline" || install.Enabled != canManage {
			t.Fatalf("install retry must be inline: %+v", install)
		}
		if remove.Kind != "remove" || remove.Placement != "menu" || remove.Enabled != canManage {
			t.Fatalf("remove must be in menu: %+v", remove)
		}
		for _, a := range card.Actions {
			if a.Kind == "restart" || a.Kind == "start" || a.Kind == "stop" {
				t.Fatalf("INSTALL_INCOMPLETE must not expose %s", a.Kind)
			}
		}
		assertCardSchemaV2(t, card)
	}
}

// S7 / lifecycle-v2 §9.4: a timed-out stop operation stays abnormal / STOP_FAILED
// while in-flight leased work keeps the workload alive, and converges to stopped
// (retaining lastOperation.result=timed_out) once the workload scales to zero.
func TestProjectCardV2StopFailedConvergesWhenWorkloadStopped(t *testing.T) {
	display := DisplayV2{Name: "ImageSR", Description: "Super Resolution", GroupID: "image", PublisherID: "verdantflare"}
	last := ProjectLastOperationV2("01937a2b-0000-7000-8000-000000000077", "stop", "failed", "OPERATION_TIMEOUT", "stop deadline exceeded while draining lease", time.Date(2026, 12, 10, 7, 0, 0, 0, time.UTC))
	base := CardV2Input{
		CardKey: "image-sr", AppID: "image-sr", Display: display,
		Installed: true, InstallationState: "installed", InstalledVersion: "1.0.0", CandidateVersion: "1.0.0",
		DesiredState: "stopped", LastOp: last, StopFailed: true, WorkloadStopped: false,
		CanManage: true, StopGateEnabled: true, SupportsPurgeData: true, ProbeHealthy: true,
	}
	draining := ProjectCardV2(base)
	if draining.State != "abnormal" || draining.StateReason == nil || *draining.StateReason != "STOP_FAILED" {
		t.Fatalf("draining timed-out stop must project abnormal/STOP_FAILED, got %s/%v", draining.State, draining.StateReason)
	}
	if draining.DesiredState == nil || *draining.DesiredState != "stopped" || draining.LastOperation == nil || draining.LastOperation.Result != "timed_out" {
		t.Fatalf("draining card lost desiredState or timed_out lastOperation: %+v", draining)
	}
	assertCardSchemaV2(t, draining)

	convergedIn := base
	convergedIn.WorkloadStopped = true
	converged := ProjectCardV2(convergedIn)
	if converged.State != "stopped" || converged.StateReason != nil || converged.StateMessage != nil {
		t.Fatalf("scaled-to-zero timed-out stop must converge to stopped, got state=%s reason=%v", converged.State, converged.StateReason)
	}
	if converged.DesiredState == nil || *converged.DesiredState != "stopped" {
		t.Fatalf("converged card must keep desiredState=stopped, got %v", converged.DesiredState)
	}
	if converged.LastOperation == nil || converged.LastOperation.Action != "stop" || converged.LastOperation.Result != "timed_out" {
		t.Fatalf("converged card must preserve timed_out lastOperation annotation: %+v", converged.LastOperation)
	}
	if len(converged.Actions) < 2 || converged.Actions[0].Kind != "open" || converged.Actions[1].Kind != "start" {
		t.Fatalf("converged stopped card must expose D1 open+start actions: %+v", converged.Actions)
	}
	assertCardSchemaV2(t, converged)
}
