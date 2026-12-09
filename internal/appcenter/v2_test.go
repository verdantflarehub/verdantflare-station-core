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
		Name: "ImageSR", Description: "Super Resolution", GroupID: "image", PublisherID: "verdantflare", Quality: "known",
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

	// ProjectLastOperationV2: failed + OPERATION_TIMEOUT -> timed_out.
	last := ProjectLastOperationV2("01937a2b-0000-7000-8000-000000000009", "stop", "failed", "OPERATION_TIMEOUT", "operation timed out", time.Date(2026, 12, 8, 6, 0, 0, 0, time.UTC))
	if last == nil || last.Result != "timed_out" || last.Action != "stop" {
		t.Fatalf("expected timed_out projection, got %+v", last)
	}
}
