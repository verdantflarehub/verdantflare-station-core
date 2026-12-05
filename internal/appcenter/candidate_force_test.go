package appcenter

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestForceUpgradeCandidateMatchesContract(t *testing.T) {
	var bundle map[string]any
	if err := json.Unmarshal(schemaBundle, &bundle); err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	for id, resource := range bundle {
		if err := c.AddResource(id, resource); err != nil {
			t.Fatal(err)
		}
	}
	schema, err := c.Compile("station://contracts/appcenter-v1/common#/$defs/candidate")
	if err != nil {
		t.Fatal(err)
	}
	digest, uid, basis := "sha256:"+strings.Repeat("a", 64), "00000000-0000-4000-8000-000000000005", "00000000-0000-7000-8000-000000000009"
	at := time.Date(2026, 12, 5, 9, 0, 0, 0, time.FixedZone("x", 3600))
	two := int64(2)
	validate := func(candidate Candidate) error {
		raw, err := json.Marshal(candidate)
		if err != nil {
			return err
		}
		var value any
		if err := json.Unmarshal(raw, &value); err != nil {
			return err
		}
		return schema.Validate(value)
	}
	force := Candidate{Kind: "force_upgrade", Enabled: true, AppVersion: "0.5.22", ReleaseDigest: &digest, ExpectedWorkloadUID: &uid, ForceBasisOperationID: &basis, FailedAt: &at, InFlightCalls: &two}
	if err := validate(force); err != nil {
		t.Fatal("force candidate rejected", err)
	}
	force.InFlightCalls = nil
	if err := validate(force); err != nil {
		t.Fatal("unknown in-flight count rejected", err)
	}
	force.ForceBasisOperationID = nil
	if err := validate(force); err == nil {
		t.Fatal("force candidate without basis accepted")
	}
	upgrade := Candidate{Kind: "upgrade", Enabled: true, AppVersion: "0.5.22", ReleaseDigest: &digest, ExpectedWorkloadUID: &uid, ForceBasisOperationID: &basis, FailedAt: &at}
	if err := validate(upgrade); err != nil {
		t.Fatal("ordinary candidate rejected", err)
	}
	raw, _ := json.Marshal(upgrade)
	if strings.Contains(string(raw), "force") || strings.Contains(string(raw), "failedAt") {
		t.Fatal("force fields leaked into ordinary candidate", string(raw))
	}
}
