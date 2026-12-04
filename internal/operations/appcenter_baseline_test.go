package operations

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/recoverybaseline"
)

func TestRecoveryConfigurationBindsExactInstallationAndImmutableSnapshot(t *testing.T) {
	actor := identity.IdentityContext{StationID: "station", OrganizationID: "org"}
	installed := &Installation{AppID: "app", InstallationID: "installation"}
	digest := "sha256:" + strings.Repeat("a", 64)
	b := recoverybaseline.Baseline{ID: "repair-app", StationID: "station", OrganizationID: "org", AppID: "app", InstallationID: "installation", WorkloadUID: "uid", Namespace: "vf", WorkloadName: "app", HelmRevision: 4, ManifestDigest: digest, ConfigDigest: digest, TargetVersion: "1.0.1", TargetPackageDigest: digest, CreatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), Resources: map[string]recoverybaseline.Resource{"Deployment/vf/app": {UID: "uid", Digest: digest}}}
	path := filepath.Join(t.TempDir(), "baseline.json")
	t.Setenv(recoverybaseline.Env, path)
	write := func() {
		raw, _ := json.Marshal(map[string]interface{}{"schemaVersion": 1, "baselines": []recoverybaseline.Baseline{b}})
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	initial, err := recoveryForInstallation(actor, installed, "1.0.1", digest)
	if err != nil || initial == nil {
		t.Fatal(initial, err)
	}
	changedActor := actor
	changedActor.OrganizationID = "other"
	if value, err := recoveryForInstallation(changedActor, installed, "1.0.1", digest); err != nil || value != nil {
		t.Fatal("cross organization evidence", value, err)
	}
	if value, err := recoveryForInstallation(actor, installed, "1.0.2", digest); err != nil || value != nil {
		t.Fatal("another release inherited evidence", value, err)
	}
	b.HelmRevision++
	write()
	changed, err := recoveryForInstallation(actor, installed, "1.0.1", digest)
	if err != nil || changed == nil || changed.Digest == initial.Digest {
		t.Fatal("snapshot replacement did not change binding")
	}
	b.ExpiresAt = time.Now().Add(-time.Second)
	write()
	if _, err := recoveryForInstallation(actor, installed, "1.0.1", digest); err == nil {
		t.Fatal("expired snapshot accepted")
	}
}
