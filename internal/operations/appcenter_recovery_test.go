package operations

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/catalog"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
)

func TestAppCenterSameVersionRecoveryRequiresPublishedOCIAndIdentity(t *testing.T) {
	for _, scenario := range []string{"same", "forward", "downgrade", "unpublished", "no-oci", "foreign-org", "foreign-station", "non-admin", "no-manage", "removed", "malformed"} {
		t.Run(scenario, func(t *testing.T) {
			s, actor, installed, _, _ := admissionFixture(t)
			installed.AppVersion = "0.1.81"
			version := "0.1.81"
			command := admissionCommand(actor, installed, "upgrade")
			switch scenario {
			case "forward":
				command.AppVersion = "0.1.82"
				version = command.AppVersion
			case "downgrade":
				command.AppVersion = "0.1.80"
				version = command.AppVersion
			case "unpublished":
				version = "0.1.82"
			case "foreign-org":
				actor.OrganizationID = "other-org"
			case "foreign-station":
				actor.StationID = "other-station"
			case "non-admin":
				actor.Roles = []string{"member"}
			case "no-manage":
				actor.Scopes = []string{"app:read"}
			case "removed":
				installed.State = "removed"
			case "malformed":
				command.AppVersion = "0.1.081"
				version = command.AppVersion
			}
			entry := catalog.Entry{AppID: installed.AppID, DisplayName: "Test", GroupID: "system", Brand: "vf", Models: []string{}, Source: "deploys/test.yaml", Namespace: "apps", WorkloadName: installed.AppID, Version: version, Images: []catalog.Image{{Component: "server", Image: "example.invalid/app:" + version}}, Helm: &catalog.Helm{OCIRef: "oci://example.invalid/charts/" + installed.AppID, ChartName: installed.AppID, ChartVersion: "0.1.43", ManifestDigest: "sha256:" + strings.Repeat("a", 64), PackageDigest: "sha256:" + strings.Repeat("b", 64), PackageSizeBytes: 1024, TargetNamespace: "apps", ReleaseName: installed.AppID, ValuesSource: "deploys/test.yaml"}}
			if scenario == "no-oci" {
				entry.Helm = nil
			}
			raw, _ := json.Marshal([]catalog.Entry{entry})
			path := filepath.Join(t.TempDir(), "catalog.json")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			var err error
			s.Catalog, err = catalog.Load(path, nil)
			if err != nil {
				if scenario == "malformed" {
					return
				}
				t.Fatal(err)
			}
			got, err := s.resolve(context.Background(), actor, command, &installed)
			want := scenario == "same" || scenario == "forward"
			if (err == nil) != want {
				t.Fatalf("admission: %v; want allowed %v", err, want)
			}
			if want && (!got.marketRelease || got.TemplateDigest != entry.Helm.PackageDigest || got.AppVersion != command.AppVersion) {
				t.Fatal("recovery lost fixed OCI binding", got)
			}
			if want && got.SchemaVersion != 2 {
				t.Fatal("wrong Runtime protocol fence", got.SchemaVersion)
			}
		})
	}
}

func TestAppCenterSameVersionRecoveryDatabaseRevisionAndReplay(t *testing.T) {
	testAppCenterRecoveryDatabase(t, 2)
}
func TestAppCenterBaselineRecoveryDatabaseRevisionAndReplay(t *testing.T) {
	testAppCenterRecoveryDatabase(t, 3)
}
func testAppCenterRecoveryDatabase(t *testing.T, protocol int) {
	svc, actor, transition, _ := transitionDatabase(t)
	ctx := context.Background()
	i, err := svc.GetInstallation(ctx, actor, transition.InstallationID)
	if err != nil {
		t.Fatal(err)
	}
	digest, uid := "sha256:"+strings.Repeat("a", 64), uuid.NewString()
	input := AppCenterCommand{SchemaVersion: 1, Command: admissionCommand(actor, i, "upgrade"), Expected: AppCenterExpected{InstallationID: &i.InstallationID, InstallationRevision: &i.Revision, AppVersion: i.AppVersion, ReleaseDigest: &digest, WorkloadUID: &uid, PolicyRevision: digest}}
	admit := func(_ context.Context, _ identity.IdentityContext, c Command, installed *Installation) (AppCenterExecution, error) {
		if installed == nil || installed.InstallationID != i.InstallationID {
			t.Fatal("repair lost installation identity")
		}
		fixed := AppCenterExecution{SchemaVersion: protocol, AppID: c.AppID, AppVersion: c.AppVersion, Action: "upgrade", ReleaseDigest: digest, TemplateDigest: digest, PolicyRevision: digest, WorkloadUID: uid}
		if protocol == 3 {
			fixed.RecoveryBaselineID = "repair-app"
			fixed.RecoveryBaselineDigest = digest
		}
		return fixed, nil
	}
	stale := input
	badRevision := i.Revision + 1
	stale.Expected.InstallationRevision = &badRevision
	if _, err := svc.SubmitAppCenter(ctx, actor, stale, admit); !errors.Is(err, ErrAppCenterBinding) {
		t.Fatal("stale repair revision accepted", err)
	}
	lower := input
	lower.Command.AppVersion, lower.Expected.AppVersion = "0.0.1", "0.0.1"
	if _, err := svc.SubmitAppCenter(ctx, actor, lower, admit); !errors.Is(err, ErrAppCenterBinding) {
		t.Fatal("repair downgraded installation", err)
	}
	op, err := svc.SubmitAppCenter(ctx, actor, input, admit)
	if err != nil || op.Status != "accepted" {
		t.Fatal("same-version repair not durably accepted", op, err)
	}
	replay, err := svc.SubmitAppCenter(ctx, actor, input, func(context.Context, identity.IdentityContext, Command, *Installation) (AppCenterExecution, error) {
		t.Fatal("durable replay re-admitted repair")
		return AppCenterExecution{}, nil
	})
	if err != nil || replay.OperationID != op.OperationID {
		t.Fatal("repair replay duplicated operation", replay, err)
	}
	current, err := svc.GetInstallation(ctx, actor, i.InstallationID)
	if err != nil || current.AppVersion != i.AppVersion || current.InstallationID != i.InstallationID {
		t.Fatal("admission changed version or identity", current, err)
	}
	var raw []byte
	var fixed AppCenterExecution
	if err := svc.Pool.QueryRow(ctx, `SELECT execution FROM station.appcenter_operation_inputs WHERE operation_id=$1`, op.OperationID).Scan(&raw); err != nil || json.Unmarshal(raw, &fixed) != nil || fixed.SchemaVersion != protocol {
		t.Fatal("durable recovery lost protocol fence", err)
	}
	stub := &protectedRuntimeStub{}
	svc.AppCenterRuntime = stub
	if found, err := svc.DispatchOne(ctx, nil); !found || err != nil || len(stub.calls) != 1 || stub.calls[0].Guard.SchemaVersion != uint32(protocol) {
		t.Fatal("recovery dispatch lost protocol fence", found, err)
	}
	if protocol == 3 && (fixed.RecoveryBaselineID != "repair-app" || fixed.RecoveryBaselineDigest != digest || stub.calls[0].Guard.RecoveryBaselineId != fixed.RecoveryBaselineID || stub.calls[0].Guard.RecoveryBaselineDigest != digest) {
		t.Fatal("recovery snapshot lost during durable dispatch")
	}
}

func TestAppCenterRecoveryVersionFloor(t *testing.T) {
	for _, x := range []struct {
		target, current string
		want            bool
	}{
		{"0.1.81", "0.1.81", true}, {"0.1.82", "0.1.81", true}, {"0.1.80", "0.1.81", false}, {"invalid", "invalid", false}, {"0.1.081", "0.1.081", false}, {"0.1.81-beta", "0.1.81-beta", false},
	} {
		if got := appCenterUpgradeVersionAllowed(x.target, x.current); got != x.want {
			t.Fatalf("%s <- %s: %v", x.target, x.current, got)
		}
	}
}
