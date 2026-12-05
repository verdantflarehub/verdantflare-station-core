package operations

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"

	"github.com/verdantflarehub/verdantflare-station-core/internal/recoverybaseline"
	pb "github.com/verdantflarehub/verdantflare-station-core/internal/runtimev1"
)

func TestAdoptionBindsUnpublishedReleaseAndExplicitWorkload(t *testing.T) {
	source, actor, installed, _, runtime := admissionFixture(t)
	digest := "sha256:" + strings.Repeat("a", 64)
	baseline := recoverybaseline.Baseline{
		ID: "adopt-app", StationID: actor.StationID, OrganizationID: actor.OrganizationID,
		AppID: installed.AppID, InstallationID: uuid.Must(uuid.NewV7()).String(), WorkloadUID: runtime.uid,
		Namespace: "apps", WorkloadName: installed.AppID, HelmRevision: 6, ManifestDigest: digest, ConfigDigest: digest,
		TargetVersion: installed.AppVersion, TargetPackageDigest: digest, CreatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour),
		Resources: map[string]recoverybaseline.Resource{"Deployment/apps/" + installed.AppID: {UID: runtime.uid, Digest: digest}},
		Adoption:  &recoverybaseline.Adoption{ManifestDigest: digest, Claims: map[string]recoverybaseline.Claim{"models": {UID: uuid.NewString(), VolumeName: "pv-models"}}},
	}
	path := filepath.Join(t.TempDir(), "adoptions.json")
	raw, err := json.Marshal(map[string]any{"schemaVersion": 1, "baselines": []recoverybaseline.Baseline{baseline}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(recoverybaseline.AdoptionEnv, path)
	cmd := admissionCommand(actor, installed, "install")
	ctx := context.Background()
	ordinary, err := source.Admit(ctx, actor, cmd, nil)
	if err != nil || ordinary.SchemaVersion != 1 || ordinary.WorkloadUID != "" {
		t.Fatalf("ordinary install picked up adoption evidence: %v", err)
	}
	cmd.adoptExisting = true
	runtime.change = func(out *pb.AppCenterObservation) {
		out.SchemaVersion, out.State, out.WorkloadUid = 4, "stopped", runtime.uid
	}
	adoption, err := source.Admit(ctx, actor, cmd, nil)
	if err != nil || adoption.SchemaVersion != 4 || adoption.AdoptionInstallationID != baseline.InstallationID || adoption.WorkloadUID != runtime.uid {
		t.Fatalf("adoption lost pinned identity: %v", err)
	}
	in := AppCenterCommand{SchemaVersion: 1, Command: cmd, Expected: AppCenterExpected{
		AppVersion: cmd.AppVersion, ReleaseDigest: &digest, WorkloadUID: &runtime.uid, PolicyRevision: adoption.PolicyRevision,
	}}
	if err := validateAppCenterExecution(in, adoption); err != nil {
		t.Fatal(err)
	}
	otherUID := uuid.NewString()
	in.Expected.WorkloadUID = &otherUID
	if err := validateAppCenterExecution(in, adoption); !errors.Is(err, ErrAppCenterBinding) {
		t.Fatalf("changed original workload accepted: %v", err)
	}
	actor.OrganizationID = uuid.NewString()
	cmd.OrganizationID = actor.OrganizationID
	if _, err := source.Admit(ctx, actor, cmd, nil); !errors.Is(err, ErrAppCenterBinding) {
		t.Fatalf("another organization used adoption evidence: %v", err)
	}
}

func TestAdoptionDatabaseReservesPinnedInstallationAndReplays(t *testing.T) {
	svc, actor, _, _ := transitionDatabase(t)
	ctx := context.Background()
	digest, uid, installation := "sha256:"+strings.Repeat("a", 64), uuid.NewString(), uuid.Must(uuid.NewV7()).String()
	input := AppCenterCommand{SchemaVersion: 1, Command: Command{
		RequestID: "adopt", IdempotencyKey: "adopt-existing-release", OrganizationID: actor.OrganizationID,
		StationID: actor.StationID, AppID: "adopted-app", AppVersion: "1.0.0", Action: "install",
	}, Expected: AppCenterExpected{AppVersion: "1.0.0", ReleaseDigest: &digest, WorkloadUID: &uid, PolicyRevision: digest}}
	admission := func(_ context.Context, _ identity.IdentityContext, command Command, installed *Installation) (AppCenterExecution, error) {
		if !command.adoptExisting || installed != nil {
			t.Fatal("explicit adoption did not use the no-installation guarded path")
		}
		return AppCenterExecution{SchemaVersion: 4, AppID: command.AppID, AppVersion: command.AppVersion, Action: command.Action,
			ReleaseDigest: digest, TemplateDigest: digest, PolicyRevision: digest, WorkloadUID: uid, AdoptionInstallationID: installation,
			RecoveryBaselineID: "adoption-proof", RecoveryBaselineDigest: digest}, nil
	}
	op, err := svc.SubmitAppCenter(ctx, actor, input, admission)
	if err != nil || op.Status != "accepted" {
		t.Fatal(op, err)
	}
	replay, err := svc.SubmitAppCenter(ctx, actor, input, nil)
	if err != nil || replay.OperationID != op.OperationID {
		t.Fatal(replay, err)
	}
	pending, err := svc.GetInstallation(ctx, actor, installation)
	if err != nil || pending.State != "pending" || pending.AppID != input.Command.AppID {
		t.Fatal(pending, err)
	}
	stub := &protectedRuntimeStub{}
	svc.AppCenterRuntime = stub
	dispatched, err := svc.DispatchOne(ctx, nil)
	if !dispatched || err != nil || len(stub.calls) != 1 {
		t.Fatal(dispatched, err)
	}
	request := stub.calls[0]
	if request.Command.InstallationId != installation || request.Guard.SchemaVersion != 4 || request.Guard.WorkloadUid != uid {
		t.Fatal("dispatch changed the allocated installation or workload")
	}
	accepted, err := svc.GetInstallation(ctx, actor, installation)
	if err != nil || accepted.State != "installed" {
		t.Fatal(accepted, err)
	}
}
