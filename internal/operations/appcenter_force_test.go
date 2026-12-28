package operations

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/appcenter"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	pb "github.com/verdantflarehub/verdantflare-station-core/internal/runtimev1"
)

const forceBusyMessage = "INSTALLATION_BUSY: application has in-flight calls (2 in-flight calls); upgrade was not executed"

func forceFixture() (identity.IdentityContext, appcenter.Fact, forceBasis) {
	actor := identity.IdentityContext{UserID: uuid.Must(uuid.NewV7()).String(), OrganizationID: uuid.Must(uuid.NewV7()).String(), StationID: uuid.Must(uuid.NewV7()).String(),
		Roles: []string{"admin"}, Scopes: []string{"app:read", "app:manage"}}
	installation := uuid.Must(uuid.NewV7()).String()
	digest, uid := "sha256:"+strings.Repeat("a", 64), uuid.NewString()
	fact := appcenter.Fact{CardKey: "installation:" + installation, AppID: "higgsfield",
		Installation: &appcenter.Installation{InstallationID: installation, Revision: 4, AppVersion: "0.5.21", State: "installed"},
		Lifecycle: appcenter.Lifecycle{Candidates: []appcenter.Candidate{
			{Kind: "stop", Enabled: true, AppVersion: "0.5.21", ReleaseDigest: &digest, ExpectedWorkloadUID: &uid},
			{Kind: "upgrade", Enabled: true, AppVersion: "0.5.22", ReleaseDigest: &digest, ExpectedWorkloadUID: &uid},
		}}}
	basis := forceBasis{OperationID: uuid.Must(uuid.NewV7()).String(), OrganizationID: actor.OrganizationID, StationID: actor.StationID, AppID: "higgsfield",
		InstallationID: installation, Action: "upgrade", Status: "failed", ErrorCode: "CONFLICT", ErrorMessage: forceBusyMessage, AppVersion: "0.5.22",
		FinishedAt: time.Date(2026, 12, 5, 8, 0, 0, 0, time.FixedZone("x", 3600)), Latest: true}
	return actor, fact, basis
}

func TestForceUpgradeCandidateProjection(t *testing.T) {
	for _, variant := range []string{"eligible", "no-count", "image-mcp", "succeeded", "other-error", "other-version", "referenced", "not-latest", "recovery-required",
		"other-installation", "other-org", "recovery-schema", "upgrade-disabled", "no-upgrade", "no-basis"} {
		t.Run(variant, func(t *testing.T) {
			actor, fact, basis := forceFixture()
			schema := 2
			want := false
			switch variant {
			case "eligible":
				want = true
			case "no-count":
				basis.ErrorMessage = "INSTALLATION_BUSY: activity unavailable"
				want = true
			case "image-mcp":
				fact.AppID, basis.AppID = "image-mcp", "image-mcp"
				want = true
			case "succeeded":
				// Any finished latest operation is a usable basis; no earlier failure is required.
				basis.Action, basis.Status, basis.ErrorCode, basis.ErrorMessage = "install", "succeeded", "", ""
				want = true
			case "other-error":
				basis.ErrorCode, basis.ErrorMessage = "SERVICE_UNAVAILABLE", "Helm execution failed"
				want = true
			case "other-version":
				basis.AppVersion = "0.5.23"
				want = true
			case "referenced":
				basis.Referenced = true
			case "not-latest":
				basis.Latest = false
			case "recovery-required":
				basis.Status = "recovery_required"
			case "other-installation":
				basis.InstallationID = uuid.Must(uuid.NewV7()).String()
			case "other-org":
				basis.OrganizationID = uuid.Must(uuid.NewV7()).String()
			case "recovery-schema":
				schema = 3
			case "upgrade-disabled":
				fact.Lifecycle.Candidates[1].Enabled = false
				fact.Lifecycle.Candidates[1].ReasonCode = appcenter.Text("APPCENTER_BINDING_CHANGED")
			case "no-upgrade":
				fact.Lifecycle.Candidates = fact.Lifecycle.Candidates[:1]
			}
			bases := map[string]forceBasis{basis.InstallationID: basis}
			if variant == "no-basis" {
				bases = nil
			}
			before := len(fact.Lifecycle.Candidates)
			projectForceUpgrade(actor, &fact, bases, schema)
			got := len(fact.Lifecycle.Candidates) == before+1
			if got != want {
				t.Fatalf("force candidate projected=%v want %v", got, want)
			}
			if !want {
				return
			}
			c := fact.Lifecycle.Candidates[before]
			upgrade := fact.Lifecycle.Candidates[1]
			if c.Kind != "force_upgrade" || !c.Enabled || c.AppVersion != "0.5.22" || c.ReleaseDigest != upgrade.ReleaseDigest || c.ExpectedWorkloadUID != upgrade.ExpectedWorkloadUID ||
				c.ForceBasisOperationID == nil || *c.ForceBasisOperationID != basis.OperationID || c.FailedAt == nil || !c.FailedAt.Equal(basis.FinishedAt) || c.FailedAt.Location() != time.UTC {
				t.Fatalf("force candidate lost binding: %+v", c)
			}
			busy := variant == "eligible" || variant == "image-mcp" || variant == "other-version"
			if busy && (c.InFlightCalls == nil || *c.InFlightCalls != 2) {
				t.Fatal("in-flight count not parsed", c.InFlightCalls)
			}
			if !busy && c.InFlightCalls != nil {
				t.Fatal("count must be null without an INSTALLATION_BUSY basis", *c.InFlightCalls)
			}
			// Idempotent: a second projection never duplicates the candidate.
			projectForceUpgrade(actor, &fact, bases, schema)
			if len(fact.Lifecycle.Candidates) != before+1 {
				t.Fatal("force candidate duplicated")
			}
			raw, err := json.Marshal(fact.Lifecycle.Candidates)
			if err != nil {
				t.Fatal(err)
			}
			var decoded []map[string]any
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatal(err)
			}
			for _, item := range decoded {
				_, hasBasis := item["forceBasisOperationId"]
				_, hasAt := item["failedAt"]
				count, hasCount := item["inFlightCalls"]
				if item["kind"] == "force_upgrade" {
					if !hasBasis || !hasAt || !hasCount || (!busy && count != nil) {
						t.Fatal("force fields not serialized", string(raw))
					}
				} else if hasBasis || hasAt || hasCount {
					t.Fatal("force fields leaked into other candidates", string(raw))
				}
			}
		})
	}
}

func forceCommand(actor identity.IdentityContext, basis forceBasis) (AppCenterCommand, *Installation) {
	in := commandFixture()
	in.Command.OrganizationID, in.Command.StationID, in.Command.AppID = actor.OrganizationID, actor.StationID, basis.AppID
	in.Command.Action, in.Command.AppVersion, in.Expected.AppVersion = "upgrade", basis.AppVersion, basis.AppVersion
	in.Expected.InstallationID = &basis.InstallationID
	id := basis.OperationID
	in.Expected.ForceBasisOperationID = &id
	installed := &Installation{InstallationID: basis.InstallationID, AppID: basis.AppID, AppVersion: "0.5.21", State: "installed", OrganizationID: actor.OrganizationID, StationID: actor.StationID}
	return in, installed
}

func TestForceUpgradeCommandValidation(t *testing.T) {
	for _, variant := range []string{"accepted", "accepted-succeeded", "accepted-other-action", "accepted-image-mcp", "other-operation", "other-org", "other-station",
		"other-app", "other-installation", "running", "recovery-required", "not-latest", "referenced"} {
		t.Run(variant, func(t *testing.T) {
			actor, _, basis := forceFixture()
			in, installed := forceCommand(actor, basis)
			switch variant {
			case "accepted-succeeded":
				basis.Status, basis.ErrorCode, basis.ErrorMessage = "succeeded", "", ""
			case "accepted-other-action":
				basis.Action, basis.Status, basis.ErrorCode, basis.ErrorMessage = "restart", "succeeded", "", ""
			case "accepted-image-mcp":
				basis.AppID = "image-mcp"
				in.Command.AppID, installed.AppID = "image-mcp", "image-mcp"
			case "other-operation":
				basis.OperationID = uuid.Must(uuid.NewV7()).String()
			case "other-org":
				basis.OrganizationID = uuid.Must(uuid.NewV7()).String()
			case "other-station":
				basis.StationID = uuid.Must(uuid.NewV7()).String()
			case "other-app":
				basis.AppID = "video-mcp"
			case "other-installation":
				basis.InstallationID = uuid.Must(uuid.NewV7()).String()
			case "running":
				basis.Status = "running"
			case "recovery-required":
				basis.Status = "recovery_required"
			case "not-latest":
				basis.Latest = false
			case "referenced":
				basis.Referenced = true
			}
			err := checkForceBasis(basis, actor, in, installed)
			if strings.HasPrefix(variant, "accepted") {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, ErrForceBasisStale) {
				t.Fatal("stale basis accepted", err)
			}
		})
	}
}

func TestForceUpgradeCommandProtocol(t *testing.T) {
	actor, _, basis := forceFixture()
	in, _ := forceCommand(actor, basis)
	raw, _ := json.Marshal(in)
	decoded, err := DecodeAppCenterCommand(strings.NewReader(string(raw)))
	if err != nil || decoded.Expected.ForceBasisOperationID == nil || *decoded.Expected.ForceBasisOperationID != basis.OperationID {
		t.Fatal("force basis not accepted by command-core", err)
	}
	plain := in
	plain.Expected.ForceBasisOperationID = nil
	if appCenterHash(plain) == appCenterHash(in) {
		t.Fatal("request hash ignores force basis")
	}
	// Absent basis keeps the historical encoding (and therefore old hashes).
	plainRaw, _ := json.Marshal(plain)
	if strings.Contains(string(plainRaw), "forceBasisOperationId") {
		t.Fatal("absent force basis changed the prepared encoding")
	}
	for _, bad := range []string{`"not-a-uuid"`, `null`, `"` + uuid.NewString() + `"`} {
		mutated := strings.Replace(string(raw), `"`+basis.OperationID+`"`, bad, 1)
		if _, err := DecodeAppCenterCommand(strings.NewReader(mutated)); err == nil {
			t.Fatal("invalid force basis accepted", bad)
		}
	}
	digest := *in.Expected.ReleaseDigest
	exec := AppCenterExecution{AppID: in.Command.AppID, AppVersion: in.Command.AppVersion, Action: "upgrade", SchemaVersion: 2, ReleaseDigest: digest, TemplateDigest: digest, PolicyRevision: in.Expected.PolicyRevision, WorkloadUID: *in.Expected.WorkloadUID}
	if err := validateAppCenterExecution(in, exec); err != nil {
		t.Fatal(err)
	}
	baseline := exec
	baseline.SchemaVersion, baseline.RecoveryBaselineID, baseline.RecoveryBaselineDigest = 3, "repair", digest
	if err := validateAppCenterExecution(in, baseline); !errors.Is(err, ErrAppCenterUnsupported) {
		t.Fatal("force combined with recovery baseline", err)
	}
	legacy := exec
	legacy.SchemaVersion = 1
	if err := validateAppCenterExecution(in, legacy); err == nil {
		t.Fatal("force accepted a non-OCI execution")
	}
	notUpgrade := in
	notUpgrade.Command.Action = "restart"
	if _, err := validateAppCenterInstallation(context.Background(), nil, actor, notUpgrade); !errors.Is(err, identity.Invalid) {
		t.Fatal("force basis accepted on a non-upgrade action", err)
	}
}

func TestAppCenterDispatchInputForceGuard(t *testing.T) {
	actor, _, basis := forceFixture()
	in, _ := forceCommand(actor, basis)
	digest := *in.Expected.ReleaseDigest
	build := func(in AppCenterCommand, exec AppCenterExecution) (*pb.AppCenterRequest, error) {
		raw, _ := json.Marshal(in)
		fixed, _ := json.Marshal(exec)
		hash := appCenterHash(in)
		row := &pb.AppRequest{OperationId: uuid.Must(uuid.NewV7()).String(), UserId: actor.UserID, OrganizationId: in.Command.OrganizationID, StationId: in.Command.StationID,
			RequestId: in.Command.RequestID, AppId: in.Command.AppID, AppVersion: in.Command.AppVersion, Action: in.Command.Action, InstallationId: *in.Expected.InstallationID}
		return appCenterDispatchInput(row, raw, fixed, hash[:], in.Command.IdempotencyKey)
	}
	exec := AppCenterExecution{AppID: in.Command.AppID, AppVersion: in.Command.AppVersion, Action: "upgrade", SchemaVersion: 2, ReleaseDigest: digest, TemplateDigest: digest, PolicyRevision: in.Expected.PolicyRevision, WorkloadUID: *in.Expected.WorkloadUID}
	got, err := build(in, exec)
	if err != nil || got.Guard.SchemaVersion != 5 || got.Guard.ForceBasisOperationId != basis.OperationID || got.Guard.RecoveryBaselineId != "" || got.Guard.ReleaseDigest != digest {
		t.Fatal("force dispatch guard", got, err)
	}
	plain := in
	plain.Expected.ForceBasisOperationID = nil
	got, err = build(plain, exec)
	if err != nil || got.Guard.SchemaVersion != 2 || got.Guard.ForceBasisOperationId != "" {
		t.Fatal("ordinary upgrade guard changed", got, err)
	}
	baseline := exec
	baseline.SchemaVersion, baseline.RecoveryBaselineID, baseline.RecoveryBaselineDigest = 3, "repair", digest
	if _, err := build(in, baseline); !errors.Is(err, ErrAppCenterBinding) {
		t.Fatal("force dispatched with recovery baseline", err)
	}
}

// Integration: needs STATION_TEST_DATABASE_URL (skipped otherwise).
func TestForceUpgradeDatabaseLegacyReplayAndDispatch(t *testing.T) {
	svc, actor, transition, _ := transitionDatabase(t)
	ctx := context.Background()
	digest, uid := "sha256:"+strings.Repeat("a", 64), uuid.NewString()
	admit := func(_ context.Context, _ identity.IdentityContext, c Command, installed *Installation) (AppCenterExecution, error) {
		return AppCenterExecution{SchemaVersion: 2, AppID: c.AppID, AppVersion: c.AppVersion, Action: "upgrade", ReleaseDigest: digest, TemplateDigest: digest, PolicyRevision: digest, WorkloadUID: uid}, nil
	}
	upgrade := func(key string, basis *string) (AppCenterCommand, error) {
		i, err := svc.GetInstallation(ctx, actor, transition.InstallationID)
		if err != nil {
			return AppCenterCommand{}, err
		}
		c := admissionCommand(actor, i, "upgrade")
		c.IdempotencyKey, c.RequestID = key, key
		return AppCenterCommand{SchemaVersion: 1, Command: c, Expected: AppCenterExpected{InstallationID: &i.InstallationID, InstallationRevision: &i.Revision, AppVersion: i.AppVersion,
			ReleaseDigest: &digest, WorkloadUID: &uid, PolicyRevision: digest, ForceBasisOperationID: basis}}, nil
	}
	fail := func(id, code, message string) {
		if _, err := svc.Pool.Exec(ctx, `UPDATE station.app_operations SET status='failed',phase='checking',error_code=$2,error_message=$3,updated_at=now() WHERE operation_id=$1`, id, code, message); err != nil {
			t.Fatal(err)
		}
	}
	in, err := upgrade("normal-upgrade-key", nil)
	if err != nil {
		t.Fatal(err)
	}
	normal, err := svc.SubmitAppCenter(ctx, actor, in, admit)
	if err != nil {
		t.Fatal(err)
	}
	fail(normal.OperationID, "CONFLICT", forceBusyMessage)
	force, err := upgrade("force-upgrade-key", &normal.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.SubmitAppCenter(ctx, actor, force, admit); !errors.Is(err, ErrAppCenterUnsupported) {
		t.Fatal("new force submission", err)
	}
	// Seed a historical accepted request. New submissions cannot create a protocol 5 operation.
	op := Operation{OperationID: uuid.Must(uuid.NewV7()).String()}
	hash := appCenterHash(force)
	tx, err := svc.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `INSERT INTO station.app_operations(operation_id,request_id,user_id,organization_id,station_id,app_id,app_version,action,status,phase,idempotency_key,request_hash,expected_workload_uid,force_basis_operation_id,accepted_at,deadline_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,'upgrade','accepted','checking',$8,$9,'',$10,now(),now()+interval '5 minutes')`, op.OperationID, force.Command.RequestID, actor.UserID, actor.OrganizationID, actor.StationID, force.Command.AppID, force.Command.AppVersion, force.Command.IdempotencyKey, hash[:], normal.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	execution, _ := admit(ctx, actor, force.Command, nil)
	if err = bindInstallationOperation(ctx, tx, transition.InstallationID, op.OperationID, "upgrade"); err != nil {
		t.Fatal(err)
	}
	if err = bindAppCenterInput(ctx, tx, op.OperationID, force, execution); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if replay, err := svc.SubmitAppCenter(ctx, actor, force, nil); err != nil || replay.OperationID != op.OperationID {
		t.Fatal("force replay duplicated", replay, err)
	}
	unforced := force
	unforced.Expected.ForceBasisOperationID = nil
	if _, err := svc.SubmitAppCenter(ctx, actor, unforced, admit); !errors.Is(err, identity.Conflict) {
		t.Fatal("idempotency key changed force mode", err)
	}
	if _, err = svc.UpgradeStatus(ctx, actor, "", op.OperationID); err != nil {
		t.Fatal("old status", err)
	}
	stub := &protectedRuntimeStub{}
	svc.AppCenterRuntime = stub
	if found, err := svc.DispatchOne(ctx, nil); !found || err != nil || len(stub.calls) != 1 || stub.calls[0].Guard.SchemaVersion != 5 || stub.calls[0].Guard.ForceBasisOperationId != normal.OperationID {
		t.Fatal("force dispatch guard", found, err, stub.calls)
	}
	// The used basis is no longer the latest operation and is referenced.
	again, err := upgrade("force-again-key", &normal.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SubmitAppCenter(ctx, actor, again, admit); !errors.Is(err, ErrAppCenterUnsupported) {
		t.Fatal("reused force basis accepted", err)
	}
	unknown := uuid.Must(uuid.NewV7()).String()
	if again, err = upgrade("force-unknown-key", &unknown); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SubmitAppCenter(ctx, actor, again, admit); !errors.Is(err, ErrAppCenterUnsupported) {
		t.Fatal("unknown force basis accepted", err)
	}
}
