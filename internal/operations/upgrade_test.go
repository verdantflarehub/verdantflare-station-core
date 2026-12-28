package operations

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/appcenter"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	pb "github.com/verdantflarehub/verdantflare-station-core/internal/runtimev1"
	"google.golang.org/grpc"
)

func TestPreviewBinding(t *testing.T) {
	u := identity.IdentityContext{UserID: "u", StationID: "s", OrganizationID: "o"}
	i := &Installation{InstallationID: "i", Revision: 5, AppVersion: "1.0.0"}
	c := Command{AppID: "test", AppVersion: "2.0.0", upgrade: &upgradeRequest{Revision: "rev"}}
	now := time.Now()
	n := int64(3)
	a := &pb.UpgradeActivity{CheckedAt: now.UTC().Format(time.RFC3339), ActiveCount: &n}
	r := AppCenterAdmissionResult{Execution: AppCenterExecution{SchemaVersion: 7, TemplateDigest: "package", ReleaseDigest: "manifest"}, Observation: &pb.AppCenterObservation{State: "running", Activity: a}}
	token := signPreview(previewProof{proofTarget(u, c, i, r), activityOf(a), now.Unix() + 60})
	c.upgrade.Token = token
	record, err := verifyPreview(u, c, i, r, now)
	if err != nil || record.Preview.State != "busy" {
		t.Fatal(err)
	}
	c.upgrade.Idle = true
	if record.Binding == appcenter.Digest(c.upgrade) {
		t.Fatal("idle missing from replay")
	}
	if _, err = verifyPreview(u, c, i, r, now); err != ErrIdleRequired {
		t.Fatal(err)
	}
	c.upgrade.Idle = false
	reject := func() {
		t.Helper()
		if _, err := verifyPreview(u, c, i, r, now); err == nil {
			t.Fatal("binding changed")
		}
	}
	c.upgrade.Token += "x"
	reject()
	c.upgrade.Token = token
	i.Revision++
	reject()
	i.Revision--
	u.UserID = "other"
	reject()
	u.UserID = "u"
	r.Execution.ReleaseDigest = "changed"
	reject()
	r.Execution.ReleaseDigest = "manifest"
	now = now.Add(time.Minute)
	reject()
	a.ActiveCount = nil
	if activityOf(a).State != "unknown" || activityOf(a).Count != nil {
		t.Fatal("missing data interpreted as idle")
	}
}

type upgradeProgressStub struct{ pb.AppCenterRuntimeClient }

func (upgradeProgressStub) ReconcileBound(_ context.Context, in *pb.AppCenterRequest, _ ...grpc.CallOption) (*pb.AppProgress, error) {
	if in.Guard.SchemaVersion != 7 || !in.Guard.RequireIdle {
		return nil, ErrAppCenterBinding
	}
	n := int64(0)
	return &pb.AppProgress{OperationId: in.Command.OperationId, Status: "succeeded", Phase: "completed", Activity: &pb.UpgradeActivity{CheckedAt: time.Now().UTC().Format(time.RFC3339Nano), ActiveCount: &n, Admission: "held"}}, nil
}
func TestUnifiedUpgradeDatabase(t *testing.T) {
	svc, u, tr, _ := transitionDatabase(t)
	ctx := context.Background()
	i, err := svc.GetInstallation(ctx, u, tr.InstallationID)
	if err != nil {
		t.Fatal(err)
	}
	c := admissionCommand(u, i, "upgrade")
	c.AppVersion = "2.0.0"
	c.IdempotencyKey = "test-upgrade-replay"
	c.upgrade = &upgradeRequest{Revision: "rev", Token: "ref", Idle: true}
	digest := "sha256:" + strings.Repeat("a", 64)
	e := AppCenterExecution{SchemaVersion: 7, AppID: c.AppID, AppVersion: c.AppVersion, Action: "upgrade", ReleaseDigest: digest, TemplateDigest: digest, PolicyRevision: digest, WorkloadUID: uuid.NewString(), Upgrade: &UpgradeRecord{Binding: appcenter.Digest(c.upgrade), RequireIdle: true, Preview: Activity{CheckedAt: time.Now().UTC().Format(time.RFC3339), State: "idle"}}}
	in, err := buildAppCenterV2Binding(c, &i, e, nil)
	if err != nil {
		t.Fatal(err)
	}
	op, err := svc.SubmitAppCenter(ctx, u, in, func(context.Context, identity.IdentityContext, Command, *Installation) (AppCenterExecution, error) {
		return e, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	svc.AppCenterRuntime = upgradeProgressStub{}
	if found, err := svc.DispatchOne(ctx, nil); err != nil || !found {
		t.Fatal(found, err)
	}
	if _, err = svc.UpgradeStatus(ctx, u, c.IdempotencyKey, ""); err != nil {
		t.Fatal(err)
	}
	entries, err := svc.UpdateLog(ctx, u, c.AppID)
	if err != nil || len(entries) != 1 || entries[0].Execution == nil || entries[0].Execution.Admission != "held" {
		t.Fatal(entries, err)
	}
	svc.AppCenterAdmissionSource = &AppCenterAdmissionSource{}
	req := appcenter.CommandRequestV2{Action: "upgrade", IdempotencyKey: c.IdempotencyKey, CardKey: c.AppID, TargetVersion: &c.AppVersion, ExpectedRevision: "rev", Options: &appcenter.CommandOptionsV2{PreviewToken: "ref", RequireIdle: true}}
	accepted, reject := svc.SubmitAppCenterV2(ctx, u, req, nil)
	if reject != nil || !accepted.Replayed || accepted.OperationID != op.OperationID {
		t.Fatal(accepted, reject)
	}
	req.Options.RequireIdle = false
	if _, reject = svc.SubmitAppCenterV2(ctx, u, req, nil); reject == nil || reject.Code != "IDEMPOTENCY_CONFLICT" {
		t.Fatal(reject)
	}
}
