package operations

import (
	"github.com/verdantflarehub/verdantflare-station-core/internal/appcenter"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	pb "github.com/verdantflarehub/verdantflare-station-core/internal/runtimev1"
	"testing"
	"time"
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
