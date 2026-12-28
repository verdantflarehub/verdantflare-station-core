package operations

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/verdantflarehub/verdantflare-station-core/internal/appcenter"
	"github.com/verdantflarehub/verdantflare-station-core/internal/appstate"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	pb "github.com/verdantflarehub/verdantflare-station-core/internal/runtimev1"
)

type UpgradeQuery struct {
	CardKey          string `json:"cardKey"`
	ExpectedRevision string `json:"expectedRevision"`
	TargetVersion    string `json:"targetVersion"`
}
type upgradeRequest struct {
	Revision, Token      string
	Idle, DatabaseAccess bool
}
type Activity struct {
	State     string `json:"state"`
	Count     *int64 `json:"count"`
	Reason    string `json:"reason,omitempty"`
	CheckedAt string `json:"checkedAt"`
	Scope     string `json:"scope"`
	Admission string `json:"admission,omitempty"`
}
type UpgradeRecord struct {
	Binding     string    `json:"binding"`
	Preview     Activity  `json:"preview"`
	RequireIdle bool      `json:"requireIdle"`
	KeepStopped bool      `json:"keepStopped"`
	Execution   *Activity `json:"execution,omitempty"`
}

func activityOf(a *pb.UpgradeActivity) Activity {
	result := Activity{State: "unknown", Scope: "installation", Reason: "unavailable"}
	if a == nil {
		return result
	}
	if _, err := time.Parse(time.RFC3339Nano, a.CheckedAt); err != nil {
		return result
	}
	result.CheckedAt = a.CheckedAt
	switch a.Admission {
	case "held", "unavailable", "draining", "release_unknown":
		result.Admission = a.Admission
	}
	if a.ActiveCount != nil && *a.ActiveCount >= 0 && a.Reason == "" {
		result.Count = a.ActiveCount
		result.Reason = ""
		result.State = "idle"
		if *a.ActiveCount > 0 {
			result.State = "busy"
		}
	} else {
		switch a.Reason {
		case "activity_not_declared", "invalid_activity_declaration", "readiness_unknown", "no_ready_replica", "token_not_configured", "endpoint_unreachable", "endpoint_http_error", "response_unreadable", "invalid_activity_response", "activity_probe_failed", "probe_timeout":
			result.Reason = a.Reason
		}
	}
	return result
}

// A restart invalidates outstanding previews only. An accepted command is
// replayed from its durable binding without verifying a short-lived ticket.
var previewKey = func() []byte { key := make([]byte, 32); rand.Read(key); return key }()

type previewProof struct {
	Target   string
	Activity Activity
	Expires  int64
}

func proofTarget(u identity.IdentityContext, c Command, i *Installation, r AppCenterAdmissionResult) string {
	return appcenter.Digest([]any{u.UserID, u.OrganizationID, u.StationID, c.AppID, c.AppVersion, c.upgrade.Revision, i.InstallationID, i.Revision, i.AppVersion, r.Execution, r.Observation.State})
}
func signPreview(p previewProof) string {
	raw, _ := json.Marshal(p)
	mac := hmac.New(sha256.New, previewKey)
	mac.Write(raw)
	enc := base64.RawURLEncoding
	return enc.EncodeToString(raw) + "." + enc.EncodeToString(mac.Sum(nil))
}
func verifyPreview(u identity.IdentityContext, c Command, i *Installation, r AppCenterAdmissionResult, now time.Time) (*UpgradeRecord, error) {
	var p previewProof
	token := c.upgrade.Token
	body, _, ok := strings.Cut(token, ".")
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if !ok || err != nil || json.Unmarshal(raw, &p) != nil || !hmac.Equal([]byte(signPreview(p)), []byte(token)) || p.Expires <= now.Unix() || p.Target != proofTarget(u, c, i, r) {
		return nil, ErrAppCenterBinding
	}
	if c.upgrade.Idle && (p.Activity.State != "idle" || activityOf(r.Observation.Activity).State != "idle") {
		return nil, ErrIdleRequired
	}
	return &UpgradeRecord{Binding: appcenter.Digest(c.upgrade), Preview: p.Activity, RequireIdle: c.upgrade.Idle, KeepStopped: r.Observation.State == "stopped"}, nil
}
func sameUpgrade(ctx context.Context, q querier, id string, req *upgradeRequest) bool {
	var binding string
	if q.QueryRow(ctx, `SELECT COALESCE((SELECT execution->'upgrade'->>'binding' FROM station.appcenter_operation_inputs WHERE operation_id=$1),'')`, id).Scan(&binding) != nil {
		return false
	}
	if req == nil {
		return binding == ""
	}
	return binding == appcenter.Digest(req)
}

func (s *Service) PreviewUpgrade(ctx context.Context, u identity.IdentityContext, id string, q UpgradeQuery, hub *appstate.SyncHubV2) (any, error) {
	if !s.canUpgrade(u) {
		return nil, identity.Denied
	}
	view, err := s.AppCenterViewV2(ctx, u, id, hub)
	if err != nil || view.Stale || s.AppCenterAdmissionSource == nil {
		return nil, appcenter.ErrUnavailable
	}
	for _, card := range view.Items {
		if card.CardKey != q.CardKey || card.Revision != q.ExpectedRevision || card.InstalledVersion == nil || card.CandidateVersion == nil || *card.CandidateVersion != q.TargetVersion || !slices.ContainsFunc(card.Actions, func(a appcenter.ActionV2) bool { return a.Kind == "upgrade" && a.Enabled }) {
			continue
		}
		i, e := scanInstallation(s.Pool.QueryRow(ctx, `SELECT `+installationColumns+` FROM station.app_installations WHERE station_id=$1 AND app_id=$2 AND state='installed' AND organization_id=$3`, s.StationID, card.AppID, u.OrganizationID))
		if e != nil || i.AppVersion != *card.InstalledVersion || !appcenter.VersionNewer(q.TargetVersion, i.AppVersion) {
			return nil, ErrAppCenterBinding
		}
		c := Command{RequestID: id, OrganizationID: u.OrganizationID, StationID: s.StationID, AppID: card.AppID, AppVersion: q.TargetVersion, Action: "upgrade", upgrade: &upgradeRequest{Revision: q.ExpectedRevision}}
		r, e := s.AppCenterAdmissionSource.readWithOptions(ctx, u, c, &i, nil, false)
		if e != nil {
			return nil, e
		}
		a := activityOf(r.Observation.Activity)
		if a.CheckedAt == "" {
			return nil, ErrAppCenterUnsupported
		}
		expires := time.Now().Add(time.Minute)
		proof := previewProof{proofTarget(u, c, &i, r), a, expires.Unix()}
		return map[string]any{"manifestDigest": r.Execution.ReleaseDigest, "packageDigest": r.Execution.TemplateDigest, "cardKey": q.CardKey, "installationId": i.InstallationID, "currentVersion": i.AppVersion, "targetVersion": q.TargetVersion, "expectedRevision": q.ExpectedRevision, "checkedAt": a.CheckedAt, "activity": a, "previewToken": signPreview(proof), "expiresAt": expires.UTC().Format(time.RFC3339)}, nil
	}
	return nil, ErrAppCenterBinding
}
func (s *Service) canUpgrade(u identity.IdentityContext) bool {
	return s != nil && s.Pool != nil && u.StationID == s.StationID && slices.Contains(u.Roles, "admin") && slices.Contains(u.Scopes, "app:read") && slices.Contains(u.Scopes, "app:manage")
}
func (s *Service) UpgradeStatus(ctx context.Context, u identity.IdentityContext, key, id string) (any, error) {
	if !s.canUpgrade(u) {
		return nil, identity.Denied
	}
	if (key == "") == (id == "") {
		return nil, identity.Invalid
	}
	var op Operation
	var err error
	if key != "" {
		op, err = s.GetByIdempotencyKey(ctx, u, key)
	} else {
		op, err = read(ctx, s.Pool, u, s.StationID, id)
	}
	if err != nil || op.Action != "upgrade" {
		return nil, ErrAppCenterBinding
	}
	var preview, execution *Activity
	var installation, version, desired, state, manifest string
	err = s.Pool.QueryRow(ctx, `SELECT inp.execution->'upgrade'->'preview',inp.execution->'upgrade'->'execution',
 COALESCE(o.installation_id::text,''),COALESCE(i.app_version,''),COALESCE(i.desired_state,''),COALESCE(i.state,''),COALESCE(inp.execution->>'releaseDigest','')
 FROM station.app_operations o LEFT JOIN station.appcenter_operation_inputs inp USING(operation_id)
 LEFT JOIN station.app_installations i ON i.installation_id=o.installation_id AND i.station_id=o.station_id AND i.organization_id=o.organization_id AND i.app_id=o.app_id
 WHERE o.operation_id=$1 AND o.user_id=$2 AND o.organization_id=$3 AND o.station_id=$4`, op.OperationID, u.UserID, u.OrganizationID, s.StationID).Scan(&preview, &execution, &installation, &version, &desired, &state, &manifest)
	if err != nil {
		return nil, ErrAppCenterBinding
	}
	return map[string]any{
		"operation":      map[string]string{"operation_id": op.OperationID, "app_id": op.AppID, "app_version": op.AppVersion, "status": op.Status, "phase": op.Phase},
		"installationId": installation, "installedVersion": version, "installationState": state, "desiredState": desired, "manifestDigest": manifest,
		"preview": preview, "execution": execution, "taskResult": "unverified",
	}, nil
}
