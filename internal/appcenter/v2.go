package appcenter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

var v2IdentifierPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$`)

// ValidIdentifierV2 reports whether value conforms to the v2 groupId/publisherId/iconRef pattern.
func ValidIdentifierV2(value string) bool {
	return v2IdentifierPattern.MatchString(value)
}

// CanonicalGroupV2 returns the canonical v2 Chinese group definition and order
// for standard AppCenter groups.
func CanonicalGroupV2(id string) (GroupV2, bool) {
	switch id {
	case "image":
		return GroupV2{ID: "image", Label: "图像", Order: 10}, true
	case "music":
		return GroupV2{ID: "music", Label: "音乐", Order: 20}, true
	case "video":
		return GroupV2{ID: "video", Label: "视频", Order: 30}, true
	case "channel":
		return GroupV2{ID: "channel", Label: "渠道管理", Order: 35}, true
	case "desktop":
		return GroupV2{ID: "desktop", Label: "创作工具", Order: 40}, true
	case "system":
		return GroupV2{ID: "system", Label: "系统", Order: 50}, true
	default:
		return GroupV2{}, false
	}
}

// NonCanonicalGroupV2 orders non-standard groups after all canonical groups.
func NonCanonicalGroupV2(id string, seq int) GroupV2 {
	if seq < 0 {
		seq = 0
	}
	order := 1000 + seq
	if order > 1000000 {
		order = 1000000
	}
	return GroupV2{ID: id, Label: id, Order: order}
}

// ResolveIconRefV2 returns a schema-valid iconRef, preserving explicit Hub icon_ref
// values and falling back to deterministic brand:* icons by appID and brand.
func ResolveIconRefV2(rawIconRef, appID, brand string) *string {
	if trimmed := strings.TrimSpace(rawIconRef); ValidIdentifierV2(trimmed) {
		return Text(trimmed)
	}
	lowerApp := strings.ToLower(strings.TrimSpace(appID))
	switch lowerApp {
	case "chatgpt":
		return Text("brand:chatgpt")
	case "grok":
		return Text("brand:grok")
	case "google", "google-flow":
		return Text("brand:google")
	case "fal":
		return Text("brand:fal")
	case "higgsfield":
		return Text("brand:higgsfield")
	case "midjourney":
		return Text("brand:midjourney")
	case "apimart":
		return Text("brand:apimart")
	case "blender":
		return Text("brand:blender")
	case "comfyui":
		return Text("brand:comfyui")
	}
	lowerBrand := strings.ToLower(strings.TrimSpace(brand))
	if lowerBrand == "" && strings.Contains(lowerApp, "minimax") {
		return Text("brand:minimax")
	}
	switch lowerBrand {
	case "minimax":
		return Text("brand:minimax")
	case "github":
		return Text("brand:github")
	case "blender":
		return Text("brand:blender")
	case "comfyui":
		return Text("brand:comfyui")
	case "google":
		return Text("brand:google")
	case "chatgpt":
		return Text("brand:chatgpt")
	case "grok":
		return Text("brand:grok")
	case "fal":
		return Text("brand:fal")
	case "higgsfield":
		return Text("brand:higgsfield")
	case "midjourney":
		return Text("brand:midjourney")
	case "apimart":
		return Text("brand:apimart")
	default:
		return Text("brand:vf")
	}
}

const (
	SchemaVersionV2 = 2
	SnapshotTTLV2   = 180 * time.Second
)

type GroupV2 struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Order int    `json:"order"`
}

type DisplayV2 struct {
	Name         string   `json:"name"`
	Description  string   `json:"description"`
	GroupID      string   `json:"groupId"`
	PublisherID  string   `json:"publisherId"`
	IconRef      *string  `json:"iconRef"`
	ResourceTags []string `json:"resourceTags"`
}

type ProgressV2 struct {
	OperationID     string `json:"operationId"`
	Verb            string `json:"verb"`
	StepIndex       int    `json:"stepIndex"`
	Step            string `json:"step"`
	DownloadedBytes int64  `json:"downloadedBytes"`
	TotalBytes      *int64 `json:"totalBytes"`
	StartedAt       string `json:"startedAt"`
	DeadlineAt      string `json:"deadlineAt"`
}

type LastOperationV2 struct {
	OperationID string  `json:"operationId"`
	Action      string  `json:"action"`
	Result      string  `json:"result"`
	ReasonCode  *string `json:"reasonCode"`
	Message     *string `json:"message"`
	FinishedAt  string  `json:"finishedAt"`
}

type ActionOptionsV2 struct {
	PurgeDataAvailable *bool `json:"purgeDataAvailable,omitempty"`
	ForceConfirmation  *bool `json:"forceConfirmation,omitempty"`
}

type ActionV2 struct {
	Kind       string           `json:"kind"`
	Enabled    bool             `json:"enabled"`
	ReasonCode *string          `json:"reasonCode"`
	Placement  string           `json:"placement"`
	Variant    string           `json:"variant"`
	Options    *ActionOptionsV2 `json:"options,omitempty"`
}

type CardV2 struct {
	CardKey          string           `json:"cardKey"`
	AppID            string           `json:"appId"`
	Revision         string           `json:"revision"`
	Display          DisplayV2        `json:"display"`
	InstalledVersion *string          `json:"installedVersion"`
	CandidateVersion *string          `json:"candidateVersion"`
	UpdateAvailable  bool             `json:"updateAvailable"`
	State            string           `json:"state"`
	StateReason      *string          `json:"stateReason"`
	StateMessage     *string          `json:"stateMessage"`
	DesiredState     *string          `json:"desiredState"`
	Progress         *ProgressV2      `json:"progress"`
	LastOperation    *LastOperationV2 `json:"lastOperation"`
	Actions          []ActionV2       `json:"actions"`
}

type ViewV2 struct {
	SchemaVersion int       `json:"schemaVersion"`
	RequestID     string    `json:"requestId"`
	Scope         Scope     `json:"scope"`
	Revision      string    `json:"revision"`
	GeneratedAt   string    `json:"generatedAt"`
	SyncedAt      *string   `json:"syncedAt"`
	Stale         bool      `json:"stale"`
	Groups        []GroupV2 `json:"groups"`
	Items         []CardV2  `json:"items"`
}

type SnapshotEventV2 struct {
	SchemaVersion int    `json:"schemaVersion"`
	Type          string `json:"type"`
	Revision      string `json:"revision"`
	Cause         string `json:"cause"`
	EmittedAt     string `json:"emittedAt"`
}

type ProgressEventV2 struct {
	SchemaVersion int        `json:"schemaVersion"`
	Type          string     `json:"type"`
	CardKey       string     `json:"cardKey"`
	AppID         string     `json:"appId"`
	Progress      ProgressV2 `json:"progress"`
	EmittedAt     string     `json:"emittedAt"`
}

type CommandOptionsV2 struct {
	PreviewToken   string `json:"previewToken,omitempty"`
	RequireIdle    bool   `json:"requireIdle,omitempty"`
	DatabaseAccess bool   `json:"databaseAccess,omitempty"`
	PurgeData      *bool  `json:"purgeData,omitempty"`
	Force          *bool  `json:"force,omitempty"`
}

type CommandRequestV2 struct {
	SchemaVersion    int               `json:"schemaVersion"`
	RequestID        string            `json:"requestId"`
	IdempotencyKey   string            `json:"idempotencyKey"`
	CardKey          string            `json:"cardKey"`
	Action           string            `json:"action"`
	ExpectedRevision string            `json:"expectedRevision"`
	TargetVersion    *string           `json:"targetVersion"`
	Options          *CommandOptionsV2 `json:"options,omitempty"`
}

type CommandAcceptedV2 struct {
	SchemaVersion int    `json:"schemaVersion"`
	Status        string `json:"status"`
	OperationID   string `json:"operationId"`
	Replayed      bool   `json:"replayed"`
	DeadlineAt    string `json:"deadlineAt"`
}

type CommandRejectedV2 struct {
	SchemaVersion     int     `json:"schemaVersion"`
	Status            string  `json:"status"`
	HTTPStatus        int     `json:"httpStatus"`
	Code              string  `json:"code"`
	Message           string  `json:"message"`
	ActiveOperationID *string `json:"activeOperationId"`
}

// MapActionToVerb maps a lifecycle action (including legacy delete/adopt) to its v2 progress verb.
func MapActionToVerb(action string) string {
	switch action {
	case "install", "adopt":
		return "installing"
	case "upgrade":
		return "upgrading"
	case "start":
		return "starting"
	case "stop":
		return "stopping"
	case "restart":
		return "restarting"
	case "remove", "delete":
		return "removing"
	default:
		return "installing"
	}
}

// MapLegacyActionToV2 translates storage action names (delete/adopt) to v2 lifecycleAction names.
func MapLegacyActionToV2(action string) string {
	switch action {
	case "delete":
		return "remove"
	case "adopt":
		return "install"
	default:
		return action
	}
}

// MapPhaseToStep collapses internal v1 phases into the 3 coarse v2 progress steps.
func MapPhaseToStep(phase string) (int, string) {
	switch phase {
	case "downloading", "verifying":
		return 1, "downloading"
	case "starting", "warming":
		return 3, "waiting_start"
	default:
		// checking, installing, stopping, deleting
		return 2, "deploying"
	}
}

// ValidateProgressV2Semantics verifies cross-field invariants that JSON Schema cannot express.
func ValidateProgressV2Semantics(p ProgressV2) error {
	if p.TotalBytes != nil && p.DownloadedBytes > *p.TotalBytes {
		return errors.New("downloadedBytes exceeds totalBytes")
	}
	started, err := time.Parse(time.RFC3339Nano, p.StartedAt)
	if err != nil {
		return fmt.Errorf("invalid startedAt: %w", err)
	}
	deadline, err := time.Parse(time.RFC3339Nano, p.DeadlineAt)
	if err != nil {
		return fmt.Errorf("invalid deadlineAt: %w", err)
	}
	if deadline.Before(started) {
		return errors.New("deadlineAt precedes startedAt")
	}
	return nil
}

// ValidateCardV2Semantics checks D1 primary-button, abnormal narrowing, and progress semantics.
func ValidateCardV2Semantics(c CardV2) error {
	if c.Progress != nil {
		if err := ValidateProgressV2Semantics(*c.Progress); err != nil {
			return err
		}
	}
	if (c.State == "running" || c.State == "stopped") && c.InstalledVersion == nil {
		return errors.New("running or stopped card must have installedVersion")
	}
	if c.State != "not_installed" && c.State != "processing" {
		for _, a := range c.Actions {
			if a.Kind == "open" && a.Placement != "primary" {
				return errors.New("D1 violation: installed card open action must be primary")
			}
		}
	}
	if c.State == "abnormal" && c.StateReason != nil && (*c.StateReason == "INSTALL_INCOMPLETE" || *c.StateReason == "BINDING_CONFLICT") {
		for _, a := range c.Actions {
			switch a.Kind {
			case "open", "remove":
				// allowed
			case "install":
				if *c.StateReason == "INSTALL_INCOMPLETE" && a.Variant != "retry" {
					return errors.New("INSTALL_INCOMPLETE install action must use variant=retry")
				}
				if *c.StateReason == "BINDING_CONFLICT" && a.Variant != "adopt" {
					return errors.New("BINDING_CONFLICT install action must use variant=adopt")
				}
			default:
				return fmt.Errorf("action %s not allowed for %s", a.Kind, *c.StateReason)
			}
		}
	}
	return nil
}

// CardV2Input carries authoritative Core facts for projecting one v2 card.
type CardV2Input struct {
	CardKey               string
	AppID                 string
	Display               DisplayV2
	Installed             bool
	InstallationState     string // pending, installed, failed, removed
	InstalledVersion      string
	CandidateVersion      string
	DesiredState          string // running, stopped
	HasActiveOperation    bool
	ActiveOp              *ProgressV2
	LastOp                *LastOperationV2
	ProbeHealthy          bool
	ConsecutiveProbeFails int
	BindingConflict       bool
	UpgradeFailed         bool
	StopFailed            bool
	WorkloadStopped       bool
	StartTimedOut         bool
	CanManage             bool
	IsModelApp            bool
	StopGateEnabled       bool
	SupportsPurgeData     bool
	ForceUpgradeRequired  bool
}

// ProjectCardV2 deterministically projects a v2 card from Core facts.
func ProjectCardV2(in CardV2Input) CardV2 {
	if in.Display.ResourceTags == nil {
		in.Display.ResourceTags = []string{}
	}

	isConfirmedInstalled := in.Installed && (in.InstallationState == "" || in.InstallationState == "installed")
	var installedVer *string
	if isConfirmedInstalled && in.InstalledVersion != "" {
		v := in.InstalledVersion
		installedVer = &v
	}
	var candidateVer *string
	if in.CandidateVersion != "" {
		v := in.CandidateVersion
		candidateVer = &v
	}

	// A station may already run a newer build than the shared catalog.
	// Same-version recovery is not an update offered by the app directory.
	card := CardV2{
		CardKey:          in.CardKey,
		AppID:            in.AppID,
		Display:          in.Display,
		InstalledVersion: installedVer,
		CandidateVersion: candidateVer,
		UpdateAvailable:  installedVer != nil && VersionNewer(in.CandidateVersion, *installedVer),
		LastOperation:    in.LastOp,
		Actions:          []ActionV2{},
	}

	// Determine state, stateReason, stateMessage, desiredState, progress.
	switch {
	case in.HasActiveOperation && in.ActiveOp != nil:
		card.State = "processing"
		card.Progress = in.ActiveOp
		if isConfirmedInstalled && in.DesiredState != "" {
			d := in.DesiredState
			card.DesiredState = &d
		}
	case in.BindingConflict:
		card.State = "abnormal"
		r := "BINDING_CONFLICT"
		m := "检测到已有外部部署，请接管或移除"
		card.StateReason = &r
		card.StateMessage = &m
		d := normalizeDesiredState(in.DesiredState)
		card.DesiredState = &d
	case !in.Installed || in.InstallationState == "removed":
		card.State = "not_installed"
		card.InstalledVersion = nil
		card.DesiredState = nil
		card.UpdateAvailable = false
	case in.InstallationState == "pending" || in.InstallationState == "failed":
		card.State = "abnormal"
		r := "INSTALL_INCOMPLETE"
		m := "安装未完成，请重试安装或移除"
		card.StateReason = &r
		card.StateMessage = &m
		d := normalizeDesiredState(in.DesiredState)
		card.DesiredState = &d
	case in.StopFailed && !stopConvergedToZero(in):
		card.State = "abnormal"
		r := "STOP_FAILED"
		m := "停止超时，等待在途任务完成后自动收敛"
		card.StateReason = &r
		card.StateMessage = &m
		d := "stopped"
		card.DesiredState = &d
	case in.UpgradeFailed && !upgradeRolledBackHealthy(in):
		card.State = "abnormal"
		r := "UPGRADE_FAILED"
		m := "更新失败，暂无更高版本可重试"
		if card.UpdateAvailable {
			m = "更新失败，可重试更新或移除"
		}
		card.StateReason = &r
		card.StateMessage = &m
		d := normalizeDesiredState(in.DesiredState)
		card.DesiredState = &d
	case in.StartTimedOut:
		card.State = "abnormal"
		r := "START_TIMEOUT"
		m := "应用启动超时，请检查日志或重启"
		card.StateReason = &r
		card.StateMessage = &m
		d := normalizeDesiredState(in.DesiredState)
		card.DesiredState = &d
	case normalizeDesiredState(in.DesiredState) == "stopped":
		card.State = "stopped"
		d := "stopped"
		card.DesiredState = &d
	case !in.ProbeHealthy && in.ConsecutiveProbeFails >= 2:
		card.State = "abnormal"
		r := "PROBE_FAILED"
		m := "应用健康检查连续失败，请重启或查看日志"
		card.StateReason = &r
		card.StateMessage = &m
		d := "running"
		card.DesiredState = &d
	default:
		card.State = "running"
		d := "running"
		card.DesiredState = &d
	}

	card.Actions = projectActionsV2(in, card)
	card.Revision = computeCardRevisionV2(card)
	return card
}

// upgradeRolledBackHealthy reports lifecycle-v2 §5.5 "更新失败，旧版仍在跑": the
// failed upgrade left an installed version that is expected to run and still
// passes the light probe. Such cards stay running with lastOperation attached.
func upgradeRolledBackHealthy(in CardV2Input) bool {
	return in.InstalledVersion != "" && normalizeDesiredState(in.DesiredState) == "running" && in.ProbeHealthy
}

// stopConvergedToZero reports lifecycle-v2 §9.4 / acceptance S7: when a stop
// operation timed out or failed while in-flight leased work was still draining,
// the card stays abnormal / STOP_FAILED until the workload is observed scaled
// to zero under desired_state=stopped, then converges to stopped while keeping
// lastOperation attached.
func stopConvergedToZero(in CardV2Input) bool {
	return in.Installed && normalizeDesiredState(in.DesiredState) == "stopped" && in.WorkloadStopped
}

func normalizeDesiredState(v string) string {
	if v == "stopped" {
		return "stopped"
	}
	return "running"
}

func projectActionsV2(in CardV2Input, card CardV2) []ActionV2 {
	var denied *string
	if !in.CanManage {
		c := "PERMISSION_DENIED"
		denied = &c
	}
	boolPtr := func(b bool) *bool { return &b }

	switch card.State {
	case "not_installed":
		return []ActionV2{{
			Kind:       "install",
			Enabled:    in.CanManage && card.CandidateVersion != nil,
			ReasonCode: denied,
			Placement:  "primary",
			Variant:    "default",
		}}
	case "processing":
		if in.Installed && (in.InstallationState == "" || in.InstallationState == "installed") {
			return []ActionV2{{
				Kind:       "open",
				Enabled:    false,
				ReasonCode: Text("OPERATION_IN_PROGRESS"),
				Placement:  "primary",
				Variant:    "default",
			}}
		}
		return []ActionV2{}
	case "abnormal":
		reason := ""
		if card.StateReason != nil {
			reason = *card.StateReason
		}
		if reason == "INSTALL_INCOMPLETE" {
			// D1: open stays the primary read-only host entry but cannot load a
			// half-installed app; only retry install and remove may mutate.
			return []ActionV2{
				{Kind: "open", Enabled: false, ReasonCode: Text("INSTALL_INCOMPLETE"), Placement: "primary", Variant: "default"},
				{Kind: "install", Enabled: in.CanManage, ReasonCode: denied, Placement: "inline", Variant: "retry"},
				{Kind: "remove", Enabled: in.CanManage, ReasonCode: denied, Placement: "menu", Variant: "default", Options: &ActionOptionsV2{PurgeDataAvailable: boolPtr(in.SupportsPurgeData)}},
			}
		}
		if reason == "BINDING_CONFLICT" {
			return []ActionV2{
				{Kind: "install", Enabled: in.CanManage, ReasonCode: denied, Placement: "primary", Variant: "adopt"},
				{Kind: "remove", Enabled: in.CanManage, ReasonCode: denied, Placement: "menu", Variant: "default", Options: &ActionOptionsV2{PurgeDataAvailable: boolPtr(in.SupportsPurgeData)}},
			}
		}
		// D1 Option A: installed abnormal card keeps open as primary, restart as inline.
		actions := []ActionV2{
			{Kind: "open", Enabled: true, ReasonCode: nil, Placement: "primary", Variant: "default"},
			{Kind: "restart", Enabled: in.CanManage, ReasonCode: denied, Placement: "inline", Variant: "default"},
		}
		if card.UpdateAvailable {
			actions = append(actions, ActionV2{
				Kind:       "upgrade",
				Enabled:    in.CanManage && card.CandidateVersion != nil,
				ReasonCode: denied,
				Placement:  "menu",
				Variant:    "default",
				Options:    &ActionOptionsV2{ForceConfirmation: boolPtr(in.ForceUpgradeRequired)},
			})
		}
		actions = append(actions, ActionV2{
			Kind:       "remove",
			Enabled:    in.CanManage,
			ReasonCode: denied,
			Placement:  "menu",
			Variant:    "default",
			Options:    &ActionOptionsV2{PurgeDataAvailable: boolPtr(in.SupportsPurgeData)},
		})
		return actions
	case "stopped":
		// D1 Option A: primary is open, inline is start.
		actions := []ActionV2{
			{Kind: "open", Enabled: true, ReasonCode: nil, Placement: "primary", Variant: "default"},
			{Kind: "start", Enabled: in.CanManage, ReasonCode: denied, Placement: "inline", Variant: "default"},
		}
		if card.UpdateAvailable {
			actions = append(actions, ActionV2{
				Kind:       "upgrade",
				Enabled:    in.CanManage && card.CandidateVersion != nil,
				ReasonCode: denied,
				Placement:  "menu",
				Variant:    "default",
				Options:    &ActionOptionsV2{ForceConfirmation: boolPtr(in.ForceUpgradeRequired)},
			})
		}
		actions = append(actions, ActionV2{
			Kind:       "remove",
			Enabled:    in.CanManage,
			ReasonCode: denied,
			Placement:  "menu",
			Variant:    "default",
			Options:    &ActionOptionsV2{PurgeDataAvailable: boolPtr(in.SupportsPurgeData)},
		})
		return actions
	default: // running
		actions := []ActionV2{
			{Kind: "open", Enabled: true, ReasonCode: nil, Placement: "primary", Variant: "default"},
		}
		if card.UpdateAvailable {
			actions = append(actions, ActionV2{
				Kind:       "upgrade",
				Enabled:    in.CanManage && card.CandidateVersion != nil,
				ReasonCode: denied,
				Placement:  "inline",
				Variant:    "default",
				Options:    &ActionOptionsV2{ForceConfirmation: boolPtr(in.ForceUpgradeRequired)},
			})
		}
		actions = append(actions, ActionV2{
			Kind:       "restart",
			Enabled:    in.CanManage,
			ReasonCode: denied,
			Placement:  "menu",
			Variant:    "default",
		})
		// Per lifecycle-v2 §9.5: hide stop on model apps until stop gate is enabled.
		if !in.IsModelApp || in.StopGateEnabled {
			actions = append(actions, ActionV2{
				Kind:       "stop",
				Enabled:    in.CanManage,
				ReasonCode: denied,
				Placement:  "menu",
				Variant:    "default",
			})
		}
		actions = append(actions, ActionV2{
			Kind:       "remove",
			Enabled:    in.CanManage,
			ReasonCode: denied,
			Placement:  "menu",
			Variant:    "default",
			Options:    &ActionOptionsV2{PurgeDataAvailable: boolPtr(in.SupportsPurgeData)},
		})
		return actions
	}
}

func computeCardRevisionV2(card CardV2) string {
	copyCard := card
	copyCard.Revision = ""
	raw, _ := json.Marshal(copyCard)
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ComputeViewRevisionV2 computes a stable sha256 revision over all cards in a view,
// normalized by CardKey so presentation ordering changes alone remain idempotent.
func ComputeViewRevisionV2(items []CardV2) string {
	parts := make([]string, 0, len(items))
	for _, item := range items {
		parts = append(parts, item.CardKey+"="+item.Revision)
	}
	sort.Strings(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ProjectLastOperationV2 converts an operation record into a v2 LastOperationV2,
// mapping status=failed + errorCode=OPERATION_TIMEOUT to result=timed_out.
func ProjectLastOperationV2(opID, action, status, errorCode, errorMessage string, finishedAt time.Time) *LastOperationV2 {
	if opID == "" || (status != "succeeded" && status != "failed") {
		return nil
	}
	res := status
	if status == "failed" && errorCode == "OPERATION_TIMEOUT" {
		res = "timed_out"
	}
	var rc, msg *string
	if errorCode != "" {
		c := errorCode
		rc = &c
	}
	if errorMessage != "" {
		m := errorMessage
		if len(m) > 200 {
			m = m[:200]
		}
		msg = &m
	}
	return &LastOperationV2{
		OperationID: opID,
		Action:      MapLegacyActionToV2(action),
		Result:      res,
		ReasonCode:  rc,
		Message:     msg,
		FinishedAt:  finishedAt.UTC().Format(time.RFC3339),
	}
}
