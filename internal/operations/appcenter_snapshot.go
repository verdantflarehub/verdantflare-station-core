package operations

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	pb "github.com/verdantflarehub/verdantflare-station-core/internal/runtimev1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	appSnapshotSchemaVersion = 1
	maxSnapshotPayloadBytes  = 1 << 20 // 1 MiB
)

var (
	ErrAppNotInstalled         = errors.New("APP_NOT_INSTALLED")
	ErrSnapshotUnsupported     = errors.New("SNAPSHOT_UNSUPPORTED")
	ErrSnapshotBindingMismatch = errors.New("SNAPSHOT_BINDING_MISMATCH")
	ErrSnapshotUnavailable     = errors.New("SNAPSHOT_UNAVAILABLE")
	ErrSnapshotInvalidPayload  = errors.New("SNAPSHOT_INVALID_PAYLOAD")
)

type AppSnapshot struct {
	SchemaVersion  int                   `json:"schemaVersion"`
	App            string                `json:"app"`
	InstallationID string                `json:"installationId"`
	Category       string                `json:"category"`
	Namespace      string                `json:"namespace"`
	Workload       string                `json:"workload"`
	Replicas       int                   `json:"replicas"`
	Deployment     *SnapshotDeployment   `json:"deployment"`
	TakenAt        string                `json:"takenAt"`
	Helm           *SnapshotHelm         `json:"helm"`
	Pods           []SnapshotPod         `json:"pods"`
	WorkloadRefs   SnapshotWorkloadRefs  `json:"workloadRefs"`
	Activity       *SnapshotActivity     `json:"activity"`
	Registry       *SnapshotRegistry     `json:"registry"`
}

type SnapshotDeployment struct {
	Name          string  `json:"name"`
	Replicas      int     `json:"replicas"`
	ReadyReplicas int     `json:"readyReplicas"`
	Image         *string `json:"image"`
}

type SnapshotPod struct {
	Name        string  `json:"name"`
	Image       string  `json:"image"`
	ImageDigest *string `json:"imageDigest"`
	Ready       bool    `json:"ready"`
	Restarts    int32   `json:"restarts"`
}

type SnapshotWorkloadRefs struct {
	PVCs    []SnapshotPVCRef `json:"pvcs"`
	Secrets []string         `json:"secrets"`
}

type SnapshotPVCRef struct {
	Name     string  `json:"name"`
	Phase    *string `json:"phase"`
	Capacity *string `json:"capacity"`
}

type SnapshotStudioDeclarations struct {
	Dashboard           bool    `json:"dashboard"`
	Navigation          bool    `json:"navigation"`
	DashboardAppVersion *string `json:"dashboardAppVersion,omitempty"`
	NavigationEntry     *string `json:"navigationEntry,omitempty"`
	NavigationChildren  *int    `json:"navigationChildren,omitempty"`
}

type SnapshotHelmRevision struct {
	Revision      int     `json:"revision"`
	Status        string  `json:"status"`
	Chart         *string `json:"chart"`
	AppVersion    *string `json:"appVersion"`
	Updated       *string `json:"updated"`
	StationBound  bool    `json:"stationBound"`
	PackageDigest *string `json:"packageDigest"`
}

type SnapshotHelm struct {
	Revision             int                         `json:"revision"`
	Status               string                      `json:"status"`
	Chart                *string                     `json:"chart"`
	AppVersion           *string                     `json:"appVersion"`
	Updated              *string                     `json:"updated"`
	StationBound         bool                        `json:"stationBound"`
	PackageDigest        *string                     `json:"packageDigest"`
	Deployment           *string                     `json:"deployment"`
	Studio               *SnapshotStudioDeclarations `json:"studio"`
	ActivityDeclared     bool                        `json:"activityDeclared"`
	DeclaredCapabilities *int                        `json:"declaredCapabilities"`
	ValuesSha256         string                      `json:"valuesSha256"`
	History              []SnapshotHelmRevision      `json:"history"`
}

type SnapshotActivity struct {
	Status         string `json:"status,omitempty"`
	Reason         string `json:"reason,omitempty"`
	Replicas       *int   `json:"replicas,omitempty"`
	SchemaVersion  *int   `json:"schema_version,omitempty"`
	Scope          string `json:"scope,omitempty"`
	ActiveCount    *int   `json:"active_count,omitempty"`
	SubmittedCount *int   `json:"submitted_count,omitempty"`
}

type SnapshotRegistryInstance struct {
	Generation    any    `json:"generation"`
	ExecutionURL  string `json:"execution_url"`
	Version       string `json:"version"`
	SchemaVersion any    `json:"schema_version"`
	Capabilities  int    `json:"capabilities"`
}

type SnapshotRegistryStatus struct {
	State      string `json:"state"`
	ReasonCode string `json:"reason_code"`
	Revision   any    `json:"revision"`
}

type SnapshotRegistry struct {
	Kind           string                      `json:"kind,omitempty"`
	Source         string                      `json:"source,omitempty"`
	StatusRaw      json.RawMessage             `json:"status,omitempty"`
	Reason         string                      `json:"reason,omitempty"`
	Instances      []SnapshotRegistryInstance  `json:"instances,omitempty"`
	Key            string                      `json:"key,omitempty"`
	Domain         *string                     `json:"domain,omitempty"`
	AppID          *string                     `json:"appId,omitempty"`
	InstallationID *string                     `json:"installationId,omitempty"`
	Endpoint       *string                     `json:"endpoint,omitempty"`
	HealthEndpoint *string                     `json:"healthEndpoint,omitempty"`
	Version        *string                     `json:"version,omitempty"`
	UpdatedAt      *string                     `json:"updatedAt,omitempty"`
	ToolsCount     *int                        `json:"toolsCount,omitempty"`
	Studio         *SnapshotStudioDeclarations `json:"studio,omitempty"`
}

func ValidSnapshotAppID(appID string) bool {
	return appCenterAppName.MatchString(appID)
}

func (s *Service) SnapshotApp(ctx context.Context, actor identity.IdentityContext, appID string) (*AppSnapshot, error) {
	if !slices.Contains(actor.Roles, "admin") || !slices.Contains(actor.Scopes, "app:read") || !slices.Contains(actor.Scopes, "app:manage") {
		return nil, identity.Denied
	}
	if !ValidSnapshotAppID(appID) {
		return nil, identity.Invalid
	}
	if s == nil || s.AppCenterRuntime == nil || (s.Pool == nil && s.SnapshotInstallationLookup == nil) {
		return nil, ErrSnapshotUnavailable
	}

	inst, err := s.lookupSnapshotInstallation(ctx, actor.OrganizationID, s.StationID, appID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, ErrAppNotInstalled) {
			return nil, ErrAppNotInstalled
		}
		return nil, ErrSnapshotUnavailable
	}
	if inst.OrganizationID != actor.OrganizationID || inst.StationID != s.StationID || inst.State == "removed" || inst.State == "uninstalled" {
		return nil, ErrAppNotInstalled
	}

	templateDigest, categoryHint := s.resolveSnapshotHints(ctx, appID, inst.AppVersion)

	callCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	resp, err := s.AppCenterRuntime.SnapshotApp(callCtx, &pb.AppSnapshotRequest{
		SchemaVersion:  appSnapshotSchemaVersion,
		OrganizationId: actor.OrganizationID,
		StationId:      s.StationID,
		InstallationId: inst.InstallationID,
		AppId:          appID,
		AppVersion:     inst.AppVersion,
		TemplateDigest: templateDigest,
		CategoryHint:   categoryHint,
	})
	if err != nil {
		return nil, mapSnapshotRPCError(err)
	}
	return validateAndProjectSnapshot(resp, appID, inst.InstallationID)
}

func (s *Service) lookupSnapshotInstallation(ctx context.Context, orgID, stationID, appID string) (Installation, error) {
	if s.SnapshotInstallationLookup != nil {
		return s.SnapshotInstallationLookup(ctx, orgID, stationID, appID)
	}
	var inst Installation
	err := s.Pool.QueryRow(
		ctx,
		`SELECT installation_id::text, app_id, app_version, station_id::text, organization_id::text, state
		   FROM station.app_installations
		  WHERE station_id=$1 AND organization_id=$2 AND app_id=$3 AND state NOT IN ('removed', 'uninstalled')
		  LIMIT 1`,
		stationID, orgID, appID,
	).Scan(&inst.InstallationID, &inst.AppID, &inst.AppVersion, &inst.StationID, &inst.OrganizationID, &inst.State)
	return inst, err
}

func (s *Service) resolveSnapshotHints(ctx context.Context, appID, appVersion string) (string, string) {
	var digest, categoryHint string
	if s.Catalog == nil {
		return "", ""
	}
	if helm, ok := s.Catalog.ResolveHelm(ctx, appID, appVersion); ok && helm.PackageDigest != "" {
		digest = helm.PackageDigest
	}
	if entry, ok := s.Catalog.Entry(appID); ok {
		switch entry.GroupID {
		case "channel", "mcp", "system", "model":
			categoryHint = entry.GroupID
		}
	}
	return digest, categoryHint
}

func mapSnapshotRPCError(err error) error {
	switch status.Code(err) {
	case codes.Unimplemented:
		return ErrSnapshotUnsupported
	case codes.InvalidArgument:
		return identity.Invalid
	case codes.NotFound:
		return ErrAppNotInstalled
	case codes.FailedPrecondition:
		return ErrSnapshotBindingMismatch
	case codes.PermissionDenied:
		return identity.Denied
	default:
		return ErrSnapshotUnavailable
	}
}

func validateAndProjectSnapshot(resp *pb.AppSnapshotResponse, expectedAppID, expectedInstallationID string) (*AppSnapshot, error) {
	if resp == nil || resp.SchemaVersion != appSnapshotSchemaVersion || len(resp.SnapshotJson) == 0 || len(resp.SnapshotJson) > maxSnapshotPayloadBytes {
		return nil, ErrSnapshotInvalidPayload
	}
	if _, err := time.Parse(time.RFC3339, resp.TakenAt); err != nil {
		return nil, ErrSnapshotInvalidPayload
	}
	var snap AppSnapshot
	dec := json.NewDecoder(bytes.NewReader(resp.SnapshotJson))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&snap); err != nil {
		return nil, ErrSnapshotInvalidPayload
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, ErrSnapshotInvalidPayload
	}
	if snap.SchemaVersion != appSnapshotSchemaVersion || snap.App != expectedAppID || snap.InstallationID != expectedInstallationID {
		return nil, ErrSnapshotInvalidPayload
	}
	if snap.Registry != nil {
		if err := sanitizeAndValidateRegistry(snap.Registry); err != nil {
			return nil, ErrSnapshotInvalidPayload
		}
	}
	return &snap, nil
}

func sanitizeAndValidateRegistry(reg *SnapshotRegistry) error {
	if len(reg.StatusRaw) > 0 && string(bytes.TrimSpace(reg.StatusRaw)) != "null" {
		trimmed := bytes.TrimSpace(reg.StatusRaw)
		if trimmed[0] == '"' {
			var s string
			if err := json.Unmarshal(trimmed, &s); err != nil {
				return err
			}
			switch s {
			case "not_applicable", "not_found", "skipped", "probe_unavailable", "error":
			default:
				return ErrSnapshotInvalidPayload
			}
		} else if trimmed[0] == '{' {
			var st SnapshotRegistryStatus
			dec := json.NewDecoder(bytes.NewReader(trimmed))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&st); err != nil {
				return err
			}
			if err := dec.Decode(new(any)); err != io.EOF {
				return err
			}
		} else {
			return ErrSnapshotInvalidPayload
		}
	}
	for i := range reg.Instances {
		reg.Instances[i].ExecutionURL = stripURLUserinfo(reg.Instances[i].ExecutionURL)
	}
	if reg.Endpoint != nil {
		clean := stripURLUserinfo(*reg.Endpoint)
		reg.Endpoint = &clean
	}
	if reg.HealthEndpoint != nil {
		clean := stripURLUserinfo(*reg.HealthEndpoint)
		reg.HealthEndpoint = &clean
	}
	return nil
}

func stripURLUserinfo(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if u.User != nil {
		u.User = nil
	}
	return u.String()
}
