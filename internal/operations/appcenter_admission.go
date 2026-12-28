package operations

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/appcenter"
	"github.com/verdantflarehub/verdantflare-station-core/internal/catalog"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/recoverybaseline"
	pb "github.com/verdantflarehub/verdantflare-station-core/internal/runtimev1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"time"
)

var ErrAppCenterUnsupported = errors.New("ACTION_UNSUPPORTED")
var appCenterAppName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
var appCenterVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// A protected OCI upgrade may reconcile the exact installed version after an
// out-of-band deployment. Admission still binds the published package and live
// workload; Runtime independently rejects actual image downgrades and drift.
func appCenterUpgradeVersionAllowed(target, installed string) bool {
	return appCenterVersion.MatchString(target) && appCenterVersion.MatchString(installed) &&
		(target == installed || appcenter.VersionNewer(target, installed))
}

var appCenterKubernetesName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

type AppCenterReleasePolicy struct {
	AppID       string   `json:"appId"`
	AppVersion  string   `json:"appVersion"`
	ReleaseKind string   `json:"releaseKind"`
	ReleaseRef  string   `json:"releaseRef"`
	Actions     []string `json:"actions"`
}

// Configuration and original release bytes are operator-controlled. Neither a
// browser request nor the catalog chooses a source path or RPC endpoint.
type AppCenterAdmissionSource struct {
	Path               string
	Catalog            *catalog.Service
	Management         *TransitionReleases
	Dashboard          *DashboardReleases
	Runtime            pb.AppCenterRuntimeClient
	DevelopmentUpgrade *DevelopmentUpgrade
}

type AppCenterAdmissionResult struct {
	Execution   AppCenterExecution
	Observation *pb.AppCenterObservation
}

func (s *AppCenterAdmissionSource) policies(ctx context.Context) ([]AppCenterReleasePolicy, error) {
	if s == nil || s.Path == "" || ctx.Err() != nil {
		return nil, ErrAppCenterUnsupported
	}
	root, err := os.OpenRoot(filepath.Dir(s.Path))
	if err != nil {
		return nil, ErrAppCenterRelease
	}
	defer root.Close()
	raw, err := materialRead(ctx, root, filepath.Base(s.Path), 2<<20)
	if err != nil {
		return nil, ErrAppCenterRelease
	}
	var cfg struct {
		SchemaVersion int                      `json:"schemaVersion"`
		Enabled       *bool                    `json:"enabled"`
		Releases      []AppCenterReleasePolicy `json:"releases"`
	}
	if appcenter.Decode(bytes.NewReader(raw), "command-registry", 2<<20, &cfg) != nil || cfg.SchemaVersion != 1 || cfg.Enabled == nil || cfg.Releases == nil || len(cfg.Releases) > 128 {
		return nil, ErrAppCenterRelease
	}
	seen := map[string]bool{}
	for _, p := range cfg.Releases {
		key := p.AppID + "@" + p.AppVersion
		if !appCenterAppName.MatchString(p.AppID) || len(p.AppVersion) > 64 || !appCenterVersion.MatchString(p.AppVersion) ||
			!slices.Contains([]string{"management-release", "dashboard-release"}, p.ReleaseKind) || !transitionName.MatchString(p.ReleaseRef) ||
			len(p.Actions) == 0 || len(p.Actions) > 5 || seen[key] {
			return nil, ErrAppCenterRelease
		}
		seen[key] = true
		actions := map[string]bool{}
		for _, action := range p.Actions {
			if !slices.Contains([]string{"install", "start", "stop", "restart", "delete"}, action) || actions[action] {
				return nil, ErrAppCenterRelease
			}
			actions[action] = true
		}
	}
	if !*cfg.Enabled {
		return nil, ErrAppCenterUnsupported
	}
	return cfg.Releases, nil
}

func (s *AppCenterAdmissionSource) Admit(ctx context.Context, actor identity.IdentityContext, command Command, installed *Installation) (AppCenterExecution, error) {
	result, err := s.Read(ctx, actor, command, installed)
	return result.Execution, err
}

// resolve verifies only local policy and immutable release material. Listing
// candidates must never use Runtime inspection as a read dependency.
func (s *AppCenterAdmissionSource) resolve(ctx context.Context, actor identity.IdentityContext, command Command, installed *Installation) (AppCenterExecution, error) {
	return s.resolveWithOptions(ctx, actor, command, installed, nil, false)
}

func (s *AppCenterAdmissionSource) resolveWithOptions(ctx context.Context, actor identity.IdentityContext, command Command, installed *Installation, fallbackHelm *catalog.Helm, allowIncompleteDelete bool) (AppCenterExecution, error) {
	var zero AppCenterExecution
	var developmentHelm *catalog.Helm
	if !slices.Contains(actor.Roles, "admin") || !slices.Contains(actor.Scopes, "app:manage") || !slices.Contains(actor.Scopes, "app:read") ||
		actor.StationID != command.StationID || actor.OrganizationID != command.OrganizationID {
		return zero, identity.Denied
	}
	if command.Action == "install" {
		if installed != nil {
			return zero, ErrAppCenterBinding
		}
		if command.adoptExisting {
			b, err := adoptionBaseline(actor, command)
			if err != nil {
				return zero, err
			}
			if b == nil {
				return zero, ErrAppCenterBinding
			}
			return AppCenterExecution{
				SchemaVersion: 4, Action: command.Action, AppID: b.AppID, AppVersion: b.TargetVersion,
				ReleaseDigest: b.Adoption.ManifestDigest, TemplateDigest: b.TargetPackageDigest,
				PolicyRevision: appcenter.Digest([]string{"studio.appcenter.adoption.v1", b.Digest}),
				WorkloadUID:    b.WorkloadUID, AdoptionInstallationID: b.InstallationID,
				RecoveryBaselineID: b.ID, RecoveryBaselineDigest: b.Digest,
			}, nil
		}
	} else if command.Action == "upgrade" {
		if installed == nil || installed.StationID != actor.StationID || installed.OrganizationID != actor.OrganizationID || installed.AppID != command.AppID ||
			!appCenterUpgradeVersionAllowed(command.AppVersion, installed.AppVersion) || installed.State != "installed" {
			return zero, ErrAppCenterBinding
		}
		if s == nil || s.Catalog == nil {
			return zero, ErrAppCenterUnsupported
		}
		entry, ok := s.Catalog.Entry(command.AppID)
		if !ok {
			return zero, ErrAppCenterBinding
		}
		if entry.Version != command.AppVersion {
			pin := s.DevelopmentUpgrade
			if !pin.matches(actor, installed, command.AppID, entry.Version, command.AppVersion) {
				return zero, ErrAppCenterBinding
			}
			var err error
			developmentHelm, _, err = s.Catalog.ResolveDevelopmentCandidate(ctx, pin.AppID, pin.CandidateVersion, pin.ManifestDigest, pin.PackageDigest, false)
			if err != nil {
				return zero, ErrAppCenterRelease
			}
		}
	} else if command.Action == "start" || command.Action == "stop" || command.Action == "restart" || command.Action == "delete" {
		stateOK := installed != nil && (installed.State == "installed" || (allowIncompleteDelete && command.Action == "delete" && (installed.State == "failed" || installed.State == "pending")))
		if !stateOK || installed.StationID != actor.StationID || installed.OrganizationID != actor.OrganizationID || installed.AppID != command.AppID ||
			installed.AppVersion != command.AppVersion {
			return zero, ErrAppCenterBinding
		}
	} else {
		return zero, ErrAppCenterUnsupported
	}
	buildOCIExecution := func(helm *catalog.Helm) (AppCenterExecution, error) {
		installedVer := ""
		if installed != nil {
			installedVer = installed.AppVersion
		}
		catalogVer := command.AppVersion
		catalogManifest := helm.ManifestDigest
		catalogPackage := helm.PackageDigest
		if s != nil && s.Catalog != nil {
			if entry, ok := s.Catalog.Entry(command.AppID); developmentHelm == nil && ok && entry.Version != "" {
				catalogVer = entry.Version
				if entry.Helm != nil && entry.Helm.ManifestDigest != "" && entry.Helm.PackageDigest != "" {
					catalogManifest = entry.Helm.ManifestDigest
					catalogPackage = entry.Helm.PackageDigest
				}
			}
		}
		policy := AppCenterReleasePolicy{
			AppID:       command.AppID,
			AppVersion:  catalogVer,
			ReleaseKind: "oci-chart",
			ReleaseRef:  installedVer,
			Actions:     []string{"delete", "install", "restart", "start", "stop", "upgrade"},
		}
		execution := AppCenterExecution{
			SchemaVersion:  1,
			AppID:          command.AppID,
			AppVersion:     command.AppVersion,
			Action:         command.Action,
			ReleaseDigest:  helm.ManifestDigest,
			TemplateDigest: helm.PackageDigest,
			Source:         "market",
			marketRelease:  true,
		}
		if command.Action == "upgrade" && installed != nil {
			// Every new OCI upgrade requires the live-image floor, including
			// forward upgrades whose installation record is already stale.
			execution.SchemaVersion = 2
		}
		if command.Action == "upgrade" && installed != nil {
			b, err := recoveryForInstallation(actor, installed, command.AppVersion, execution.TemplateDigest)
			if err != nil {
				return zero, ErrAppCenterRelease
			}
			if b != nil {
				execution.SchemaVersion = 3
				execution.RecoveryBaselineID, execution.RecoveryBaselineDigest = b.ID, b.Digest
			}
		}
		execution.PolicyRevision = appcenter.Digest(struct {
			Protocol          string
			Policy            AppCenterReleasePolicy
			Release, Template string
		}{
			"studio.appcenter.admission.v1", policy, catalogManifest, catalogPackage})
		if developmentHelm != nil {
			execution.DevelopmentGrant = appcenter.Digest(s.DevelopmentUpgrade)
			execution.PolicyRevision = appcenter.Digest([]string{execution.PolicyRevision, execution.DevelopmentGrant})
		}
		if execution.SchemaVersion == 3 {
			execution.PolicyRevision = appcenter.Digest([]string{execution.PolicyRevision, execution.RecoveryBaselineID, execution.RecoveryBaselineDigest})
		}
		return execution, nil
	}
	if s != nil && s.Catalog != nil {
		helm := developmentHelm
		if helm == nil {
			helm, _ = s.Catalog.ResolveHelm(ctx, command.AppID, command.AppVersion)
		}
		if helm != nil {
			return buildOCIExecution(helm)
		}
	}
	// Recovery must never fall back to an unversioned/legacy release policy.
	if command.Action == "upgrade" {
		return zero, ErrAppCenterRelease
	}
	policies, err := s.policies(ctx)
	if err != nil {
		if fallbackHelm != nil && slices.Contains([]string{"start", "stop", "restart", "delete"}, command.Action) {
			return buildOCIExecution(fallbackHelm)
		}
		return zero, err
	}
	var policy *AppCenterReleasePolicy
	for i := range policies {
		p := &policies[i]
		if p.AppID == command.AppID && p.AppVersion == command.AppVersion {
			policy = p
		}
	}
	if policy == nil {
		if fallbackHelm != nil && slices.Contains([]string{"start", "stop", "restart", "delete"}, command.Action) {
			return buildOCIExecution(fallbackHelm)
		}
		return zero, ErrAppCenterRelease
	}
	if !slices.Contains(policy.Actions, command.Action) {
		return zero, ErrAppCenterUnsupported
	}
	slices.Sort(policy.Actions)
	execution := AppCenterExecution{SchemaVersion: 1, AppID: policy.AppID, AppVersion: policy.AppVersion, Action: command.Action}
	switch policy.ReleaseKind {
	case "management-release":
		snapshot, err := s.Management.Resolve(ctx, policy.AppID, policy.AppVersion, policy.ReleaseRef)
		if err != nil {
			return zero, ErrAppCenterRelease
		}
		execution.ReleaseDigest, execution.TemplateDigest = snapshot.ReleaseDigest, snapshot.TemplateDigest
	case "dashboard-release":
		binding, err := s.Dashboard.Resolve(ctx, policy.AppID, policy.AppVersion, policy.ReleaseRef)
		if err != nil {
			return zero, ErrAppCenterRelease
		}
		execution.ReleaseDigest = appcenter.Digest(struct {
			Protocol string
			Binding  dashboardReleaseEntry
		}{"studio.appcenter.dashboard-release.v1", binding})
		execution.TemplateDigest = binding.TemplateDigest
	}
	execution.PolicyRevision = appcenter.Digest(struct {
		Protocol          string
		Policy            AppCenterReleasePolicy
		Release, Template string
	}{
		"studio.appcenter.admission.v1", *policy, execution.ReleaseDigest, execution.TemplateDigest})
	return execution, nil
}

// Read performs the live preflight only when admitting an actual command.
func (s *AppCenterAdmissionSource) Read(ctx context.Context, actor identity.IdentityContext, command Command, installed *Installation) (AppCenterAdmissionResult, error) {
	return s.readWithOptions(ctx, actor, command, installed, nil, false)
}

func (s *AppCenterAdmissionSource) readWithOptions(ctx context.Context, actor identity.IdentityContext, command Command, installed *Installation, fallbackHelm *catalog.Helm, allowIncompleteDelete bool) (AppCenterAdmissionResult, error) {
	var zero AppCenterAdmissionResult
	execution, err := s.resolveWithOptions(ctx, actor, command, installed, fallbackHelm, allowIncompleteDelete)
	if err != nil {
		if errors.Is(err, ErrAppCenterBinding) {
			slog.WarnContext(ctx, "appcenter binding rejected", "stage", "release_resolution", "app", command.AppID, "request_id", command.RequestID)
		}
		return zero, err
	}
	if (command.Action == "install" || command.Action == "upgrade") && execution.marketRelease {
		if s.Catalog == nil {
			return zero, appcenter.ErrUnavailable
		}
		var allowed bool
		var grantErr error
		if execution.DevelopmentGrant != "" {
			allowed, grantErr = s.checkDevelopmentUpgrade(ctx, s.DevelopmentUpgrade)
		} else {
			allowed, grantErr = s.Catalog.CheckInstallGrant(ctx, command.AppID, command.AppVersion, actor.OrganizationID)
		}
		if grantErr != nil {
			return zero, appcenter.ErrUnavailable
		}
		if !allowed {
			return zero, identity.Denied
		}
	}
	installationID := execution.AdoptionInstallationID
	if installed != nil {
		installationID = installed.InstallationID
	}
	if s.Runtime == nil {
		return zero, ErrAppCenterDispatch
	}
	if command.upgrade != nil {
		if execution.SchemaVersion != 2 || command.Action != "upgrade" || installed == nil || !appcenter.VersionNewer(command.AppVersion, installed.AppVersion) {
			return zero, ErrAppCenterUnsupported
		}
		execution.SchemaVersion = 7
	}
	inspectReq := &pb.AppCenterInspection{SchemaVersion: uint32(execution.SchemaVersion), UserId: actor.UserID, OrganizationId: actor.OrganizationID, StationId: actor.StationID,
		AppId: command.AppID, AppVersion: command.AppVersion, Action: command.Action, InstallationId: installationID, TemplateDigest: execution.TemplateDigest, RecoveryBaselineId: execution.RecoveryBaselineID, RecoveryBaselineDigest: execution.RecoveryBaselineDigest}
	observation, err := s.Runtime.InspectBound(ctx, inspectReq)
	if err != nil && status.Code(err) == codes.FailedPrecondition && allowIncompleteDelete && command.Action == "delete" && execution.SchemaVersion == 1 {
		absentReq := &pb.AppCenterInspection{SchemaVersion: appCenterAbsentDeleteSchemaVersion, UserId: actor.UserID, OrganizationId: actor.OrganizationID, StationId: actor.StationID,
			AppId: command.AppID, AppVersion: command.AppVersion, Action: command.Action, InstallationId: installationID, TemplateDigest: execution.TemplateDigest, RecoveryBaselineId: execution.RecoveryBaselineID, RecoveryBaselineDigest: execution.RecoveryBaselineDigest}
		if absentObs, absentErr := s.Runtime.InspectBound(ctx, absentReq); absentErr == nil {
			execution.SchemaVersion = appCenterAbsentDeleteSchemaVersion
			observation, err = absentObs, nil
		}
	}
	if err != nil {
		switch status.Code(err) {
		case codes.Unimplemented:
			return zero, ErrAppCenterDispatch
		case codes.FailedPrecondition:
			reason := status.Convert(err).Message()
			switch reason {
			case "Protected installation base unavailable", "Protected execution template or preparation support unavailable",
				"Invalid installation binding", "Installed workload is missing", "Protected workload identity or ownership changed",
				"Action requires an observed running or stopped workload", "Required workload dependencies are unavailable":
			default:
				reason = "other runtime precondition"
			}
			slog.WarnContext(ctx, "appcenter binding rejected", "stage", "runtime_inspection", "app", command.AppID, "request_id", command.RequestID, "reason", reason)
			return zero, ErrAppCenterBinding
		case codes.PermissionDenied:
			return zero, identity.Denied
		default:
			return zero, appcenter.ErrUnavailable
		}
	}
	if observation == nil || observation.SchemaVersion != uint32(execution.SchemaVersion) || len(observation.ProtoReflect().GetUnknown()) != 0 || observation.TemplateDigest != execution.TemplateDigest ||
		len(observation.Namespace) > 63 || !appCenterKubernetesName.MatchString(observation.Namespace) || len(observation.WorkloadName) > 63 || !appCenterKubernetesName.MatchString(observation.WorkloadName) {
		return zero, ErrAppCenterBinding
	}
	if execution.SchemaVersion == 4 {
		if observation.State != "stopped" || observation.WorkloadUid != execution.WorkloadUID {
			return zero, ErrAppCenterBinding
		}
	} else if command.Action == "install" || execution.SchemaVersion == appCenterAbsentDeleteSchemaVersion {
		if observation.State != "absent" || observation.WorkloadUid != "" {
			return zero, ErrAppCenterBinding
		}
	} else {
		uid, err := uuid.Parse(observation.WorkloadUid)
		if err != nil || uid == uuid.Nil || uid.String() != observation.WorkloadUid {
			return zero, ErrAppCenterBinding
		}
		switch command.Action {
		case "start":
			if observation.State != "stopped" {
				return zero, ErrAppCenterBinding
			}
		case "stop":
			if observation.State != "running" {
				return zero, ErrAppCenterBinding
			}
		case "restart", "delete", "upgrade":
			if observation.State != "running" && observation.State != "stopped" {
				return zero, ErrAppCenterBinding
			}
		default:
			return zero, ErrAppCenterUnsupported
		}
	}
	execution.WorkloadUID = observation.WorkloadUid
	return AppCenterAdmissionResult{execution, observation}, nil
}

// Recovery evidence is controlled deployment configuration, never request input.
func recoveryForInstallation(actor identity.IdentityContext, installed *Installation, version, digest string) (*recoverybaseline.Baseline, error) {
	baselines, err := recoverybaseline.Load(os.Getenv(recoverybaseline.Env))
	if err != nil {
		return nil, err
	}
	var found *recoverybaseline.Baseline
	for _, b := range baselines {
		if b.Adoption != nil || b.StationID != actor.StationID || b.OrganizationID != actor.OrganizationID || b.AppID != installed.AppID || b.InstallationID != installed.InstallationID || b.TargetVersion != version || b.TargetPackageDigest != digest {
			continue
		}
		if !b.Current(time.Now()) || found != nil {
			return nil, ErrAppCenterBinding
		}
		copy := b
		found = &copy
	}
	return found, nil
}

// This baseline lets operators adopt a proven original release before its
// directory version becomes available for normal installation.
func adoptionBaseline(actor identity.IdentityContext, command Command) (*recoverybaseline.Baseline, error) {
	baselines, err := recoverybaseline.Load(os.Getenv(recoverybaseline.AdoptionEnv))
	if err != nil {
		return nil, ErrAppCenterRelease
	}
	var found *recoverybaseline.Baseline
	for _, b := range baselines {
		if b.Adoption == nil || b.StationID != actor.StationID || b.OrganizationID != actor.OrganizationID ||
			b.AppID != command.AppID || b.TargetVersion != command.AppVersion || !b.Current(time.Now()) {
			continue
		}
		if found != nil {
			return nil, ErrAppCenterBinding
		}
		copy := b
		found = &copy
	}
	return found, nil
}
