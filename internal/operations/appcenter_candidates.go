package operations

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/verdantflarehub/verdantflare-station-core/internal/appcenter"
	"github.com/verdantflarehub/verdantflare-station-core/internal/catalog"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
)

func appCenterAdmissionReason(err error) string {
	switch {
	case errors.Is(err, identity.Denied):
		return "PERMISSION_DENIED"
	case errors.Is(err, ErrAppCenterUnsupported):
		return "ACTION_UNSUPPORTED"
	case errors.Is(err, ErrAppCenterRelease):
		return "RELEASE_UNVERIFIED"
	case errors.Is(err, ErrAppCenterDispatch):
		return "APPCENTER_EXECUTION_BINDING_UNSUPPORTED"
	case errors.Is(err, ErrAppCenterBinding):
		return "APPCENTER_BINDING_CHANGED"
	case errors.Is(err, ErrAppCenterDependencyUnsatisfied):
		return "DEPENDENCY_UNSATISFIED"
	default:
		return "APPCENTER_DEPENDENCY_UNAVAILABLE"
	}
}

func (s *AppCenterAdmissionSource) projectCandidate(ctx context.Context, actor identity.IdentityContext, fact *appcenter.Fact, foreign bool, now time.Time) {
	s.projectCandidateWithInstalled(ctx, actor, fact, foreign, nil, now)
}

// It returns the bound execution schema of an enabled upgrade candidate (0
// otherwise) so a force_upgrade candidate can mirror only plain OCI upgrades.
func (s *AppCenterAdmissionSource) projectCandidateWithInstalled(ctx context.Context, actor identity.IdentityContext, fact *appcenter.Fact, foreign bool, installedVersions map[string]string, now time.Time) (upgradeSchema int) {
	if !slices.Contains(actor.Scopes, "app:manage") || appcenter.IsOperationActive(fact.Operation, fact.Lifecycle.Candidates) || appcenter.IsConflictReason(fact.Service.ReasonCode) || strings.HasPrefix(fact.CardKey, "obs:") {
		return
	}
	if foreign {
		for i := range fact.Lifecycle.Candidates {
			fact.Lifecycle.Candidates[i].Enabled = false
			fact.Lifecycle.Candidates[i].ReasonCode = appcenter.Text("INSTALLATION_STATE_CONFLICT")
		}
		return
	}
	if fact.Service.State == "unknown" || fact.Service.ObservedAt == nil || fact.Service.ObservedAt.After(now.Add(2*time.Second)) || !now.Before(fact.Service.ObservedAt.Add(15*time.Second)) {
		return
	}
	checkCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var installation *Installation
	if fact.Installation != nil && fact.Installation.State == "installed" {
		v := fact.Installation
		installation = &Installation{InstallationID: v.InstallationID, Revision: v.Revision, AppID: fact.AppID, AppVersion: v.AppVersion, State: v.State, StationID: actor.StationID, OrganizationID: actor.OrganizationID}
		s.projectDevelopmentUpgrade(checkCtx, actor, fact, installation)
	}
	observedDowngrade := fact.Catalog != nil && fact.Service.WorkloadUID != nil &&
		fact.Catalog.Deployment.UID == *fact.Service.WorkloadUID &&
		fact.Catalog.Deployment.ObservedAt.Equal(*fact.Service.ObservedAt) && catalogCandidateDowngradesObservedImage(fact.Catalog)
	if observedDowngrade {
		fact.Lifecycle.Candidates = slices.DeleteFunc(fact.Lifecycle.Candidates, func(candidate appcenter.Candidate) bool {
			return candidate.Kind == "upgrade"
		})
	}
	var kinds []string
	version := ""
	if installation != nil {
		version = installation.AppVersion
		if fact.Service.State == "stopped" {
			kinds = []string{"start", "delete"}
		} else if fact.Service.State == "ready" || fact.Service.State == "degraded" || fact.Service.State == "running" || fact.Service.State == "starting" {
			kinds = []string{"stop", "restart", "delete"}
		}
		if len(kinds) > 0 && !observedDowngrade && fact.Catalog != nil && fact.Catalog.Helm != nil && appcenter.VersionNewer(fact.Catalog.Version, fact.Installation.AppVersion) {
			kinds = append(kinds, "upgrade")
		}
	} else if (fact.CardKey == "" || strings.HasPrefix(fact.CardKey, "catalog:")) && fact.Installation == nil && fact.Catalog != nil && fact.Service.State == "absent" {
		kinds = []string{"install"}
		version = fact.Catalog.Version
	}
	if len(kinds) == 0 {
		return
	}
	for _, kind := range kinds {
		targetVersion := version
		if kind == "upgrade" && fact.Catalog != nil {
			targetVersion = fact.Catalog.Version
		}
		execution, err := s.resolve(checkCtx, actor, Command{OrganizationID: actor.OrganizationID, StationID: actor.StationID, AppID: fact.AppID, AppVersion: targetVersion, Action: kind}, installation)
		if err == nil && (kind == "install" || kind == "upgrade") && s.Catalog != nil {
			if deps, depErr := s.Catalog.ResolveDependencies(checkCtx, fact.AppID, targetVersion); depErr != nil {
				err = appcenter.ErrUnavailable
			} else if !checkDependenciesAgainstInstalled(deps, installedVersions) {
				err = ErrAppCenterDependencyUnsatisfied
			}
		}
		if err == nil && checkCtx.Err() != nil {
			err = appcenter.ErrUnavailable
		}
		if err == nil && s.Runtime == nil {
			err = ErrAppCenterDispatch
		}
		reason := ""
		if err != nil {
			reason = appCenterAdmissionReason(err)
			if fact.Lifecycle.PolicyRevision == "" {
				fact.Lifecycle.PolicyRevision = appcenter.Digest([]string{"studio.appcenter.admission-unavailable.v1", fact.AppID, version, reason})
			}
		} else {
			fact.Lifecycle.PolicyRevision = execution.PolicyRevision
			if kind == "start" || kind == "stop" || kind == "restart" || kind == "delete" || kind == "upgrade" {
				// Evidence is already scoped by Core. Bind it to the exact local
				// release without a Runtime call; submission still re-inspects live.
				templateHash := ""
				if fact.Catalog != nil {
					templateHash = fact.Catalog.Deployment.Ownership["station.verdantflare.com/template-hash"]
				}
				expectedHash := strings.TrimPrefix(execution.TemplateDigest, "sha256:")
				hashOK := templateHash == expectedHash || (fact.Catalog != nil && fact.Catalog.Helm != nil && len(templateHash) == 64)
				recoveryOK := false
				if kind == "upgrade" && execution.SchemaVersion == 3 && installation != nil && fact.Service.WorkloadUID != nil {
					baseline, lookupErr := recoveryForInstallation(actor, installation, targetVersion, execution.TemplateDigest)
					recoveryOK = lookupErr == nil && baseline != nil && baseline.Digest == execution.RecoveryBaselineDigest && baseline.WorkloadUID == *fact.Service.WorkloadUID
				}
				if !recoveryOK && (fact.Service.WorkloadUID == nil || fact.Catalog == nil || fact.Catalog.Deployment.UID != *fact.Service.WorkloadUID || !hashOK) {
					reason = "APPCENTER_BINDING_CHANGED"
				} else {
					execution.WorkloadUID = *fact.Service.WorkloadUID
				}
			} else if fact.Service.WorkloadUID != nil {
				reason = "APPCENTER_BINDING_CHANGED"
			}
		}
		if kind == "upgrade" && err == nil && reason == "" && execution.DevelopmentGrant == "" {
			upgradeSchema = execution.SchemaVersion
		}
		for i := range fact.Lifecycle.Candidates {
			candidate := &fact.Lifecycle.Candidates[i]
			if candidate.Kind != kind {
				continue
			}
			candidate.Enabled, candidate.ReasonCode = reason == "", appcenter.Text(reason)
			if err == nil && reason == "" {
				candidate.ReleaseDigest = appcenter.Text(execution.ReleaseDigest)
				candidate.ExpectedWorkloadUID = appcenter.Text(execution.WorkloadUID)
			}
		}
	}
	return upgradeSchema
}

func (s *AppCenterAdmissionSource) project(ctx context.Context, actor identity.IdentityContext, facts *appcenter.Facts, foreign map[string]bool, forceBases map[string]forceBasis) {
	if s == nil {
		return
	}
	installedVersions := map[string]string{}
	for _, item := range facts.Items {
		if item.Installation != nil && item.Installation.State == "installed" {
			installedVersions[item.AppID] = item.Installation.AppVersion
		}
	}
	jobs := make(chan int)
	var workers sync.WaitGroup
	for n := 0; n < 4; n++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for i := range jobs {
				schema := s.projectCandidateWithInstalled(ctx, actor, &facts.Items[i], foreign[facts.Items[i].AppID], installedVersions, time.Now())
				projectForceUpgrade(actor, &facts.Items[i], forceBases, schema)
			}
		}()
	}
	for i := range facts.Items {
		jobs <- i
	}
	close(jobs)
	workers.Wait()
	facts.RecomputeRevision()
}

// Only compare the same observed component and image family. Catalog images
// describe the fixed Hub version; the fresh observation describes the
// existing Deployment after AppCenter has checked its UID and ownership.
func catalogCandidateDowngradesObservedImage(entry *catalog.Item) bool {
	if entry == nil {
		return false
	}
	for _, target := range entry.Images {
		targetFamily, targetVersion := catalogImageVersion(target.Image)
		if targetFamily == "" {
			continue
		}
		for _, observed := range entry.Deployment.Images {
			if observed.Component != target.Component {
				continue
			}
			observedFamily, observedVersion := catalogImageVersion(observed.Image)
			if observedFamily == targetFamily && appcenter.VersionNewer(observedVersion, targetVersion) {
				return true
			}
		}
	}
	return false
}

func catalogImageVersion(image string) (family, version string) {
	tagStart := strings.LastIndex(image, ":")
	if tagStart <= strings.LastIndex(image, "/") || strings.Contains(image, "@") {
		return "", ""
	}
	tag := image[tagStart+1:]
	tagPrefix := ""
	if versionStart := strings.LastIndex(tag, "-v"); versionStart >= 0 {
		tagPrefix, tag = tag[:versionStart+2], tag[versionStart+2:]
	} else if strings.HasPrefix(tag, "v") {
		tagPrefix, tag = "v", tag[1:]
	}
	if !appCenterVersion.MatchString(tag) {
		return "", ""
	}
	return image[:tagStart+1] + tagPrefix, tag
}
