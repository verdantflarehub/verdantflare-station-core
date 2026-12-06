package operations

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/appcenter"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/strictjson"
)

// DevelopmentUpgrade is an operator-installed grant for one existing
// installation on this development Station. There is no client write path.
type DevelopmentUpgrade struct {
	StationID            string `json:"stationId"`
	OrganizationID       string `json:"organizationId"`
	InstallationID       string `json:"installationId"`
	InstallationRevision int64  `json:"installationRevision"`
	AppID                string `json:"appId"`
	InstalledVersion     string `json:"installedVersion"`
	CandidateVersion     string `json:"candidateVersion"`
	ManifestDigest       string `json:"manifestDigest"`
	PackageDigest        string `json:"packageDigest"`
}

func ParseDevelopmentUpgrade(raw, stationID string) (*DevelopmentUpgrade, error) {
	if raw == "" {
		return nil, nil
	}
	var pin DevelopmentUpgrade
	value, err := strictjson.ReadValue(strings.NewReader(raw), 4096)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&pin); err != nil {
		return nil, err
	}
	for _, value := range []string{pin.StationID, pin.OrganizationID, pin.InstallationID} {
		id, err := uuid.Parse(value)
		if err != nil || id.Version() != 7 || id.String() != value {
			return nil, errors.New("invalid development upgrade identity")
		}
	}
	if pin.StationID != stationID || pin.InstallationRevision < 1 ||
		!appCenterAppName.MatchString(pin.AppID) ||
		!appCenterVersion.MatchString(pin.InstalledVersion) || !appCenterVersion.MatchString(pin.CandidateVersion) ||
		!appcenter.VersionNewer(pin.CandidateVersion, pin.InstalledVersion) ||
		!transitionDigest.MatchString(pin.ManifestDigest) || !transitionDigest.MatchString(pin.PackageDigest) {
		return nil, errors.New("invalid development upgrade grant")
	}
	return &pin, nil
}

func (pin *DevelopmentUpgrade) matches(actor identity.IdentityContext, installed *Installation, appID, sharedVersion, targetVersion string) bool {
	return pin != nil && installed != nil && installed.State == "installed" &&
		pin.StationID == actor.StationID && pin.OrganizationID == actor.OrganizationID &&
		installed.StationID == actor.StationID && installed.OrganizationID == actor.OrganizationID &&
		pin.InstallationID == installed.InstallationID && pin.InstallationRevision == installed.Revision &&
		pin.AppID == appID && pin.AppID == installed.AppID &&
		pin.InstalledVersion == sharedVersion && pin.InstalledVersion == installed.AppVersion &&
		pin.CandidateVersion == targetVersion && slices.Contains(actor.Roles, "admin") &&
		slices.Contains(actor.Scopes, "app:manage") && slices.Contains(actor.Scopes, "app:read")
}

func (s *AppCenterAdmissionSource) projectDevelopmentUpgrade(ctx context.Context, actor identity.IdentityContext, fact *appcenter.Fact, installed *Installation) {
	pin := s.DevelopmentUpgrade
	if pin == nil || s.Catalog == nil || fact.Catalog == nil ||
		!pin.matches(actor, installed, fact.AppID, fact.Catalog.Version, pin.CandidateVersion) {
		return
	}
	helm, images, err := s.Catalog.ResolveDevelopmentCandidate(ctx, pin.AppID, pin.CandidateVersion, pin.ManifestDigest, pin.PackageDigest, false)
	if err != nil {
		return
	}
	item := *fact.Catalog
	item.Version, item.Helm, item.Images = pin.CandidateVersion, helm, images
	fact.Catalog = &item
	fact.Lifecycle.Candidates = append(fact.Lifecycle.Candidates, appcenter.Candidate{
		Kind: "upgrade", AppVersion: pin.CandidateVersion,
	})
}

func (s *AppCenterAdmissionSource) checkDevelopmentUpgrade(ctx context.Context, pin *DevelopmentUpgrade) (bool, error) {
	allowed, err := s.Catalog.CheckInstallGrant(ctx, pin.AppID, pin.InstalledVersion, pin.OrganizationID)
	if err != nil || !allowed {
		return allowed, err
	}
	_, _, err = s.Catalog.ResolveDevelopmentCandidate(ctx, pin.AppID, pin.CandidateVersion, pin.ManifestDigest, pin.PackageDigest, true)
	return err == nil, err
}
