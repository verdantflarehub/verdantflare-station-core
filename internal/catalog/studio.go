package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

type MarketDependency struct {
	AppID        string `json:"appId,omitempty"`
	VersionRange string `json:"versionRange,omitempty"`
}

type StudioBackend struct {
	Origin          string `json:"origin"`
	TokenEnv        string `json:"tokenEnv"`
	DeclarationPath string `json:"declarationPath"`
	IndexPath       string `json:"indexPath"`
	AssetPath       string `json:"assetPath"`
	AssetPrefix     string `json:"assetPrefix"`
}

type StudioRule struct {
	Method         string `json:"method"`
	Path           string `json:"path"`
	UpstreamPath   string `json:"upstreamPath"`
	MaxBody        int    `json:"maxBody"`
	TimeoutSeconds int    `json:"timeoutSeconds,omitempty"`
	RequireManage  bool   `json:"requireManage,omitempty"`
}

type StudioInstanceEntry struct {
	EntryID        string       `json:"entryId"`
	ResolvePath    string       `json:"resolvePath"`
	EntryRef       string       `json:"entryRef"`
	IndexPath      string       `json:"indexPath"`
	AssetPath      string       `json:"assetPath"`
	ArtifactDigest string       `json:"artifactDigest"`
	Rules          []StudioRule `json:"rules"`
	PublicAssets   bool         `json:"publicAssets"`
}

type StudioMCP struct {
	Service string   `json:"service"`
	Tools   []string `json:"tools"`
}

type StudioDashboardRegistration struct {
	AppID             string                `json:"appId"`
	AppVersion        string                `json:"appVersion"`
	DeclarationDigest string                `json:"declarationDigest"`
	ArtifactDigest    string                `json:"artifactDigest"`
	AppAPIPolicyRef   string                `json:"appApiPolicyRef"`
	Backend           StudioBackend         `json:"backend"`
	Grants            []string              `json:"grants"`
	Rules             []StudioRule          `json:"rules"`
	InstanceEntries   []StudioInstanceEntry `json:"instanceEntries,omitempty"`
}

type StudioNavigationRegistration struct {
	AppID             string          `json:"appId"`
	AppVersion        string          `json:"appVersion"`
	ArtifactDigest    string          `json:"artifactDigest"`
	DeclarationDigest string          `json:"declarationDigest"`
	Declaration       json.RawMessage `json:"declaration"`
}

type AppVersionStudio struct {
	SchemaVersion        int                           `json:"schemaVersion"`
	Dashboard            *StudioDashboardRegistration  `json:"dashboard,omitempty"`
	DashboardDeclaration json.RawMessage               `json:"dashboardDeclaration,omitempty"`
	Navigation           *StudioNavigationRegistration `json:"navigation,omitempty"`
	MCP                  *StudioMCP                    `json:"mcp,omitempty"`
	Digest               string                        `json:"digest"`
}

type StudioResolution struct {
	Source        string
	Status        string
	ReasonCode    string
	PackageDigest string
	Studio        *AppVersionStudio
}

func CloneAppVersionStudio(s *AppVersionStudio) *AppVersionStudio {
	if s == nil {
		return nil
	}
	out := &AppVersionStudio{
		SchemaVersion:        s.SchemaVersion,
		DashboardDeclaration: slices.Clone(s.DashboardDeclaration),
		Digest:               s.Digest,
	}
	if s.Dashboard != nil {
		d := *s.Dashboard
		d.Grants = slices.Clone(s.Dashboard.Grants)
		d.Rules = slices.Clone(s.Dashboard.Rules)
		if len(s.Dashboard.InstanceEntries) > 0 {
			entries := make([]StudioInstanceEntry, len(s.Dashboard.InstanceEntries))
			for i, e := range s.Dashboard.InstanceEntries {
				e.Rules = slices.Clone(e.Rules)
				entries[i] = e
			}
			d.InstanceEntries = entries
		}
		out.Dashboard = &d
	}
	if s.Navigation != nil {
		n := *s.Navigation
		n.Declaration = slices.Clone(s.Navigation.Declaration)
		out.Navigation = &n
	}
	if s.MCP != nil {
		m := *s.MCP
		m.Tools = slices.Clone(s.MCP.Tools)
		out.MCP = &m
	}
	return out
}

func (s *Service) currentTime() time.Time {
	if s != nil && s.now != nil {
		return s.now()
	}
	return time.Now()
}

// SetClock overrides the time source for deterministic cache-recovery testing.
func (s *Service) SetClock(fn func() time.Time) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.now = fn
	s.mu.Unlock()
}

// ResolveStudioRegistration reads and caches the immutable AppVersion.studio
// block keyed by appId@version@packageDigest. Digest mismatches or Market
// outages only mark that single app and never degrade other apps.
func (s *Service) ResolveStudioRegistration(ctx context.Context, appID, appVersion, expectedPackageDigest string) StudioResolution {
	appID = strings.TrimSpace(appID)
	appVersion = strings.TrimSpace(appVersion)
	expectedPackageDigest = strings.ToLower(strings.TrimSpace(expectedPackageDigest))
	if expectedPackageDigest == "" || !digestPattern.MatchString(expectedPackageDigest) {
		return StudioResolution{Source: "static", Status: "static"}
	}
	if s == nil || s.marketCfg == nil || appID == "" || appVersion == "" {
		return StudioResolution{
			Source:        "market",
			Status:        "unavailable",
			ReasonCode:    "STUDIO_UNAVAILABLE",
			PackageDigest: expectedPackageDigest,
		}
	}

	cacheKey := appID + "@" + appVersion + "@" + expectedPackageDigest
	now := s.currentTime()

	s.mu.RLock()
	if cached, ok := s.studioCache[cacheKey]; ok {
		s.mu.RUnlock()
		cached.Studio = CloneAppVersionStudio(cached.Studio)
		return cached
	}
	if until, missed := s.studioMiss[cacheKey]; missed && now.Before(until) {
		s.mu.RUnlock()
		return StudioResolution{
			Source:        "market",
			Status:        "unavailable",
			ReasonCode:    "STUDIO_UNAVAILABLE",
			PackageDigest: expectedPackageDigest,
		}
	}
	// RefreshMarket and candidate resolution may already have fetched this
	// immutable version. A catalog key alone does not bind an installation.
	appVer, cached := s.versionCache[appID+"@"+appVersion]
	s.mu.RUnlock()

	var err error
	if !cached || appVer.AppID != appID || appVer.Version != appVersion || appVer.Chart == nil ||
		strings.ToLower(strings.TrimSpace(appVer.Chart.PackageDigest)) != expectedPackageDigest {
		appVer, err = s.requestMarketVersion(ctx, appID, appVersion)
	}
	if err != nil {
		if ctx.Err() == nil {
			s.mu.Lock()
			if s.studioMiss == nil {
				s.studioMiss = map[string]time.Time{}
			}
			if len(s.studioMiss) >= 4096 {
				s.studioMiss = map[string]time.Time{}
			}
			s.studioMiss[cacheKey] = now.Add(marketVersionErrorTTL)
			s.mu.Unlock()
		}
		return StudioResolution{
			Source:        "market",
			Status:        "unavailable",
			ReasonCode:    "STUDIO_UNAVAILABLE",
			PackageDigest: expectedPackageDigest,
		}
	}

	if (appVer.AppID != "" && appVer.AppID != appID) || (appVer.Version != "" && appVer.Version != appVersion) ||
		appVer.Chart == nil || strings.ToLower(strings.TrimSpace(appVer.Chart.PackageDigest)) != expectedPackageDigest {
		res := StudioResolution{
			Source:        "market",
			Status:        "digest_mismatch",
			ReasonCode:    "STUDIO_DIGEST_MISMATCH",
			PackageDigest: expectedPackageDigest,
		}
		s.mu.Lock()
		if s.studioCache == nil {
			s.studioCache = map[string]StudioResolution{}
		}
		s.studioCache[cacheKey] = res
		delete(s.studioMiss, cacheKey)
		s.mu.Unlock()
		return res
	}

	var res StudioResolution
	if appVer.Studio == nil {
		// Legacy or model-only package without in-chart studio/ directory.
		res = StudioResolution{
			Source:        "static",
			Status:        "static",
			PackageDigest: expectedPackageDigest,
		}
	} else if appVer.Studio.SchemaVersion != 1 || !digestPattern.MatchString(appVer.Studio.Digest) {
		res = StudioResolution{
			Source:        "market",
			Status:        "digest_mismatch",
			ReasonCode:    "STUDIO_DIGEST_MISMATCH",
			PackageDigest: expectedPackageDigest,
		}
	} else {
		res = StudioResolution{
			Source:        "market",
			Status:        "available",
			PackageDigest: expectedPackageDigest,
			Studio:        CloneAppVersionStudio(appVer.Studio),
		}
	}

	s.mu.Lock()
	if s.studioCache == nil {
		s.studioCache = map[string]StudioResolution{}
	}
	s.studioCache[cacheKey] = res
	delete(s.studioMiss, cacheKey)
	s.mu.Unlock()

	res.Studio = CloneAppVersionStudio(res.Studio)
	return res
}

// ResolveDependencies returns Market-declared app dependencies for appID@appVersion.
func (s *Service) ResolveDependencies(ctx context.Context, appID, appVersion string) ([]MarketDependency, error) {
	if s == nil || s.marketCfg == nil || appID == "" || appVersion == "" {
		return nil, nil
	}
	appVer, err := s.fetchMarketVersion(ctx, appID, appVersion)
	if err != nil {
		if errors.Is(err, errMarketVersionNotFound) {
			return nil, nil
		}
		return nil, err
	}
	deps := make([]MarketDependency, 0, len(appVer.Dependencies))
	for _, dep := range appVer.Dependencies {
		id := strings.TrimSpace(dep.AppID)
		if id == "" {
			continue
		}
		deps = append(deps, MarketDependency{
			AppID:        id,
			VersionRange: strings.TrimSpace(dep.VersionRange),
		})
	}
	return deps, nil
}
