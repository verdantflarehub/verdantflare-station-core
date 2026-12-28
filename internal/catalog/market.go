package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"sigs.k8s.io/yaml"
)

type MarketConfig struct {
	BaseURL       string
	Token         string
	CacheFile     string
	FallbackFile  string
	HTTPClient    *http.Client
	refreshClient *http.Client
}

type marketAppsYAML struct {
	SchemaVersion int              `json:"schemaVersion"`
	GeneratedAt   string           `json:"generatedAt"`
	Revision      string           `json:"revision"`
	Apps          []marketYAMLItem `json:"apps"`
	Items         []marketYAMLItem `json:"items"`
}

type marketYAMLItem struct {
	AppID          string   `json:"appId"`
	DisplayName    string   `json:"displayName"`
	SortOrder      *int     `json:"sortOrder,omitempty"`
	GroupID        string   `json:"groupId"`
	Brand          string   `json:"brand"`
	IconRef        string   `json:"iconRef"`
	Version        string   `json:"version,omitempty"`
	Description    string   `json:"description"`
	Models         []string `json:"models"`
	Capabilities   []string `json:"capabilities"`
	Images         []Image  `json:"images"`
	Chart          string   `json:"chart,omitempty"`
	ChartVersion   string   `json:"chartVersion,omitempty"`
	DisabledReason string   `json:"disabledReason,omitempty"`
}

type marketAppVersion struct {
	AppID   string `json:"appId"`
	Version string `json:"version"`
	Status  string `json:"status"`
	Chart   *struct {
		OCIRef           string  `json:"ociRef"`
		Name             string  `json:"name"`
		Version          string  `json:"version"`
		AppVersion       *string `json:"appVersion,omitempty"`
		ManifestDigest   string  `json:"manifestDigest"`
		PackageDigest    string  `json:"packageDigest"`
		PackageSizeBytes int64   `json:"packageSizeBytes"`
	} `json:"chart"`
	Images       []Image            `json:"images"`
	Models       []string           `json:"models"`
	Capabilities []string           `json:"capabilities"`
	Dependencies []MarketDependency `json:"dependencies"`
	Studio       *AppVersionStudio  `json:"studio,omitempty"`
}

func defaultWorkloadName(appID string) string {
	switch appID {
	case "tryon":
		return "tryon-mcp-server"
	case "image-mcp", "video-mcp", "music-mcp", "speech-mcp", "world-mcp":
		return appID + "-server"
	case "blender", "comfyui":
		return appID + "-manager"
	case "project", "world", "resources", "network", "viewer":
		return "app-" + appID
	case "higgsfield", "fal", "google", "chatgpt", "grok", "google-flow", "apimart":
		return appID + "-channel"
	default:
		return appID
	}
}

func defaultValuesSource(appID string) string {
	return "deploys/k8s.dev.verdantflarehub.com/verdantflare-app/" + appID + ".yaml"
}

func LoadMarket(ctx context.Context, cfg MarketConfig, reader Reader) (*Service, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		return nil, errors.New("market base URL required")
	}
	client := cfg.HTTPClient
	if client == nil {
		// RefreshMarket has a 30s deadline. Give slow version responses the
		// remaining budget without changing foreground call deadlines.
		client = &http.Client{Timeout: 10 * time.Second}
		cfg.refreshClient = &http.Client{Timeout: 30 * time.Second}
	}
	cfg.BaseURL = baseURL
	cfg.HTTPClient = client

	var disc Discoverer
	if d, ok := reader.(Discoverer); ok {
		disc = d
	}
	svc := &Service{
		reader:       reader,
		discoverer:   disc,
		marketCfg:    &cfg,
		versionCache: map[string]marketAppVersion{},
		studioCache:  map[string]StudioResolution{},
		studioMiss:   map[string]time.Time{},
	}

	if err := svc.RefreshMarket(ctx); err != nil {
		if cfg.CacheFile != "" {
			if cached, cacheErr := loadEntriesFile(cfg.CacheFile); cacheErr == nil {
				svc.setEntries(verifiedCatalogEntries(cached))
				return svc, nil
			}
		}
		if cfg.FallbackFile != "" {
			if fallback, fbErr := Load(cfg.FallbackFile, reader); fbErr == nil {
				svc.setEntries(verifiedCatalogEntries(fallback.Entries()))
				return svc, nil
			}
		}
		return nil, err
	}
	return svc, nil
}

func (c *MarketConfig) backgroundClient() *http.Client {
	if c.refreshClient != nil {
		return c.refreshClient
	}
	return c.HTTPClient
}

func (s *Service) RefreshMarket(ctx context.Context) error {
	if s == nil || s.marketCfg == nil {
		return errors.New("market catalog not configured")
	}
	cfg := s.marketCfg
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.BaseURL+"/api/control/station/v2/apps.yaml", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/yaml")
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	s.mu.RLock()
	etag := s.marketETag
	hasEntries := len(s.entries) > 0
	s.mu.RUnlock()
	if etag != "" && hasEntries {
		req.Header.Set("If-None-Match", etag)
	}

	resp, err := cfg.backgroundClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified && hasEntries {
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("market catalog returned status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	var doc marketAppsYAML
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("invalid market apps.yaml: %w", err)
	}
	rawItems := doc.Apps
	if len(rawItems) == 0 {
		rawItems = doc.Items
	}
	if doc.SchemaVersion != 2 || len(rawItems) == 0 || len(rawItems) > 200 {
		return errors.New("invalid market apps.yaml schema or item count")
	}

	type pendingItem struct {
		appID          string
		displayName    string
		groupID        string
		brand          string
		sortOrder      int
		iconRef        string
		description    string
		ns             string
		workloadName   string
		models         []string
		capabilities   []string
		images         []Image
		ver            string
		disabledReason string
		needsFetch     bool
	}

	pending := make([]pendingItem, 0, len(rawItems))
	fetchIndices := make([]int, 0, len(rawItems))
	ids := map[string]bool{}
	targets := map[string]bool{}
	for idx, item := range rawItems {
		appID := strings.TrimSpace(item.AppID)
		if !dnsName.MatchString(appID) || len(appID) > 63 || ids[appID] {
			return fmt.Errorf("invalid or duplicate market appId %q", appID)
		}
		groupID := strings.TrimSpace(item.GroupID)
		if !ValidGroup(groupID) {
			return fmt.Errorf("unsupported market groupId %q for %s", groupID, appID)
		}
		brand := strings.TrimSpace(item.Brand)
		if !ValidBrand(brand) {
			return fmt.Errorf("unsupported market brand %q for %s", brand, appID)
		}
		sortOrder := 100 + idx
		if item.SortOrder != nil && *item.SortOrder >= 0 && *item.SortOrder <= 1000000 {
			sortOrder = *item.SortOrder
		}
		ns := "verdantflare-app"
		workloadName := defaultWorkloadName(appID)
		target := ns + "/" + workloadName
		if targets[target] {
			return fmt.Errorf("duplicate target workload %s", target)
		}
		models := item.Models
		if models == nil {
			models = []string{}
		}
		capabilities := item.Capabilities
		if capabilities == nil {
			capabilities = []string{}
		}
		images := item.Images
		if len(images) == 0 {
			images = []Image{{Component: "app", Image: "registry.verdantflare.ai/verdantflare/" + appID + ":unreleased"}}
		}
		ver := strings.TrimSpace(item.Version)
		disabledReason := strings.TrimSpace(item.DisabledReason)
		needsFetch := false
		if ver != "" && disabledReason == "" {
			if !version.MatchString(ver) {
				return fmt.Errorf("invalid version %q for %s", ver, appID)
			}
			needsFetch = true
			fetchIndices = append(fetchIndices, len(pending))
		} else {
			if ver != "" && !version.MatchString(ver) {
				ver = ""
			}
			if ver == "" && len(images) > 0 {
				if idx := strings.LastIndex(images[0].Image, "-v"); idx >= 0 {
					if cand := strings.TrimSpace(images[0].Image[idx+2:]); version.MatchString(cand) {
						ver = cand
					}
				}
			}
			if disabledReason == "" {
				disabledReason = "尚未发布可安装的 Chart OCI 版本"
			}
		}
		ids[appID] = true
		targets[target] = true
		pending = append(pending, pendingItem{
			appID:          appID,
			displayName:    strings.TrimSpace(item.DisplayName),
			groupID:        groupID,
			brand:          brand,
			sortOrder:      sortOrder,
			iconRef:        strings.TrimSpace(item.IconRef),
			description:    strings.TrimSpace(item.Description),
			ns:             ns,
			workloadName:   workloadName,
			models:         models,
			capabilities:   capabilities,
			images:         images,
			ver:            ver,
			disabledReason: disabledReason,
			needsFetch:     needsFetch,
		})
	}

	versions := make([]marketAppVersion, len(pending))
	if len(fetchIndices) > 0 {
		// Keep successful immutable versions warm even when another lookup fails.
		// The caller bounds the sweep. Only a complete catalog can replace entries.
		workers := 4
		if len(fetchIndices) < workers {
			workers = len(fetchIndices)
		}
		jobs := make(chan int, len(fetchIndices))
		for _, idx := range fetchIndices {
			jobs <- idx
		}
		close(jobs)

		var (
			wg       sync.WaitGroup
			errOnce  sync.Once
			firstErr error
		)
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for idx := range jobs {
					if err := ctx.Err(); err != nil {
						errOnce.Do(func() { firstErr = err })
						return
					}
					item := pending[idx]
					appVer, vErr := s.fetchVersion(ctx, item.appID, item.ver, cfg.backgroundClient())
					if vErr != nil {
						errOnce.Do(func() {
							firstErr = fmt.Errorf("fetch market version %s@%s: %w", item.appID, item.ver, vErr)
						})
						continue
					}
					versions[idx] = appVer
				}
			}()
		}
		wg.Wait()
		if firstErr != nil {
			return firstErr
		}
	}

	entries := make([]Entry, 0, len(pending))
	for idx, item := range pending {
		var helmMeta *Helm
		if item.needsFetch {
			appVer := versions[idx]
			if appVer.Chart != nil && appVer.Chart.OCIRef != "" && appVer.Chart.Version != "" &&
				digestPattern.MatchString(appVer.Chart.ManifestDigest) && digestPattern.MatchString(appVer.Chart.PackageDigest) {
				chartName := appVer.Chart.Name
				if chartName == "" {
					chartName = item.appID
				}
				helmMeta = &Helm{
					OCIRef:           appVer.Chart.OCIRef,
					ChartName:        chartName,
					ChartVersion:     appVer.Chart.Version,
					ManifestDigest:   appVer.Chart.ManifestDigest,
					PackageDigest:    appVer.Chart.PackageDigest,
					PackageSizeBytes: appVer.Chart.PackageSizeBytes,
					TargetNamespace:  item.ns,
					ReleaseName:      item.appID,
					ValuesSource:     defaultValuesSource(item.appID),
				}
			}
		}
		so := item.sortOrder
		entry := Entry{
			DatabaseTasks:  item.needsFetch && versions[idx].Version == item.ver && slices.Contains(versions[idx].Capabilities, "database.own.readwrite.tasks"),
			AppID:          item.appID,
			DisplayName:    item.displayName,
			GroupID:        item.groupID,
			Brand:          item.brand,
			SortOrder:      &so,
			IconRef:        item.iconRef,
			Description:    item.description,
			Capabilities:   item.capabilities,
			DisabledReason: item.disabledReason,
			Helm:           helmMeta,
			Models:         item.models,
			Source:         defaultValuesSource(item.appID),
			Namespace:      item.ns,
			WorkloadName:   item.workloadName,
			Version:        item.ver,
			Images:         item.images,
		}
		if entry.DisplayName == "" {
			entry.DisplayName = item.appID
		}
		// A release that has not passed verification is not a Station catalog entry.
		if helmMeta == nil || item.disabledReason != "" {
			continue
		}
		entries = append(entries, entry)
	}

	sort.SliceStable(entries, func(i, j int) bool {
		oi, oj := 1000, 1000
		if entries[i].SortOrder != nil {
			oi = *entries[i].SortOrder
		}
		if entries[j].SortOrder != nil {
			oj = *entries[j].SortOrder
		}
		if oi != oj {
			return oi < oj
		}
		return entries[i].AppID < entries[j].AppID
	})

	s.mu.Lock()
	s.entries = entries
	if newETag := strings.TrimSpace(resp.Header.Get("ETag")); newETag != "" {
		s.marketETag = newETag
	}
	s.mu.Unlock()

	if cfg.CacheFile != "" {
		_ = saveEntriesFile(cfg.CacheFile, entries)
	}
	return nil
}

// CheckInstallGrant always reads Control at command admission time. Catalog
// visibility and previously cached version data never imply installation rights.
func (s *Service) CheckInstallGrant(ctx context.Context, appID, version, stationOrganizationID string) (bool, error) {
	if s == nil || s.marketCfg == nil || s.marketCfg.Token == "" || appID == "" || version == "" || stationOrganizationID == "" {
		return false, errors.New("market entitlement configuration unavailable")
	}
	cfg := s.marketCfg
	address := fmt.Sprintf("%s/api/control/station/v2/apps/%s/versions/%s/install-grant/%s", cfg.BaseURL, url.PathEscape(appID), url.PathEscape(version), url.PathEscape(stationOrganizationID))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	req.Header.Set("Accept", "application/json")
	resp, err := cfg.HTTPClient.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		return false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("install grant endpoint returned %d", resp.StatusCode)
	}
	var grant struct {
		AppID   string `json:"appId"`
		Version string `json:"version"`
		Allowed bool   `json:"allowed"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&grant); err != nil {
		return false, err
	}
	if grant.AppID != appID || grant.Version != version {
		return false, errors.New("install grant identity mismatch")
	}
	return grant.Allowed, nil
}

func (s *Service) fetchMarketVersion(ctx context.Context, appID, ver string) (marketAppVersion, error) {
	return s.fetchVersion(ctx, appID, ver, s.marketCfg.HTTPClient)
}

func (s *Service) fetchVersion(ctx context.Context, appID, ver string, client *http.Client) (marketAppVersion, error) {
	key := appID + "@" + ver
	s.mu.RLock()
	if cached, ok := s.versionCache[key]; ok {
		s.mu.RUnlock()
		return cached, nil
	}
	if until, missed := s.versionMiss[key]; missed && time.Now().Before(until) {
		s.mu.RUnlock()
		return marketAppVersion{}, errMarketVersionMissCached
	}
	s.mu.RUnlock()
	out, err := s.requestVersion(ctx, appID, ver, client)
	if err != nil {
		// Absent versions are stable for minutes; transport failures retry sooner.
		ttl := marketVersionErrorTTL
		if errors.Is(err, errMarketVersionNotFound) {
			ttl = marketVersionMissTTL
		}
		if ctx.Err() == nil {
			s.mu.Lock()
			if s.versionMiss == nil {
				s.versionMiss = map[string]time.Time{}
			}
			if len(s.versionMiss) >= 4096 {
				s.versionMiss = map[string]time.Time{}
			}
			s.versionMiss[key] = time.Now().Add(ttl)
			s.mu.Unlock()
		}
		return marketAppVersion{}, err
	}
	s.mu.Lock()
	if s.versionCache == nil {
		s.versionCache = map[string]marketAppVersion{}
	}
	s.versionCache[key] = out
	delete(s.versionMiss, key)
	s.mu.Unlock()
	return out, nil
}

const (
	marketVersionMissTTL  = 10 * time.Minute
	marketVersionErrorTTL = 30 * time.Second
)

var (
	errMarketVersionNotFound   = errors.New("market version not found")
	errMarketVersionMissCached = errors.New("market version lookup recently failed")
)

func (s *Service) requestMarketVersion(ctx context.Context, appID, ver string) (marketAppVersion, error) {
	return s.requestVersion(ctx, appID, ver, s.marketCfg.HTTPClient)
}

func (s *Service) requestVersion(ctx context.Context, appID, ver string, client *http.Client) (marketAppVersion, error) {
	cfg := s.marketCfg
	url := fmt.Sprintf("%s/api/control/station/v2/apps/%s/versions/%s", cfg.BaseURL, appID, ver)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return marketAppVersion{}, err
	}
	req.Header.Set("Accept", "application/json")
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return marketAppVersion{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return marketAppVersion{}, errMarketVersionNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return marketAppVersion{}, fmt.Errorf("version endpoint returned %d", resp.StatusCode)
	}
	var out marketAppVersion
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return marketAppVersion{}, err
	}
	return out, nil
}

func (s *Service) ResolveHelm(ctx context.Context, appID, appVersion string) (*Helm, bool) {
	if s == nil || appID == "" || appVersion == "" {
		return nil, false
	}
	s.mu.RLock()
	for _, entry := range s.entries {
		if entry.AppID == appID && entry.Version == appVersion && entry.Helm != nil &&
			digestPattern.MatchString(entry.Helm.ManifestDigest) && digestPattern.MatchString(entry.Helm.PackageDigest) {
			clone := *entry.Helm
			s.mu.RUnlock()
			return &clone, true
		}
	}
	hasMarketCfg := s.marketCfg != nil
	s.mu.RUnlock()
	if !hasMarketCfg {
		return nil, false
	}
	appVer, err := s.fetchMarketVersion(ctx, appID, appVersion)
	if err != nil {
		return nil, false
	}
	helm := marketHelm(appID, appVer)
	return helm, helm != nil
}

// ResolveDevelopmentCandidate reads only the existing fixed Market version.
// The caller supplies the operator-approved identities and retains authority.
func (s *Service) ResolveDevelopmentCandidate(ctx context.Context, appID, target, manifest, pkg string, fresh bool) (*Helm, []Image, error) {
	if s == nil || s.marketCfg == nil {
		return nil, nil, errors.New("market candidate source unavailable")
	}
	var candidate marketAppVersion
	var err error
	if fresh {
		candidate, err = s.requestMarketVersion(ctx, appID, target)
	} else {
		candidate, err = s.fetchMarketVersion(ctx, appID, target)
	}
	if err != nil {
		return nil, nil, err
	}
	helm := marketHelm(appID, candidate)
	if candidate.AppID != appID || candidate.Version != target || candidate.Status != "verified" ||
		helm == nil || candidate.Chart.AppVersion == nil || *candidate.Chart.AppVersion != target ||
		candidate.Chart.Name != appID || helm.OCIRef != "oci://registry.verdantflare.ai/charts/"+appID ||
		helm.ManifestDigest != manifest || helm.PackageDigest != pkg || helm.PackageSizeBytes <= 0 ||
		len(candidate.Images) == 0 {
		return nil, nil, errors.New("development candidate differs from the approved release")
	}
	return helm, candidate.Images, nil
}

func marketHelm(appID string, appVer marketAppVersion) *Helm {
	if appVer.Chart == nil || appVer.Chart.OCIRef == "" || appVer.Chart.Version == "" ||
		!digestPattern.MatchString(appVer.Chart.ManifestDigest) || !digestPattern.MatchString(appVer.Chart.PackageDigest) {
		return nil
	}
	chartName := appVer.Chart.Name
	if chartName == "" {
		chartName = appID
	}
	return &Helm{
		OCIRef:           appVer.Chart.OCIRef,
		ChartName:        chartName,
		ChartVersion:     appVer.Chart.Version,
		ManifestDigest:   appVer.Chart.ManifestDigest,
		PackageDigest:    appVer.Chart.PackageDigest,
		PackageSizeBytes: appVer.Chart.PackageSizeBytes,
		TargetNamespace:  "verdantflare-app",
		ReleaseName:      appID,
		ValuesSource:     defaultValuesSource(appID),
	}
}

func verifiedCatalogEntries(entries []Entry) []Entry {
	verified := make([]Entry, 0, len(entries))
	for _, entry := range entries {
		if entry.Helm != nil && strings.TrimSpace(entry.DisabledReason) == "" {
			verified = append(verified, entry)
		}
	}
	return verified
}

func loadEntriesFile(path string) ([]Entry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var entries []Entry
	if err := json.Unmarshal(raw, &entries); err != nil || len(entries) == 0 {
		return nil, errors.New("invalid cached catalog")
	}
	return entries, nil
}

func saveEntriesFile(path string, entries []Entry) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
