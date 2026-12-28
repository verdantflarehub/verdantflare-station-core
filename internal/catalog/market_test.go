package catalog

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// These are the existing Station workload names, independent of catalog or
// image versions. A wrong local binding turns a real installation into an
// absent/conflicting workload when a legacy-only app is added to Market.
func TestMarketLegacyInstallationWorkloadBindings(t *testing.T) {
	for app, workload := range map[string]string{"viewer": "app-viewer", "google-flow": "google-flow-channel", "apimart": "apimart-channel"} {
		if got := defaultWorkloadName(app); got != workload {
			t.Fatalf("%s must bind its existing workload %s, got %s", app, workload, got)
		}
	}
}

func TestLoadMarketCatalogAndVersionResolution(t *testing.T) {
	var yamlHits atomic.Int32
	var versionHits atomic.Int32
	manifestDigest := "sha256:" + strings.Repeat("a", 64)
	packageDigest := "sha256:" + strings.Repeat("b", 64)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-market-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/control/station/v2/apps.yaml":
			yamlHits.Add(1)
			etag := `"catalog-v2-test"`
			w.Header().Set("ETag", etag)
			if r.Header.Get("If-None-Match") == etag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
			_, _ = w.Write([]byte(`schemaVersion: 2
generatedAt: "2026-10-19T10:00:00Z"
revision: sha256:` + strings.Repeat("c", 64) + `
items:
  - appId: blender
    displayName: Blender
    sortOrder: 0
    groupId: desktop
    brand: blender
    iconRef: brand:blender
    version: 0.1.12
    description: Blender 3D 创作工具
    models: []
    capabilities:
      - scene.get
    images:
      - component: app
        image: registry.cn-qingdao.aliyuncs.com/wod/verdantflare-app:blender-v0.1.12
    chart: oci://registry.verdantflare.ai/charts/blender
    chartVersion: 0.1.0
  - appId: google
    displayName: Google AI Studio
    sortOrder: 12
    groupId: channel
    brand: vf
    iconRef: brand:google
    version: 0.1.11
    description: 账号、调用日志。
    models: []
    capabilities:
      - google.channel.manage
    images:
      - component: gateway
        image: registry.cn-qingdao.aliyuncs.com/wod/verdantflare-app:google-channel-v0.1.11
    chart: oci://registry.verdantflare.ai/charts/google
    chartVersion: 0.1.0
  - appId: image-face-fusion
    displayName: Face Fusion
    sortOrder: 50
    groupId: image
    brand: github
    iconRef: brand:github
    description: 本地换脸能力
    models:
      - InsightFace
    capabilities:
      - image.faceswap
    images:
      - component: api
        image: registry.cn-qingdao.aliyuncs.com/wod/verdantflare-app:image-face-fusion-v0.2.3
    disabledReason: 当前人脸融合模型服务按需调度于 GPU 节点，未在 5090 dev 常驻。
`))
		case "/api/control/station/v2/apps/blender/versions/0.1.12":
			versionHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"appId":   "blender",
				"version": "0.1.12",
				"chart": map[string]any{
					"ociRef":           "oci://registry.verdantflare.ai/charts/blender",
					"name":             "blender",
					"version":          "0.1.0",
					"manifestDigest":   manifestDigest,
					"packageDigest":    packageDigest,
					"packageSizeBytes": 4096,
				},
			})
		case "/api/control/station/v2/apps/google/versions/0.1.11":
			versionHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"appId":   "google",
				"version": "0.1.11",
				"chart": map[string]any{
					"ociRef":           "oci://registry.verdantflare.ai/charts/google",
					"name":             "google",
					"version":          "0.1.0",
					"manifestDigest":   manifestDigest,
					"packageDigest":    packageDigest,
					"packageSizeBytes": 2048,
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	cacheFile := filepath.Join(t.TempDir(), "market-cache.json")
	svc, err := LoadMarket(context.Background(), MarketConfig{
		BaseURL:    server.URL,
		Token:      "test-market-token",
		CacheFile:  cacheFile,
		HTTPClient: server.Client(),
	}, nil)
	if err != nil {
		t.Fatalf("LoadMarket failed: %v", err)
	}
	entries := svc.Entries()
	if len(entries) != 2 {
		t.Fatalf("expected 2 verified entries, got %d", len(entries))
	}
	if _, ok := svc.Entry("image-face-fusion"); ok {
		t.Fatal("unverified release was ingested into the Station catalog")
	}
	blender, ok := svc.Entry("blender")
	if !ok || blender.WorkloadName != "blender-manager" || blender.Namespace != "verdantflare-app" || blender.Helm == nil || blender.Helm.ManifestDigest != manifestDigest || blender.Helm.ValuesSource != "deploys/k8s.dev.verdantflarehub.com/verdantflare-app/blender.yaml" {
		t.Fatalf("unexpected blender entry: %+v", blender)
	}
	if blender.SortOrder == nil || *blender.SortOrder != 0 {
		t.Fatalf("expected sortOrder=0 preserved on blender, got %v", blender.SortOrder)
	}
	rawBlender, _ := json.Marshal(blender)
	if !strings.Contains(string(rawBlender), `"sort_order":0`) {
		t.Fatalf("expected sort_order:0 serialized in JSON, got %s", string(rawBlender))
	}
	// Second refresh should hit 304 Not Modified and not re-fetch versions.
	if err := svc.RefreshMarket(context.Background()); err != nil {
		t.Fatalf("RefreshMarket 304 failed: %v", err)
	}
	if versionHits.Load() != 2 {
		t.Fatalf("expected 2 version fetches, got %d", versionHits.Load())
	}

	// LKG cache fallback when remote server is closed.
	server.Close()
	cachedSvc, err := LoadMarket(context.Background(), MarketConfig{
		BaseURL:    server.URL,
		Token:      "test-market-token",
		CacheFile:  cacheFile,
		HTTPClient: server.Client(),
	}, nil)
	if err != nil || len(cachedSvc.Entries()) != 2 {
		t.Fatalf("expected LKG cache fallback to succeed with verified entries, err=%v", err)
	}
	if _, ok := cachedSvc.Entry("image-face-fusion"); ok {
		t.Fatal("cached unverified release was restored into the Station catalog")
	}
}

func TestMarketVersionLookupFailuresAreCached(t *testing.T) {
	var hits atomic.Int32
	digest := "sha256:" + strings.Repeat("d", 64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/api/control/station/v2/apps/known/versions/1.0.0":
			_ = json.NewEncoder(w).Encode(map[string]any{"chart": map[string]any{"name": "known", "ociRef": "oci://registry.invalid/charts/known", "version": "1.0.0", "manifestDigest": digest, "packageDigest": digest}})
		case "/api/control/station/v2/apps/broken/versions/1.0.0":
			w.WriteHeader(http.StatusBadGateway)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	s := &Service{marketCfg: &MarketConfig{BaseURL: server.URL, HTTPClient: server.Client()}}
	for range 3 {
		if _, ok := s.ResolveHelm(context.Background(), "absent", "1.0.0"); ok {
			t.Fatal("absent version resolved")
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("absent version requested %d times", hits.Load())
	}
	for range 3 {
		s.ResolveHelm(context.Background(), "broken", "1.0.0")
	}
	if hits.Load() != 2 {
		t.Fatalf("failing version requested %d times", hits.Load())
	}
	for range 3 {
		if _, ok := s.ResolveHelm(context.Background(), "known", "1.0.0"); !ok {
			t.Fatal("known version not resolved")
		}
	}
	if hits.Load() != 3 {
		t.Fatalf("known version requested %d times", hits.Load()-2)
	}
	s.mu.Lock()
	s.versionMiss["absent@1.0.0"] = s.versionMiss["absent@1.0.0"].Add(-marketVersionMissTTL)
	s.mu.Unlock()
	s.ResolveHelm(context.Background(), "absent", "1.0.0")
	if hits.Load() != 4 {
		t.Fatal("expired miss not retried")
	}
}

func TestTryonCatalogPositionMatchesManagedInstallation(t *testing.T) {
	entry := Entry{AppID: "tryon", Namespace: "verdantflare-app", WorkloadName: defaultWorkloadName("tryon")}
	if entry.Namespace+"/"+entry.WorkloadName != "verdantflare-app/tryon-mcp-server" {
		t.Fatal("catalog position must match the Tryon Chart and Runtime installation binding")
	}
}

func TestRefreshMarketFetchesVersionsConcurrently(t *testing.T) {
	const totalApps = 12
	manifestDigest := "sha256:" + strings.Repeat("a", 64)
	packageDigest := "sha256:" + strings.Repeat("b", 64)

	var yamlBody strings.Builder
	yamlBody.WriteString("schemaVersion: 2\nitems:\n")
	for i := range totalApps {
		fmt.Fprintf(&yamlBody, `  - appId: app-%02d
    displayName: App %02d
    sortOrder: %d
    groupId: system
    brand: vf
    version: 1.0.0
    models: []
    capabilities: []
    images:
      - component: app
        image: registry.verdantflare.ai/verdantflare/app-%02d:v1.0.0
`, i, i, i, i)
	}
	appsYAML := yamlBody.String()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/control/station/v2/apps.yaml" {
			w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
			_, _ = w.Write([]byte(appsYAML))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/control/station/v2/apps/") {
			time.Sleep(120 * time.Millisecond)
			appID := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/control/station/v2/apps/"), "/")[0]
			_ = json.NewEncoder(w).Encode(map[string]any{
				"appId":   appID,
				"version": "1.0.0",
				"chart": map[string]any{
					"ociRef":           "oci://registry.verdantflare.ai/charts/" + appID,
					"name":             appID,
					"version":          "1.0.0",
					"manifestDigest":   manifestDigest,
					"packageDigest":    packageDigest,
					"packageSizeBytes": 1024,
				},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	// Serial fetching of 12 apps at 120ms each would take >= 1.44s and exceed 800ms.
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	svc, err := LoadMarket(ctx, MarketConfig{
		BaseURL:    server.URL,
		HTTPClient: server.Client(),
	}, nil)
	if err != nil {
		t.Fatalf("LoadMarket concurrent fetch failed: %v", err)
	}
	if len(svc.Entries()) != totalApps {
		t.Fatalf("expected %d entries, got %d", totalApps, len(svc.Entries()))
	}
}

func TestIncompleteRefreshWarmsOtherVersionsWithoutPublishing(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "apps.yaml") {
			fmt.Fprint(w, "schemaVersion: 2\nitems:\n")
			for i := range 16 {
				fmt.Fprintf(w, "  - {appId: app-%02d, groupId: system, brand: vf, version: 1.0.0}\n", i)
			}
			return
		}
		calls.Add(1)
		fmt.Fprintf(w, `{"version":"1.0.0","chart":{"ociRef":"oci://example.test/chart","version":"1.0.0","manifestDigest":"sha256:%064x","packageDigest":"sha256:%064x"}}`, 1, 2)
	}))
	defer server.Close()
	s := &Service{marketCfg: &MarketConfig{BaseURL: server.URL, HTTPClient: server.Client()}, versionMiss: map[string]time.Time{"app-00@1.0.0": time.Now().Add(time.Minute)}}
	if err := s.RefreshMarket(context.Background()); err == nil || len(s.Entries()) != 0 || calls.Load() != 15 {
		t.Fatalf("partial refresh err=%v calls=%d", err, calls.Load())
	}
	delete(s.versionMiss, "app-00@1.0.0")
	if err := s.RefreshMarket(context.Background()); err != nil || len(s.Entries()) != 16 || calls.Load() != 16 {
		t.Fatalf("retry err=%v calls=%d", err, calls.Load())
	}
}
