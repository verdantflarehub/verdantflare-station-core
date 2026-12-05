package catalog

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestResolveStudioRegistrationCacheMismatchAndColdRecovery(t *testing.T) {
	const (
		goodDigest  = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		otherDigest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		studioDig   = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	)

	var failMarket atomic.Bool
	var hits atomic.Int32
	var returnMismatch atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/control/station/v2/apps.yaml":
			w.Header().Set("Content-Type", "application/yaml")
			_, _ = w.Write([]byte("schemaVersion: 2\napps:\n  - appId: world-mcp\n    displayName: World MCP\n    groupId: video\n    brand: vf\n    description: World MCP\n    version: 0.2.0\n    images:\n      - component: app\n        image: registry.verdantflare.ai/wod/verdantflare-app:world-mcp-v0.2.0\n"))
		case "/api/control/station/v2/apps/world-mcp/versions/0.2.0":
			hits.Add(1)
			if failMarket.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			pkgDigest := goodDigest
			if returnMismatch.Load() {
				pkgDigest = otherDigest
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"appId":   "world-mcp",
				"version": "0.2.0",
				"chart": map[string]any{
					"ociRef":         "oci://registry.verdantflare.ai/charts/world-mcp",
					"name":           "world-mcp",
					"version":        "0.2.0",
					"manifestDigest": goodDigest,
					"packageDigest":  pkgDigest,
				},
				"dependencies": []map[string]any{
					{"appId": "project", "versionRange": ">=0.1.0"},
				},
				"studio": map[string]any{
					"schemaVersion": 1,
					"digest":        studioDig,
					"mcp": map[string]any{
						"service": "world-mcp-server",
						"tools":   []string{"world.reconstruct", "world.publish"},
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	svc, err := LoadMarket(context.Background(), MarketConfig{
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
	}, nil)
	if err != nil {
		t.Fatalf("LoadMarket: %v", err)
	}

	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	svc.SetClock(func() time.Time { return now })

	// 1. Cold cache with Market unavailable -> STUDIO_UNAVAILABLE and cached for 30s TTL.
	failMarket.Store(true)
	beforeHits := hits.Load()
	res1 := svc.ResolveStudioRegistration(context.Background(), "world-mcp", "0.2.0", goodDigest)
	if res1.Status != "unavailable" || res1.ReasonCode != "STUDIO_UNAVAILABLE" || res1.Studio != nil {
		t.Fatalf("unexpected cold-fail resolution: %+v", res1)
	}
	if hits.Load() != beforeHits+1 {
		t.Fatalf("expected 1 market hit, got %d", hits.Load()-beforeHits)
	}
	// Within 30s error TTL, does not re-query Market.
	now = now.Add(15 * time.Second)
	res2 := svc.ResolveStudioRegistration(context.Background(), "world-mcp", "0.2.0", goodDigest)
	if res2.ReasonCode != "STUDIO_UNAVAILABLE" || hits.Load() != beforeHits+1 {
		t.Fatalf("expected error TTL cache hit: res=%+v hits=%d", res2, hits.Load()-beforeHits)
	}

	// 2. After 30s TTL and Market recovery -> succeeds and caches permanently.
	failMarket.Store(false)
	now = now.Add(20 * time.Second)
	res3 := svc.ResolveStudioRegistration(context.Background(), "world-mcp", "0.2.0", goodDigest)
	if res3.Status != "available" || res3.Source != "market" || res3.ReasonCode != "" || res3.Studio == nil || res3.Studio.Digest != studioDig {
		t.Fatalf("unexpected recovered resolution: %+v", res3)
	}
	afterRecoverHits := hits.Load()
	res4 := svc.ResolveStudioRegistration(context.Background(), "world-mcp", "0.2.0", goodDigest)
	if res4.Studio == nil || hits.Load() != afterRecoverHits {
		t.Fatalf("expected permanent cache hit for immutable packageDigest")
	}

	// 3. Different expected packageDigest -> STUDIO_DIGEST_MISMATCH without polluting good key.
	returnMismatch.Store(true)
	const thirdDigest = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	resMismatch := svc.ResolveStudioRegistration(context.Background(), "world-mcp", "0.2.0", thirdDigest)
	if resMismatch.Status != "digest_mismatch" || resMismatch.ReasonCode != "STUDIO_DIGEST_MISMATCH" || resMismatch.Studio != nil {
		t.Fatalf("expected STUDIO_DIGEST_MISMATCH, got %+v", resMismatch)
	}

	// 4. Empty packageDigest -> static fallback.
	resStatic := svc.ResolveStudioRegistration(context.Background(), "world-mcp", "0.2.0", "")
	if resStatic.Source != "static" || resStatic.Status != "static" || resStatic.Studio != nil {
		t.Fatalf("expected static resolution, got %+v", resStatic)
	}

	// 5. Dependencies resolved cleanly.
	deps, err := svc.ResolveDependencies(context.Background(), "world-mcp", "0.2.0")
	if err != nil || len(deps) != 1 || deps[0].AppID != "project" || deps[0].VersionRange != ">=0.1.0" {
		t.Fatalf("unexpected deps: %+v err=%v", deps, err)
	}
}
