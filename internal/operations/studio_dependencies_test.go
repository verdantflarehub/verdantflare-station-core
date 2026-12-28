package operations

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/verdantflarehub/verdantflare-station-core/internal/appcenter"
	"github.com/verdantflarehub/verdantflare-station-core/internal/catalog"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
)

func TestSatisfiesVersionRange(t *testing.T) {
	cases := []struct {
		installed string
		expr      string
		want      bool
	}{
		{"0.1.77", "", true},
		{"0.1.77", "*", true},
		{"0.1.77", ">=0.1.0", true},
		{"0.1.77", ">=0.2.0", false},
		{"0.1.77", ">=0.1.0, <1.0.0", true},
		{"1.2.3", "^1.0.0", true},
		{"2.0.0", "^1.0.0", false},
		{"0.2.5", "~0.2.0", true},
		{"0.3.0", "~0.2.0", false},
		{"0.1.5", "0.1.5", true},
		{"0.1.6", "0.1.5", false},
	}
	for _, tc := range cases {
		if got := SatisfiesVersionRange(tc.installed, tc.expr); got != tc.want {
			t.Errorf("SatisfiesVersionRange(%q, %q) = %v, want %v", tc.installed, tc.expr, got, tc.want)
		}
	}
}

func TestExtractMarketPackageDigestRequiresTrustedSource(t *testing.T) {
	const digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

	// Untrusted legacy execution without source="market" falls back to static.
	legacyRaw, _ := json.Marshal(AppCenterExecution{
		SchemaVersion:  1,
		AppID:          "world-mcp",
		AppVersion:     "0.2.0",
		Action:         "install",
		TemplateDigest: digest,
	})
	if _, ok := extractMarketPackageDigest("world-mcp", "0.2.0", legacyRaw); ok {
		t.Fatal("expected execution without source=market to be treated as static")
	}

	// Trusted market execution passes.
	marketRaw, _ := json.Marshal(AppCenterExecution{
		SchemaVersion:  1,
		AppID:          "world-mcp",
		AppVersion:     "0.2.0",
		Action:         "upgrade",
		TemplateDigest: digest,
		Source:         "market",
	})
	got, ok := extractMarketPackageDigest("world-mcp", "0.2.0", marketRaw)
	if !ok || got != digest {
		t.Fatalf("expected digest %s, got %q ok=%v", digest, got, ok)
	}
}

func TestEnrichFactsStudioColdRecoveryChangesRevisionAndPassesSchema(t *testing.T) {
	const (
		pkgDigest    = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		studioDigest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		stationID    = "01950000-0000-7000-8000-000000000001"
		orgID        = "01950000-0000-7000-8000-000000000002"
		userID       = "01950000-0000-7000-8000-000000000003"
		instWorldMCP = "01950000-0000-7000-8000-000000000010"
		instLegacy   = "01950000-0000-7000-8000-000000000011"
	)

	var marketDown atomic.Bool
	peerReady := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/control/station/v2/apps.yaml":
			w.Header().Set("Content-Type", "application/yaml")
			_, _ = w.Write([]byte("schemaVersion: 2\napps:\n  - appId: world-mcp\n    displayName: World MCP\n    groupId: video\n    brand: vf\n    description: World MCP\n    version: 0.2.1\n    disabledReason: pending\n    images:\n      - component: app\n        image: registry.verdantflare.ai/wod/verdantflare-app:world-mcp-v0.2.0\n"))
		case "/api/control/station/v2/apps/slow/versions/0.2.0":
			select {
			case <-peerReady:
			case <-r.Context().Done():
				t.Error("slow app blocked unrelated lookup")
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/api/control/station/v2/apps/fast/versions/0.2.0":
			close(peerReady)
			_ = json.NewEncoder(w).Encode(map[string]any{"chart": map[string]string{"packageDigest": studioDigest}})
		case "/api/control/station/v2/apps/world-mcp/versions/0.2.0":
			if marketDown.Load() {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"appId":   "world-mcp",
				"version": "0.2.0",
				"chart": map[string]any{
					"ociRef":         "oci://registry.verdantflare.ai/charts/world-mcp",
					"name":           "world-mcp",
					"version":        "0.2.0",
					"manifestDigest": pkgDigest,
					"packageDigest":  pkgDigest,
				},
				"studio": map[string]any{
					"schemaVersion": 1,
					"digest":        studioDigest,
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

	cat, err := catalog.LoadMarket(context.Background(), catalog.MarketConfig{
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
	}, nil)
	if err != nil {
		t.Fatalf("LoadMarket: %v", err)
	}
	now := time.Date(2026, 12, 5, 11, 0, 0, 0, time.UTC)
	cat.SetClock(func() time.Time { return now })

	user := identity.IdentityContext{
		UserID: userID, OrganizationID: orgID, StationID: stationID,
		SessionID: "sess-1", Roles: []string{"admin"}, Scopes: []string{"app:read", "app:manage"},
	}
	installations := []appcenter.Record{
		{AppID: "world-mcp", Installation: appcenter.Installation{InstallationID: instWorldMCP, Revision: 1, AppVersion: "0.2.0", State: "installed"}},
		{AppID: "image-mcp", Installation: appcenter.Installation{InstallationID: instLegacy, Revision: 1, AppVersion: "0.5.0", State: "installed"}},
	}
	bindings := map[string]string{
		instWorldMCP: pkgDigest,
	}

	// Outage state: world-mcp marked STUDIO_UNAVAILABLE, legacy image-mcp marked static.
	marketDown.Store(true)
	factsDown, err := appcenter.Build(user, "req-down", now, nil, installations, nil)
	if err != nil {
		t.Fatalf("Build down: %v", err)
	}
	EnrichFactsStudio(context.Background(), cat, &factsDown, bindings)

	rawDown, err := json.Marshal(factsDown)
	if err != nil {
		t.Fatalf("marshal down: %v", err)
	}
	var decodedDown appcenter.Facts
	if err := appcenter.Decode(bytes.NewReader(rawDown), "facts", 1<<20, &decodedDown); err != nil {
		t.Fatalf("schema decode down failed: %v\njson=%s", err, string(rawDown))
	}

	// Advance past error TTL and recover Market.
	marketDown.Store(false)
	now = now.Add(35 * time.Second)
	factsUp, err := appcenter.Build(user, "req-up", now, nil, installations, nil)
	if err != nil {
		t.Fatalf("Build up: %v", err)
	}
	EnrichFactsStudio(context.Background(), cat, &factsUp, bindings)

	rawUp, err := json.Marshal(factsUp)
	if err != nil {
		t.Fatalf("marshal up: %v", err)
	}
	var decodedUp appcenter.Facts
	if err := appcenter.Decode(bytes.NewReader(rawUp), "facts", 1<<20, &decodedUp); err != nil {
		t.Fatalf("schema decode up failed: %v\njson=%s", err, string(rawUp))
	}

	if factsDown.Revision == factsUp.Revision {
		t.Fatalf("expected facts.Revision to change after Market studio recovery: both=%s", factsDown.Revision)
	}
	var foundWorldDown, foundWorldUp, foundLegacy bool
	for _, it := range decodedDown.Items {
		if it.AppID == "world-mcp" {
			foundWorldDown = it.StudioSource == "market" && it.Studio == nil && it.StudioReasonCode != nil && *it.StudioReasonCode == "STUDIO_UNAVAILABLE"
		}
		if it.AppID == "image-mcp" {
			foundLegacy = it.StudioSource == "static" && it.Studio == nil && it.StudioReasonCode == nil
		}
	}
	for _, it := range decodedUp.Items {
		if it.AppID == "world-mcp" {
			foundWorldUp = it.StudioSource == "market" && it.Studio != nil && it.Studio.Digest == studioDigest && it.StudioReasonCode == nil
		}
	}
	if !foundWorldDown || !foundWorldUp || !foundLegacy {
		t.Fatalf("unexpected studio states: down=%v up=%v legacy=%v", foundWorldDown, foundWorldUp, foundLegacy)
	}
	t.Run("slow app does not block sibling or change card order", func(t *testing.T) {
		facts := appcenter.Facts{Items: []appcenter.Fact{
			{AppID: "slow", Installation: &appcenter.Installation{InstallationID: instLegacy, State: "installed", AppVersion: "0.2.0"}},
			{AppID: "fast", Installation: &appcenter.Installation{InstallationID: instWorldMCP, State: "installed", AppVersion: "0.2.0"}},
		}}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		EnrichFactsStudio(ctx, cat, &facts, map[string]string{instLegacy: pkgDigest, instWorldMCP: pkgDigest})
		for i, reason := range []string{"STUDIO_UNAVAILABLE", "STUDIO_DIGEST_MISMATCH"} {
			card := facts.Items[i]
			if card.Studio != nil || card.StudioReasonCode == nil || *card.StudioReasonCode != reason {
				t.Fatal(i, card.AppID, reason)
			}
		}
	})
}
