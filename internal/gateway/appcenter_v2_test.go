package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/verdantflarehub/verdantflare-station-core/internal/appcenter"
	"github.com/verdantflarehub/verdantflare-station-core/internal/appstate"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
)

func TestServeAppCenterV2EventsAndRefresh(t *testing.T) {
	rev := "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	hub := appstate.NewSyncHubV2(
		func(ctx context.Context) ([]appstate.ProbeResult, string, error) {
			return []appstate.ProbeResult{{AppID: "image-sr", Healthy: true}}, rev, nil
		},
		appstate.WithSyncPeriodV2(10*time.Second),
		appstate.WithManualCoalesceV2(10*time.Second),
	)
	srv := &Server{AppCenterSyncV2: hub}
	user := identity.IdentityContext{
		UserID:         "01937a2b-0000-7000-8000-0000000000a1",
		OrganizationID: "01937a2b-0000-7000-8000-0000000000a2",
		StationID:      "01937a2b-0000-7000-8000-0000000000a3",
		Roles:          []string{"admin"},
		Scopes:         []string{"app:read", "app:manage"},
	}

	// 1. Refresh coalescing via HTTP handler.
	w1 := httptest.NewRecorder()
	srv.serveAppCenterV2Refresh(w1, httptest.NewRequest(http.MethodPost, "/appcenter/v2/refresh", nil), context.Background(), "req-1", user)
	if w1.Code != http.StatusOK {
		t.Fatalf("refresh 1 failed: %d", w1.Code)
	}
	var resp1 map[string]any
	if err := json.Unmarshal(w1.Body.Bytes(), &resp1); err != nil || resp1["coalesced"] != false {
		t.Fatalf("unexpected refresh 1 response: %s", w1.Body.String())
	}
	w2 := httptest.NewRecorder()
	srv.serveAppCenterV2Refresh(w2, httptest.NewRequest(http.MethodPost, "/appcenter/v2/refresh", nil), context.Background(), "req-2", user)
	var resp2 map[string]any
	if err := json.Unmarshal(w2.Body.Bytes(), &resp2); err != nil || resp2["coalesced"] != true {
		t.Fatalf("expected second refresh to be coalesced, got: %s", w2.Body.String())
	}

	// 2. SSE stream emits snapshot and progress events.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.serveAppCenterV2Events(w, r, r.Context(), "req-sse", user)
	}))
	defer ts.Close()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("connect sse: %v", err)
	}
	defer resp.Body.Close()
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("unexpected content-type: %s", resp.Header.Get("Content-Type"))
	}
	reader := bufio.NewReader(resp.Body)
	gotSnapshot := false
	for i := 0; i < 10; i++ {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read sse: %v", err)
		}
		if strings.HasPrefix(line, "event: snapshot") {
			gotSnapshot = true
			break
		}
	}
	if !gotSnapshot {
		t.Fatal("did not receive snapshot event on SSE subscribe")
	}

	total := int64(100)
	hub.NotifyOperationProgress(user.OrganizationID, "image-sr", "image-sr", appcenter.ProgressV2{
		OperationID:     "01937a2b-0000-7000-8000-000000000099",
		Verb:            "installing",
		StepIndex:       1,
		Step:            "downloading",
		DownloadedBytes: 50,
		TotalBytes:      &total,
		StartedAt:       "2026-12-08T06:00:00Z",
		DeadlineAt:      "2026-12-08T06:30:00Z",
	})
	gotProgress := false
	for i := 0; i < 10; i++ {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read sse progress: %v", err)
		}
		if strings.HasPrefix(line, "event: progress") {
			gotProgress = true
			break
		}
	}
	if !gotProgress {
		t.Fatal("did not receive progress event on SSE stream")
	}
	cancel()
}
