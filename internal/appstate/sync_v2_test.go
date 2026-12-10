package appstate

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/verdantflarehub/verdantflare-station-core/internal/appcenter"
)

func TestSyncHubV2LifecycleAndCoalescing(t *testing.T) {
	var scans atomic.Int32
	rev := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	now := time.Date(2026, 12, 8, 6, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	hub := NewSyncHubV2(
		func(ctx context.Context) ([]ProbeResult, string, error) {
			n := scans.Add(1)
			healthy := n > 2 // first 2 scans fail probe for app-a
			return []ProbeResult{{AppID: "app-a", Healthy: healthy}}, rev, nil
		},
		WithSyncPeriodV2(40*time.Millisecond),
		WithManualCoalesceV2(10*time.Second),
		WithProgressThrottleV2(2*time.Second),
		WithClockV2(clock),
	)

	// Before any subscriber, snapshot is stale and 0 scans ran.
	syncedAt, stale, _ := hub.SnapshotMeta()
	if syncedAt != nil || !stale || scans.Load() != 0 {
		t.Fatalf("expected stale & 0 scans before subscribe, got syncedAt=%v stale=%v scans=%d", syncedAt, stale, scans.Load())
	}

	// 0 -> 1 subscriber triggers immediate first_subscriber scan and emits valid snapshot event.
	_, ch, unsub := hub.Subscribe("org-1")
	select {
	case ev := <-ch:
		if ev.Event != "snapshot" {
			t.Fatalf("expected snapshot event, got %s", ev.Event)
		}
		var decoded map[string]any
		if err := appcenter.Decode(bytes.NewReader(ev.Data), "v2/events", 1<<20, &decoded); err != nil {
			t.Fatalf("snapshot event failed v2/events schema: %v", err)
		}
		if decoded["cause"] != "first_subscriber" {
			t.Fatalf("expected cause=first_subscriber, got %v", decoded["cause"])
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for first_subscriber snapshot")
	}

	// Wait for one periodic scan -> 2 consecutive probe failures recorded.
	select {
	case ev := <-ch:
		var decoded map[string]any
		if err := appcenter.Decode(bytes.NewReader(ev.Data), "v2/events", 1<<20, &decoded); err != nil {
			t.Fatalf("periodic event failed schema: %v", err)
		}
		if decoded["cause"] != "periodic" {
			t.Fatalf("expected cause=periodic, got %v", decoded["cause"])
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for periodic snapshot")
	}
	_, stale, fails := hub.SnapshotMeta()
	if stale || fails["app-a"] < 2 {
		t.Fatalf("expected fresh snapshot with >=2 fails, got stale=%v fails=%v", stale, fails)
	}

	// Unsubscribe stops periodic scans.
	unsub()
	countAfterUnsub := scans.Load()
	time.Sleep(100 * time.Millisecond)
	if scans.Load() > countAfterUnsub+1 {
		t.Fatalf("periodic scanner did not stop after unsubscribe: before=%d after=%d", countAfterUnsub, scans.Load())
	}

	// Manual refresh coalescing within 10s.
	_, coalesced1 := hub.TriggerManualRefresh(context.Background())
	if coalesced1 {
		t.Fatal("first manual refresh should not be coalesced")
	}
	_, coalesced2 := hub.TriggerManualRefresh(context.Background())
	if !coalesced2 {
		t.Fatal("second manual refresh within 10s must be coalesced")
	}
	now = now.Add(11 * time.Second)
	_, coalesced3 := hub.TriggerManualRefresh(context.Background())
	if coalesced3 {
		t.Fatal("manual refresh after 10s window should run")
	}

	// Snapshot TTL > 180s becomes stale.
	now = now.Add(181 * time.Second)
	_, stale, _ = hub.SnapshotMeta()
	if !stale {
		t.Fatal("expected snapshot stale after 181s")
	}

	// Late-joining 2nd subscriber receives immediate fresh snapshot frame without extra scan.
	now = now.Add(1 * time.Second)
	_, chA, unsubA := hub.Subscribe("org-1")
	defer unsubA()
	select {
	case <-chA:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for first subscriber snapshot")
	}
	scansBeforeSecond := scans.Load()
	_, chB, unsubB := hub.Subscribe("org-1")
	defer unsubB()
	select {
	case evB := <-chB:
		if evB.Event != "snapshot" {
			t.Fatalf("expected immediate snapshot for 2nd subscriber, got %s", evB.Event)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("2nd subscriber did not receive immediate fresh snapshot hint")
	}
	if scans.Load() != scansBeforeSecond {
		t.Fatalf("2nd subscriber must not trigger an extra scan: before=%d after=%d", scansBeforeSecond, scans.Load())
	}
}

func TestSyncHubV2ProgressThrottleAndMonotonicity(t *testing.T) {
	now := time.Date(2026, 12, 8, 6, 0, 0, 0, time.UTC)
	hub := NewSyncHubV2(nil, WithProgressThrottleV2(2*time.Second), WithClockV2(func() time.Time { return now }))
	_, ch, unsub := hub.Subscribe("org-1")
	defer unsub()

	total := int64(1000)
	p1 := appcenter.ProgressV2{
		OperationID:     "01937a2b-0000-7000-8000-000000000010",
		Verb:            "installing",
		StepIndex:       1,
		Step:            "downloading",
		DownloadedBytes: 200,
		TotalBytes:      &total,
		StartedAt:       "2026-12-08T06:00:00Z",
		DeadlineAt:      "2026-12-08T06:30:00Z",
	}
	if !hub.NotifyOperationProgress("org-1", "image-sr", "image-sr", p1) {
		t.Fatal("first progress event should be broadcast")
	}
	// Within 2s and same step -> throttled.
	now = now.Add(1 * time.Second)
	p2 := p1
	p2.DownloadedBytes = 300
	if hub.NotifyOperationProgress("org-1", "image-sr", "image-sr", p2) {
		t.Fatal("second progress within 2s must be throttled")
	}
	// After 2s but regressive bytes -> dropped.
	now = now.Add(2 * time.Second)
	pRegress := p1
	pRegress.DownloadedBytes = 100
	if hub.NotifyOperationProgress("org-1", "image-sr", "image-sr", pRegress) {
		t.Fatal("regressive downloadedBytes must be dropped")
	}
	// After 2s and monotonic -> broadcast and schema-valid.
	p3 := p1
	p3.DownloadedBytes = 500
	if !hub.NotifyOperationProgress("org-1", "image-sr", "image-sr", p3) {
		t.Fatal("monotonic progress after 2s should broadcast")
	}
	ev := <-ch
	if ev.Event != "progress" {
		t.Fatalf("expected progress event, got %s", ev.Event)
	}
	var decoded map[string]any
	if err := appcenter.Decode(bytes.NewReader(ev.Data), "v2/events", 1<<20, &decoded); err != nil {
		t.Fatalf("progress event failed v2/events schema: %v", err)
	}
}
