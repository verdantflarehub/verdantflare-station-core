package appstate

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/verdantflarehub/verdantflare-station-core/internal/appcenter"
)

const (
	DefaultSyncPeriodV2            = 90 * time.Second
	DefaultManualRefreshCoalesceV2 = 10 * time.Second
	DefaultProgressThrottleV2      = 2 * time.Second
	DefaultSnapshotTTLV2           = 180 * time.Second
)

// SSEEventV2 is a wire-ready SSE frame (event name + JSON data payload).
type SSEEventV2 struct {
	Event string
	Data  []byte
}

// ProbeResult records one app's health probe outcome during a sync scan.
type ProbeResult struct {
	AppID   string
	Healthy bool
}

// ScanFunc runs a concurrent probe scan across installed apps and returns
// per-app health outcomes plus the latest snapshot revision (sha256:...).
type ScanFunc func(ctx context.Context) (results []ProbeResult, revision string, err error)

type subscriberV2 struct {
	orgID string
	ch    chan SSEEventV2
}

type progressTrackV2 struct {
	lastSentAt      time.Time
	lastDownloaded  int64
	lastStepIndex   int
}

// SyncHubV2 owns the single station-wide 90-second AppCenter sync cycle and
// dual SSE event distribution (snapshot + throttled progress).
type SyncHubV2 struct {
	mu                    sync.Mutex
	now                   func() time.Time
	syncPeriod            time.Duration
	manualCoalesce        time.Duration
	progressThrottle      time.Duration
	snapshotTTL           time.Duration
	scan                  ScanFunc
	nextSubID             uint64
	subscribers           map[uint64]*subscriberV2
	tickerCancel          context.CancelFunc
	syncedAt              *time.Time
	lastManualRefreshAt   time.Time
	lastRevision          string
	consecutiveProbeFails map[string]int
	progressTrack         map[string]progressTrackV2
	scanInFlight          bool
}

// SyncHubV2Option customizes timing or clock for tests.
type SyncHubV2Option func(*SyncHubV2)

func WithSyncPeriodV2(d time.Duration) SyncHubV2Option {
	return func(h *SyncHubV2) {
		if d > 0 {
			h.syncPeriod = d
		}
	}
}

func WithManualCoalesceV2(d time.Duration) SyncHubV2Option {
	return func(h *SyncHubV2) {
		if d > 0 {
			h.manualCoalesce = d
		}
	}
}

func WithProgressThrottleV2(d time.Duration) SyncHubV2Option {
	return func(h *SyncHubV2) {
		if d > 0 {
			h.progressThrottle = d
		}
	}
}

func WithClockV2(fn func() time.Time) SyncHubV2Option {
	return func(h *SyncHubV2) {
		if fn != nil {
			h.now = fn
		}
	}
}

func NewSyncHubV2(scan ScanFunc, opts ...SyncHubV2Option) *SyncHubV2 {
	h := &SyncHubV2{
		now:                   func() time.Time { return time.Now().UTC() },
		syncPeriod:            DefaultSyncPeriodV2,
		manualCoalesce:        DefaultManualRefreshCoalesceV2,
		progressThrottle:      DefaultProgressThrottleV2,
		snapshotTTL:           DefaultSnapshotTTLV2,
		scan:                  scan,
		subscribers:           map[uint64]*subscriberV2{},
		consecutiveProbeFails: map[string]int{},
		progressTrack:         map[string]progressTrackV2{},
	}
	for _, opt := range opts {
		opt(h)
	}
	return h
}

// Subscribe registers an SSE listener. When total subscribers move 0 -> 1, it
// triggers an immediate scan and starts the single 90s periodic ticker.
// Unsubscribing back to 0 stops the ticker.
func (h *SyncHubV2) Subscribe(orgID string) (uint64, <-chan SSEEventV2, func()) {
	h.mu.Lock()
	h.nextSubID++
	id := h.nextSubID
	ch := make(chan SSEEventV2, 32)
	h.subscribers[id] = &subscriberV2{orgID: orgID, ch: ch}
	wasEmpty := len(h.subscribers) == 1
	var loopCtx context.Context
	var seedFrame *SSEEventV2
	if wasEmpty {
		loopCtx, h.tickerCancel = context.WithCancel(context.Background())
	} else if h.lastRevision != "" && h.syncedAt != nil && h.now().UTC().Sub(*h.syncedAt) <= h.snapshotTTL {
		ev := appcenter.SnapshotEventV2{
			SchemaVersion: appcenter.SchemaVersionV2,
			Type:          "snapshot",
			Revision:      h.lastRevision,
			Cause:         "periodic",
			EmittedAt:     h.now().UTC().Format(time.RFC3339),
		}
		if raw, err := json.Marshal(ev); err == nil {
			seedFrame = &SSEEventV2{Event: "snapshot", Data: raw}
		}
	}
	h.mu.Unlock()

	if seedFrame != nil {
		select {
		case ch <- *seedFrame:
		default:
		}
	}
	if wasEmpty {
		go h.runPeriodic(loopCtx)
	}

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			h.mu.Lock()
			if sub, ok := h.subscribers[id]; ok {
				delete(h.subscribers, id)
				close(sub.ch)
			}
			if len(h.subscribers) == 0 && h.tickerCancel != nil {
				h.tickerCancel()
				h.tickerCancel = nil
			}
			h.mu.Unlock()
		})
	}
	return id, ch, unsub
}

func (h *SyncHubV2) SubscriberCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subscribers)
}

func (h *SyncHubV2) runPeriodic(ctx context.Context) {
	// Immediate scan on 0 -> 1 subscriber transition.
	h.executeScan(ctx, "first_subscriber")
	ticker := time.NewTicker(h.syncPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			h.executeScan(ctx, "periodic")
		}
	}
}

func (h *SyncHubV2) executeScan(ctx context.Context, cause string) (string, bool) {
	h.mu.Lock()
	if h.scanInFlight {
		rev := h.lastRevision
		h.mu.Unlock()
		return rev, false
	}
	h.scanInFlight = true
	scanFn := h.scan
	h.mu.Unlock()

	defer func() {
		h.mu.Lock()
		h.scanInFlight = false
		h.mu.Unlock()
	}()

	var results []ProbeResult
	var rev string
	var err error
	if scanFn != nil {
		scanCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		results, rev, err = scanFn(scanCtx)
		cancel()
	}
	if err != nil {
		h.mu.Lock()
		prev := h.lastRevision
		h.mu.Unlock()
		return prev, false
	}

	now := h.now().UTC()
	h.mu.Lock()
	for _, r := range results {
		if r.Healthy {
			h.consecutiveProbeFails[r.AppID] = 0
		} else {
			h.consecutiveProbeFails[r.AppID]++
		}
	}
	h.syncedAt = &now
	if rev != "" {
		h.lastRevision = rev
	}
	currentRev := h.lastRevision
	h.mu.Unlock()

	if currentRev != "" {
		h.broadcastSnapshot("", currentRev, cause, now)
	}
	return currentRev, true
}

// TriggerManualRefresh runs a scan immediately unless one already ran within
// the 10-second coalescing window. Returns (revision, coalesced).
func (h *SyncHubV2) TriggerManualRefresh(ctx context.Context) (string, bool) {
	now := h.now().UTC()
	h.mu.Lock()
	if !h.lastManualRefreshAt.IsZero() && now.Sub(h.lastManualRefreshAt) < h.manualCoalesce {
		rev := h.lastRevision
		h.mu.Unlock()
		return rev, true
	}
	h.lastManualRefreshAt = now
	h.mu.Unlock()

	rev, _ := h.executeScan(ctx, "manual_refresh")
	return rev, false
}

// NotifyOperationTerminal broadcasts a snapshot hint for an operation entering
// a terminal state (succeeded, failed, or timed_out) and clears its throttle state.
func (h *SyncHubV2) NotifyOperationTerminal(orgID, operationID, revision string) {
	now := h.now().UTC()
	h.mu.Lock()
	if operationID != "" {
		delete(h.progressTrack, operationID)
	}
	if revision != "" {
		h.lastRevision = revision
	}
	rev := h.lastRevision
	h.mu.Unlock()
	if rev != "" {
		h.broadcastSnapshot(orgID, rev, "operation_terminal", now)
	}
}

// NotifyOperationProgress emits a card-local progress event, throttled to at
// most once per progressThrottle (2s) per operationId and enforcing non-decreasing
// downloadedBytes. Returns true if an event was broadcast.
func (h *SyncHubV2) NotifyOperationProgress(orgID, cardKey, appID string, progress appcenter.ProgressV2) bool {
	if err := appcenter.ValidateProgressV2Semantics(progress); err != nil {
		return false
	}
	now := h.now().UTC()
	h.mu.Lock()
	track, seen := h.progressTrack[progress.OperationID]
	if seen {
		if progress.DownloadedBytes < track.lastDownloaded {
			// Drop out-of-order / regressive progress updates.
			h.mu.Unlock()
			return false
		}
		if now.Sub(track.lastSentAt) < h.progressThrottle && progress.StepIndex == track.lastStepIndex {
			h.mu.Unlock()
			return false
		}
	}
	h.progressTrack[progress.OperationID] = progressTrackV2{
		lastSentAt:     now,
		lastDownloaded: progress.DownloadedBytes,
		lastStepIndex:  progress.StepIndex,
	}
	h.mu.Unlock()

	ev := appcenter.ProgressEventV2{
		SchemaVersion: appcenter.SchemaVersionV2,
		Type:          "progress",
		CardKey:       cardKey,
		AppID:         appID,
		Progress:      progress,
		EmittedAt:     now.Format(time.RFC3339),
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return false
	}
	h.broadcast(orgID, SSEEventV2{Event: "progress", Data: raw})
	return true
}

func (h *SyncHubV2) broadcastSnapshot(orgID, revision, cause string, now time.Time) {
	ev := appcenter.SnapshotEventV2{
		SchemaVersion: appcenter.SchemaVersionV2,
		Type:          "snapshot",
		Revision:      revision,
		Cause:         cause,
		EmittedAt:     now.Format(time.RFC3339),
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return
	}
	h.broadcast(orgID, SSEEventV2{Event: "snapshot", Data: raw})
}

func (h *SyncHubV2) broadcast(orgID string, frame SSEEventV2) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, sub := range h.subscribers {
		if orgID != "" && sub.orgID != "" && sub.orgID != orgID {
			continue
		}
		select {
		case sub.ch <- frame:
		default:
			// Slow consumer; drop frame rather than blocking the hub.
		}
	}
}

// SnapshotMeta returns the latest syncedAt timestamp, whether the snapshot is
// stale (>180s or never synced), and a copy of consecutive probe failure counts.
func (h *SyncHubV2) SnapshotMeta() (syncedAt *time.Time, stale bool, fails map[string]int) {
	now := h.now().UTC()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.syncedAt != nil {
		t := *h.syncedAt
		syncedAt = &t
		stale = now.Sub(t) > h.snapshotTTL
	} else {
		stale = true
	}
	fails = make(map[string]int, len(h.consecutiveProbeFails))
	for k, v := range h.consecutiveProbeFails {
		fails[k] = v
	}
	return syncedAt, stale, fails
}
