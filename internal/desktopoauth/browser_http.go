package desktopoauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/verdantflarehub/verdantflare-station-core/internal/serviceidentity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/strictjson"
)

const browserServicePrefix = "/internal/identity/business-browser/v1/"

type browserServiceRequest[T any] struct {
	RequestID string `json:"request_id"`
	StationID string `json:"station_id"`
	Input     T      `json:"input"`
}
type browserBeginInput struct {
	IntentID       string    `json:"intent_id"`
	ProviderRef    string    `json:"provider_ref"`
	OrganizationID string    `json:"organization_id"`
	ContextSHA256  string    `json:"context_sha256"`
	BrowserBinding string    `json:"browser_binding"`
	ExpiresAt      time.Time `json:"expires_at"`
}
type browserReferenceInput struct {
	IntentID       string `json:"intent_id"`
	ContextSHA256  string `json:"context_sha256"`
	BrowserBinding string `json:"browser_binding"`
}
type browserCompleteInput struct {
	browserReferenceInput
	HandoffRef string `json:"handoff_ref"`
}
type browserSecretInput struct {
	Secret string `json:"browser_secret"`
}
type browserBeginReply struct {
	IntentID    string    `json:"intent_id"`
	ProviderRef string    `json:"provider_ref"`
	RequestRef  string    `json:"request_ref"`
	ExpiresAt   time.Time `json:"expires_at"`
}
type browserDeliveryReply struct {
	SessionID string    `json:"session_id"`
	Secret    string    `json:"secret"`
	ExpiresAt time.Time `json:"expires_at"`
	State     string    `json:"state"`
}

// BrowserServiceHandler is deliberately separate from public browser routes.
// Only concrete persistent authorities can be installed, with matching Station
// bindings. Construction neither listens nor installs a provider adapter.
type BrowserServiceHandler struct {
	registry *serviceidentity.Registry
	handoff  *BrowserHandoffService
	sessions *BrowserSessionService
}

func NewBrowserServiceHandler(registry *serviceidentity.Registry, handoff *BrowserHandoffService, sessions *BrowserSessionService) (*BrowserServiceHandler, error) {
	if registry == nil || handoff == nil || sessions == nil || registry.Receiver() != "core" ||
		registry.StationID() != handoff.station || handoff.station != sessions.station {
		return nil, serviceidentity.ErrInvalid
	}
	return &BrowserServiceHandler{registry, handoff, sessions}, nil
}

func browserServiceDecode[T any](r *http.Request, station string) (browserServiceRequest[T], error) {
	var in browserServiceRequest[T]
	if strictjson.Decode(r.Body, 16<<10, &in) != nil || !connectionIDValid(in.RequestID) || in.StationID != station {
		return in, ErrGrantDenied
	}
	return in, nil
}

func (h *BrowserServiceHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	op := strings.TrimPrefix(r.URL.Path, browserServicePrefix)
	if r.URL.Path != browserServicePrefix+op || (op != "begin" && op != "complete" && op != "resolve" && op != "revoke" && op != "cancel" && op != "recover" && op != "native-context") {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(405)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	c := http.NewResponseController(w)
	_ = c.SetReadDeadline(deadline)
	_ = c.SetWriteDeadline(deadline)
	peer, err := h.registry.Authenticate(ctx, r)
	if err != nil {
		status := 401
		if errors.Is(err, serviceidentity.ErrUnavailable) {
			status = 503
		}
		http.Error(w, "Service authentication failed", status)
		return
	}
	if err = h.registry.Limit(ctx, peer, ""); err != nil {
		status := 503
		if errors.Is(err, serviceidentity.ErrRateLimited) {
			status = 429
			w.Header().Set("Retry-After", "1")
		}
		http.Error(w, "Service request refused", status)
		return
	}
	if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 {
		http.Error(w, "Invalid request", 400)
		return
	}
	invalid := func() { http.Error(w, "Invalid request", 400) }
	switch op {
	case "begin":
		in, e := browserServiceDecode[browserBeginInput](r, h.handoff.station)
		if e != nil {
			invalid()
			return
		}
		i := in.Input
		out, e := h.handoff.Begin(ctx, BrowserIntentStart{i.IntentID, i.ProviderRef, i.OrganizationID, i.ContextSHA256, i.BrowserBinding, i.ExpiresAt})
		h.respond(w, in.RequestID, browserBeginReply{out.IntentID, out.ProviderRef, out.RequestRef, out.ExpiresAt}, e)
	case "complete":
		in, e := browserServiceDecode[browserCompleteInput](r, h.handoff.station)
		if e != nil {
			invalid()
			return
		}
		i := in.Input
		out, e := h.handoff.Complete(ctx, BrowserIntentComplete{BrowserIntentReference{i.IntentID, i.ContextSHA256, i.BrowserBinding}, i.HandoffRef})
		h.respond(w, in.RequestID, browserDeliveryReply{out.SessionID, out.Secret, out.ExpiresAt, out.State}, e)
	case "native-context":
		in, e := browserServiceDecode[browserSecretInput](r, h.handoff.station)
		if e != nil {
			invalid()
			return
		}
		out, e := h.sessions.NativeContext(ctx, in.Input.Secret)
		h.respond(w, in.RequestID, out, e)
	case "resolve", "revoke":
		in, e := browserServiceDecode[browserSecretInput](r, h.handoff.station)
		if e != nil {
			invalid()
			return
		}
		if op == "resolve" {
			out, e := h.sessions.ResolveBrowser(ctx, in.Input.Secret)
			h.respond(w, in.RequestID, out, e)
		} else {
			h.respond(w, in.RequestID, struct{}{}, h.sessions.RevokeBrowser(ctx, in.Input.Secret))
		}
	case "cancel", "recover":
		in, e := browserServiceDecode[browserReferenceInput](r, h.handoff.station)
		if e != nil {
			invalid()
			return
		}
		i := in.Input
		ref := BrowserIntentReference{i.IntentID, i.ContextSHA256, i.BrowserBinding}
		if op == "cancel" {
			h.respond(w, in.RequestID, struct{}{}, h.handoff.Cancel(ctx, ref))
		} else {
			out, e := h.handoff.RevokeUndelivered(ctx, ref)
			h.respond(w, in.RequestID, struct {
				State string `json:"state"`
			}{out.State}, e)
		}
	}
}

func (h *BrowserServiceHandler) respond(w http.ResponseWriter, request string, body any, err error) {
	code := "ok"
	if err != nil {
		body = struct{}{}
		code = "unavailable"
		if errors.Is(err, ErrGrantDenied) {
			code = "denied"
		}
		if errors.Is(err, ErrBrowserIntentConsumed) {
			code = "intent_consumed"
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		RequestID string `json:"request_id"`
		StationID string `json:"station_id"`
		Code      string `json:"code"`
		Body      any    `json:"body"`
	}{request, h.handoff.station, code, body})
}
