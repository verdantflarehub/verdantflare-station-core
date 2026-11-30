package desktopoauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/verdantflarehub/verdantflare-station-core/internal/serviceidentity"
)

const verificationContextRoute = "/internal/identity/desktop-verifications/context/v1"

type verificationContextInput struct {
	BrowserSecret string `json:"browser_secret"`
	ConnectionID  string `json:"connection_id"`
}
type VerificationContextHTTPHandler struct {
	registry *serviceidentity.Registry
	grants   *GrantService
}

func NewVerificationContextHTTPHandler(registry *serviceidentity.Registry, grants *GrantService) (*VerificationContextHTTPHandler, error) {
	if registry == nil || grants == nil || registry.Receiver() != "core" || registry.StationID() != grants.station {
		return nil, serviceidentity.ErrInvalid
	}
	return &VerificationContextHTTPHandler{registry, grants}, nil
}

func (h *VerificationContextHTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path != verificationContextRoute || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		w.WriteHeader(404)
		return
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(405)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(deadline)
	_ = controller.SetWriteDeadline(deadline)
	peer, e := h.registry.Authenticate(ctx, r)
	if e != nil {
		status := 401
		if errors.Is(e, serviceidentity.ErrUnavailable) {
			status = 503
		}
		http.Error(w, "Service authentication failed", status)
		return
	}
	if e = h.registry.Limit(ctx, peer, ""); e != nil {
		status := 503
		if errors.Is(e, serviceidentity.ErrRateLimited) {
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
	in, e := browserServiceDecode[verificationContextInput](r, h.grants.station)
	if e != nil || !validBrowserSecret(in.Input.BrowserSecret) || !connectionIDValid(in.Input.ConnectionID) {
		http.Error(w, "Invalid request", 400)
		return
	}
	out, e := h.grants.VerificationContext(ctx, in.Input.BrowserSecret, in.Input.ConnectionID)
	code := "ok"
	var body any = out
	if e != nil {
		code, body = "unavailable", struct{}{}
		if errors.Is(e, ErrGrantDenied) || errors.Is(e, ErrConnectionDenied) {
			code = "denied"
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		RequestID string `json:"request_id"`
		StationID string `json:"station_id"`
		Code      string `json:"code"`
		Body      any    `json:"body"`
	}{in.RequestID, h.grants.station, code, body})
}
