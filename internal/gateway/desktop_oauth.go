package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/desktopoauth"
	"github.com/verdantflarehub/verdantflare-station-core/internal/serviceidentity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/strictjson"
)

const desktopRegisterPath = "/internal/identity/desktop-oauth/v1/register"

// DesktopOAuthHandler belongs exclusively to the internal TLS listener. It is
// deliberately separate from Server's existing administrator HTTP listener.
// The registry proves the service peer, never the browser or business user.
type DesktopOAuthHandler struct {
	registry     *serviceidentity.Registry
	registration *desktopoauth.RegistrationService
	stationID    string
}

func NewDesktopOAuthHandler(registry *serviceidentity.Registry, registration *desktopoauth.RegistrationService) (*DesktopOAuthHandler, error) {
	if registry == nil || registration == nil || registry.Receiver() != "core" || registry.StationID() != registration.StationID() {
		return nil, serviceidentity.ErrInvalid
	}
	return &DesktopOAuthHandler{registry: registry, registration: registration, stationID: registry.StationID()}, nil
}

type oauthProxyResponse struct {
	Status      int     `json:"status"`
	Body        any     `json:"body"`
	RedirectURI *string `json:"redirect_uri"`
}

func oauthProxyFailure(w http.ResponseWriter, status int, code string) {
	reply(w, http.StatusOK, oauthProxyResponse{Status: status, Body: desktopoauth.ProtocolError{Code: code, Description: "request could not be completed"}})
}

func (s *DesktopOAuthHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Unknown and not-yet-implemented internal operations are never routed to
	// an administrator middleware or a synthetic successful OAuth response.
	if r.URL.Path != desktopRegisterPath {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.registry == nil || s.registration == nil {
		http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	peer, err := s.registry.Authenticate(ctx, r)
	if err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, serviceidentity.ErrUnavailable) {
			status = http.StatusServiceUnavailable
		}
		http.Error(w, "Service authentication failed", status)
		return
	}
	if err = s.registry.Limit(ctx, peer, ""); err != nil {
		status := http.StatusServiceUnavailable
		if errors.Is(err, serviceidentity.ErrRateLimited) {
			status = http.StatusTooManyRequests
			w.Header().Set("Retry-After", "1")
		}
		http.Error(w, "Service request refused", status)
		return
	}
	if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" ||
		len(r.Header.Values("Content-Encoding")) != 0 {
		oauthProxyFailure(w, http.StatusBadRequest, "invalid_request")
		return
	}
	var request struct {
		RequestID     string          `json:"request_id"`
		StationID     string          `json:"station_id"`
		Metadata      json.RawMessage `json:"metadata"`
		SourceRateKey string          `json:"source_rate_key"`
	}
	if err = strictjson.Decode(r.Body, 16<<10, &request); err != nil {
		oauthProxyFailure(w, http.StatusBadRequest, "invalid_request")
		return
	}
	id, parseErr := uuid.Parse(request.RequestID)
	if parseErr != nil || id.Version() != 7 || id.String() != request.RequestID || request.StationID != s.stationID {
		oauthProxyFailure(w, http.StatusBadRequest, "invalid_request")
		return
	}
	result, err := s.registration.Register(ctx, request.SourceRateKey, request.Metadata)
	if err != nil {
		var protocol *desktopoauth.ProtocolError
		if errors.As(err, &protocol) {
			reply(w, http.StatusOK, oauthProxyResponse{Status: http.StatusBadRequest, Body: protocol})
			return
		}
		if errors.Is(err, desktopoauth.ErrRateLimited) {
			oauthProxyFailure(w, http.StatusTooManyRequests, "temporarily_unavailable")
			return
		}
		oauthProxyFailure(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	reply(w, http.StatusOK, oauthProxyResponse{Status: http.StatusCreated, Body: result})
}
