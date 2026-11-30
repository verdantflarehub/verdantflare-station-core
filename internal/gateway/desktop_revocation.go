package gateway

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/desktopoauth"
	"github.com/verdantflarehub/verdantflare-station-core/internal/serviceidentity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/strictjson"
)

const desktopRevokeConnectionPath = "/internal/identity/desktop-credentials/revoke-connection/v1"

type DesktopRevocationHandler struct {
	registry *serviceidentity.Registry
	service  *desktopoauth.RevocationService
}

func NewDesktopRevocationHandler(registry *serviceidentity.Registry, service *desktopoauth.RevocationService) (*DesktopRevocationHandler, error) {
	if registry == nil || service == nil || registry.Receiver() != "core" || registry.StationID() != service.StationID() {
		return nil, serviceidentity.ErrInvalid
	}
	return &DesktopRevocationHandler{registry, service}, nil
}

// NewDesktopIdentityHandler selects exact paths without ServeMux redirects or
// canonicalization. It is mounted only on the explicitly configured TLS server.
func NewDesktopIdentityHandler(registry *serviceidentity.Registry, registration *desktopoauth.RegistrationService, revocation *desktopoauth.RevocationService, grants ...*desktopoauth.GrantService) (http.Handler, error) {
	if len(grants) > 1 {
		return nil, serviceidentity.ErrInvalid
	}
	oauth, err := NewDesktopOAuthHandler(registry, registration)
	if err != nil {
		return nil, err
	}
	revoke, err := NewDesktopRevocationHandler(registry, revocation)
	if err != nil {
		return nil, err
	}
	var grant *DesktopGrantHandler
	if len(grants) == 1 {
		grant, err = NewDesktopGrantHandler(registry, grants[0])
		if err != nil {
			return nil, err
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == desktopRevokeConnectionPath {
			revoke.ServeHTTP(w, r)
			return
		}
		if grant != nil && (r.URL.Path == contentCredentialResolvePath || r.URL.Path == desktopLocatePath || r.URL.Path == desktopIntrospectPath || r.URL.Path == desktopGrantPrefix+"authorize" || r.URL.Path == desktopGrantPrefix+"decision" || r.URL.Path == desktopGrantPrefix+"token" || r.URL.Path == desktopGrantPrefix+"revoke") {
			grant.ServeHTTP(w, r)
			return
		}
		oauth.ServeHTTP(w, r)
	}), nil
}

func (h *DesktopRevocationHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path != desktopRevokeConnectionPath {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "Method not allowed", 405)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	peer, err := h.registry.Authenticate(ctx, r)
	if err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, serviceidentity.ErrUnavailable) {
			status = http.StatusServiceUnavailable
		}
		http.Error(w, "Service authentication failed", status)
		return
	}
	var in desktopoauth.ConnectionRevocationRequest
	invalid := len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Encoding")) != 0
	if !invalid {
		invalid = strictjson.Decode(r.Body, 16<<10, &in) != nil
	}
	object := ""
	id, parseErr := uuid.Parse(in.ConnectionID)
	if !invalid && parseErr == nil && id.Version() == 7 && id.String() == in.ConnectionID {
		object = in.ConnectionID
	}
	if err = h.registry.Limit(ctx, peer, object); err != nil {
		status := http.StatusServiceUnavailable
		if errors.Is(err, serviceidentity.ErrRateLimited) {
			status = http.StatusTooManyRequests
			w.Header().Set("Retry-After", "1")
		}
		http.Error(w, "Service request refused", status)
		return
	}
	if invalid {
		http.Error(w, "Invalid request", 400)
		return
	}
	out, err := h.service.RevokeConnection(ctx, peer.KeyID(), in)
	if err != nil {
		status := http.StatusServiceUnavailable
		var protocol *desktopoauth.ProtocolError
		if errors.As(err, &protocol) {
			status = http.StatusBadRequest
		}
		if errors.Is(err, desktopoauth.ErrRevocationConflict) {
			status = http.StatusConflict
		}
		http.Error(w, "Revocation request refused", status)
		return
	}
	reply(w, http.StatusOK, out)
}
