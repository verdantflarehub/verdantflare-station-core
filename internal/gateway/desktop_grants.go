package gateway

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/desktopoauth"
	"github.com/verdantflarehub/verdantflare-station-core/internal/serviceidentity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/strictjson"
)

const desktopGrantPrefix = "/internal/identity/desktop-oauth/v1/"
const desktopIntrospectPath = "/internal/identity/desktop-credentials/introspect/v1"

// DesktopGrantHandler is an internal TLS consumer, not a public OAuth server.
// Its service must have real controlled browser/connection dependencies before
// wiring a public proxy. Constructing it never starts listeners or grants ACLs.
type DesktopGrantHandler struct {
	registry *serviceidentity.Registry
	service  *desktopoauth.GrantService
}

func NewDesktopGrantHandler(registry *serviceidentity.Registry, service *desktopoauth.GrantService) (*DesktopGrantHandler, error) {
	if registry == nil || service == nil || registry.Receiver() != "core" || registry.StationID() != service.StationID() {
		return nil, serviceidentity.ErrInvalid
	}
	return &DesktopGrantHandler{registry, service}, nil
}
func desktopRequestID(v string) bool {
	id, e := uuid.Parse(v)
	return e == nil && id.Version() == 7 && id.String() == v
}
func (h *DesktopGrantHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == desktopLocatePath || r.URL.Path == contentCredentialResolvePath {
		h.locate(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	operation := strings.TrimPrefix(r.URL.Path, desktopGrantPrefix)
	if r.URL.Path != desktopIntrospectPath && (r.URL.Path != desktopGrantPrefix+operation || (operation != "authorize" && operation != "decision" && operation != "token" && operation != "revoke")) {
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
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(deadline)
	_ = controller.SetWriteDeadline(deadline)
	peer, err := h.registry.Authenticate(ctx, r)
	if err != nil {
		status := 401
		if errors.Is(err, serviceidentity.ErrUnavailable) {
			status = 503
		}
		http.Error(w, "Service authentication failed", status)
		return
	}
	// Grant operations consume the service budget before reading the body.
	// Introspection consumes service/object budgets atomically after a bounded
	// read; it cannot trust an object identifier before authenticating the peer.
	if r.URL.Path != desktopIntrospectPath {
		if err = h.registry.Limit(ctx, peer, ""); err != nil {
			desktopServiceFailure(w, err)
			return
		}
	}
	if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 {
		if r.URL.Path == desktopIntrospectPath {
			if err = h.registry.Limit(ctx, peer, ""); err != nil {
				desktopServiceFailure(w, err)
				return
			}
		}
		h.fail(w, r, 400, "invalid_request")
		return
	}
	if r.URL.Path == desktopIntrospectPath {
		var in desktopoauth.CredentialIntrospection
		invalid := strictjson.Decode(r.Body, 16<<10, &in) != nil
		object := ""
		if !invalid && desktopRequestID(in.ConnectionID) {
			object = in.ConnectionID
		}
		if err = h.registry.Limit(ctx, peer, object); err != nil {
			desktopServiceFailure(w, err)
			return
		}
		if invalid {
			http.Error(w, "Invalid request", 400)
			return
		}
		out, e := h.service.Introspect(ctx, in)
		if e != nil {
			status := 503
			var p *desktopoauth.ProtocolError
			if errors.As(e, &p) {
				status = 400
			}
			if errors.Is(e, desktopoauth.ErrGrantDenied) || errors.Is(e, desktopoauth.ErrConnectionDenied) {
				status = 401
			}
			http.Error(w, "Credential not accepted", status)
			return
		}
		reply(w, 200, out)
		return
	}
	switch operation {
	case "authorize":
		var in struct {
			RequestID  string `json:"request_id"`
			StationID  string `json:"station_id"`
			Query      string `json:"query"`
			BrowserRef string `json:"browser_session_ref"`
			Source     string `json:"source_rate_key"`
		}
		if strictjson.Decode(r.Body, 16<<10, &in) != nil || !desktopRequestID(in.RequestID) || in.StationID != h.service.StationID() {
			h.fail(w, r, 400, "invalid_request")
			return
		}
		out, e := h.service.Authorize(ctx, in.RequestID, in.Query, in.BrowserRef, in.Source)
		if e != nil {
			h.domainFailure(w, e, operation)
			return
		}
		reply(w, 200, oauthProxyResponse{Status: 200, Body: out})
	case "decision":
		var in struct {
			RequestID       string `json:"request_id"`
			AuthorizationID string `json:"authorization_request_id"`
			BrowserRef      string `json:"browser_session_ref"`
			Decision        string `json:"decision"`
			CSRF            string `json:"csrf_proof"`
			Source          string `json:"source_rate_key"`
		}
		if strictjson.Decode(r.Body, 16<<10, &in) != nil || !desktopRequestID(in.RequestID) {
			h.fail(w, r, 400, "invalid_request")
			return
		}
		redirect, e := h.service.Decide(ctx, in.AuthorizationID, in.BrowserRef, in.Decision, in.CSRF, in.Source)
		if e != nil {
			h.domainFailure(w, e, operation)
			return
		}
		reply(w, 200, oauthProxyResponse{Status: 302, RedirectURI: &redirect})
	case "token", "revoke":
		var in struct {
			RequestID string            `json:"request_id"`
			StationID string            `json:"station_id"`
			Form      map[string]string `json:"form"`
			Source    string            `json:"source_rate_key"`
		}
		if strictjson.Decode(r.Body, 16<<10, &in) != nil || !desktopRequestID(in.RequestID) || in.StationID != h.service.StationID() {
			h.fail(w, r, 400, "invalid_request")
			return
		}
		form := url.Values{}
		for key, value := range in.Form {
			form.Set(key, value)
		}
		if operation == "token" {
			out, e := h.service.TokenForm(ctx, in.Source, "application/x-www-form-urlencoded", []byte(form.Encode()))
			if e != nil {
				h.domainFailure(w, e, operation)
				return
			}
			reply(w, 200, oauthProxyResponse{Status: 200, Body: out})
			return
		}
		if e := h.service.RevocationForm(ctx, in.Source, "application/x-www-form-urlencoded", []byte(form.Encode())); e != nil {
			h.domainFailure(w, e, operation)
			return
		}
		reply(w, 200, oauthProxyResponse{Status: 200, Body: struct{}{}})
	}
}
func desktopServiceFailure(w http.ResponseWriter, err error) {
	status := 503
	if errors.Is(err, serviceidentity.ErrRateLimited) {
		status = 429
		w.Header().Set("Retry-After", "1")
	}
	http.Error(w, "Service request refused", status)
}
func (h *DesktopGrantHandler) fail(w http.ResponseWriter, r *http.Request, status int, code string) {
	if r.URL.Path == desktopIntrospectPath {
		http.Error(w, "Invalid request", status)
		return
	}
	oauthProxyFailure(w, status, code)
}
func (h *DesktopGrantHandler) domainFailure(w http.ResponseWriter, err error, operation string) {
	var p *desktopoauth.ProtocolError
	if errors.As(err, &p) {
		reply(w, 200, oauthProxyResponse{Status: 400, Body: p})
		return
	}
	if errors.Is(err, desktopoauth.ErrRateLimited) {
		oauthProxyFailure(w, 429, "temporarily_unavailable")
		return
	}
	if errors.Is(err, desktopoauth.ErrGrantDenied) || errors.Is(err, desktopoauth.ErrConnectionDenied) {
		if operation == "token" {
			oauthProxyFailure(w, 400, "invalid_grant")
			return
		}
		oauthProxyFailure(w, 403, "access_denied")
		return
	}
	oauthProxyFailure(w, 503, "temporarily_unavailable")
}
