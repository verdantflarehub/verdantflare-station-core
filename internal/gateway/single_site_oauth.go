package gateway

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"github.com/verdantflarehub/verdantflare-station-core/internal/operations"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/serviceidentity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/strictjson"
)

type siteEnvelope struct {
	Station string          `json:"station_id"`
	Action  string          `json:"action"`
	Payload json.RawMessage `json:"payload"`
}

type siteService struct {
	ops      *operations.Service
	registry *serviceidentity.Registry
	oauth    *identity.SiteOAuth
	next     http.Handler
}

func NewSiteService(s *identity.Service, origin string, paths []string, workBuddy bool, next http.Handler) (*siteService, error) {
	return newSiteService(s, origin, paths, workBuddy, false, false, next)
}
func newSiteService(s *identity.Service, origin string, paths []string, workBuddy, antigravity, localhost bool, next http.Handler) (*siteService, error) {
	if s == nil || next == nil {
		return nil, identity.Invalid
	}
	reg, err := serviceidentity.New(s.Pool, s.StationID, "core")
	if err != nil {
		return nil, err
	}
	o, err := s.NewSiteOAuthWithLoopback(origin, paths, workBuddy, antigravity, localhost)
	if err != nil {
		return nil, err
	}
	return &siteService{registry: reg, oauth: o, next: next}, nil
}

func (s *siteService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, serviceidentity.SiteOAuthRoot) {
		s.next.ServeHTTP(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	peer, err := s.registry.Authenticate(ctx, r)
	if err != nil {
		if errors.Is(err, serviceidentity.ErrUnavailable) {
			w.WriteHeader(503)
		} else {
			w.WriteHeader(401)
		}
		return
	}
	if err = s.registry.Limit(ctx, peer, ""); err != nil {
		if errors.Is(err, serviceidentity.ErrRateLimited) {
			w.WriteHeader(429)
		} else {
			w.WriteHeader(503)
		}
		return
	}
	if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("X-Site-OAuth-Signature")) != 1 {
		w.WriteHeader(400)
		return
	}
	raw, err := strictjson.ReadValue(r.Body, 64<<10)
	if err != nil {
		w.WriteHeader(400)
		return
	}
	expected := serviceidentity.SiteOAuthSignature(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), r.URL.Path, raw)
	if !hmac.Equal([]byte(expected), []byte(r.Header.Get("X-Site-OAuth-Signature"))) {
		w.WriteHeader(401)
		return
	}
	var in siteEnvelope
	if strictjson.Decode(bytes.NewReader(raw), 64<<10, &in) != nil || in.Station != s.registry.StationID() || serviceidentity.SiteOAuthRoot+in.Action != r.URL.Path {
		w.WriteHeader(400)
		return
	}
	body, err := s.handle(ctx, in)
	if err != nil {
		var fault identity.Fault
		switch {
		case errors.Is(err, identity.OAuthRateLimited):
			w.WriteHeader(429)
			return
		case errors.Is(err, identity.ErrCredentialLimit):
			body = map[string]string{"error": "connection_limit"}
		case errors.As(err, &fault):
			body = map[string]string{"error": string(fault)}
		default:
			w.WriteHeader(503)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}

func (s *siteService) handle(ctx context.Context, in siteEnvelope) (any, error) {
	read := func(v any) bool { return strictjson.Decode(bytes.NewReader(in.Payload), 64<<10, v) == nil }
	switch in.Action {
	case "capabilities":
		if !read(&struct{}{}) {
			return nil, identity.Invalid
		}
		return s.oauth.Capabilities(), nil
	case "register":
		var d struct {
			Source   string `json:"source"`
			Metadata string `json:"metadata"`
		}
		if !read(&d) {
			return nil, identity.Invalid
		}
		return s.oauth.Register(ctx, d.Source, []byte(d.Metadata))
	case "requests", "token", "revoke":
		var d struct {
			Form string `json:"form"`
		}
		if !read(&d) || len(d.Form) > 16<<10 {
			return nil, identity.Invalid
		}
		q, err := url.ParseQuery(d.Form)
		if err != nil {
			return nil, identity.Invalid
		}
		if in.Action == "requests" {
			return s.oauth.BeginConsent(ctx, q)
		}
		if in.Action == "token" {
			return s.oauth.Exchange(ctx, q)
		}
		for k, v := range q {
			if len(v) != 1 || (k != "client_id" && k != "token" && k != "token_type_hint") {
				return nil, identity.Invalid
			}
		}
		if q.Get("client_id") == "" || q.Get("token") == "" {
			return nil, identity.Invalid
		}
		return struct{}{}, s.oauth.Revoke(ctx, q.Get("client_id"), q.Get("token"))
	case "confirmation":
		var d struct {
			Request identity.SiteRequest `json:"request"`
			Session string               `json:"session"`
		}
		if !read(&d) {
			return nil, identity.Invalid
		}
		return s.oauth.Confirm(ctx, d.Request, d.Session)
	case "decision":
		var d struct {
			Request  identity.SiteRequest `json:"request"`
			Session  string               `json:"session"`
			Proof    string               `json:"proof"`
			Decision string               `json:"decision"`
		}
		if !read(&d) {
			return nil, identity.Invalid
		}
		loc, err := s.oauth.Decide(ctx, d.Request, d.Session, d.Proof, d.Decision)
		return map[string]string{"location": loc}, err
	case "database-repair":
		var d struct {
			Token    string `json:"token"`
			Resource string `json:"resource"`
			AppID    string `json:"appId"`
		}
		if !read(&d) || d.AppID == "" || s.ops == nil {
			return nil, identity.Invalid
		}
		actor, err := s.oauth.Introspect(ctx, d.Token, d.Resource)
		if err != nil {
			return nil, err
		}
		if err = s.ops.RepairDatabase(ctx, identity.IdentityContext{UserID: actor.UserID, OrganizationID: actor.OrganizationID}, d.AppID); err != nil {
			return map[string]string{"status": "failed", "message": operations.DatabaseFailure(err)}, nil
		}
		return map[string]string{"appId": d.AppID, "status": "verified"}, nil
	case "introspect":
		var d struct {
			Token    string `json:"token"`
			Resource string `json:"resource"`
		}
		if !read(&d) {
			return nil, identity.Invalid
		}
		return s.oauth.Introspect(ctx, d.Token, d.Resource)
	case "grants":
		var d struct {
			Session string `json:"session"`
			Cursor  string `json:"cursor"`
		}
		if !read(&d) {
			return nil, identity.Invalid
		}
		return s.oauth.Grants(ctx, d.Session, d.Cursor)
	case "disconnect":
		var d struct {
			Session   string `json:"session"`
			ID        string `json:"grant_id"`
			Operation string `json:"operation_id"`
			Revision  int64  `json:"revision"`
		}
		if !read(&d) {
			return nil, identity.Invalid
		}
		return s.oauth.Disconnect(ctx, d.Session, d.ID, d.Operation, d.Revision)
	case "used":
		var d struct {
			ID       string `json:"grant_id"`
			Resource string `json:"resource"`
		}
		if !read(&d) {
			return nil, identity.Invalid
		}
		return struct{}{}, s.oauth.RecordCall(ctx, d.ID, d.Resource)
	}
	return nil, identity.Invalid
}
