// Package desktopoauth defines the desktop OAuth protocol boundary and durable
// anonymous registration. Neither grants identity or business permissions.
// Grant consumers must verify current identity, ownership and policy themselves.
package desktopoauth

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const Scope = "vf:mcp"
const maxInput = 16 * 1024

type ProtocolError struct {
	Code        string `json:"error"`
	Description string `json:"error_description"`
}

func (e *ProtocolError) Error() string { return e.Code }
func invalid() error                   { return &ProtocolError{"invalid_request", "request is not supported"} }
func invalidRedirect() error {
	return &ProtocolError{"invalid_redirect_uri", "redirect_uri is not supported; use 127.0.0.1 loopback"}
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var numericHost = regexp.MustCompile(`^(?:[0-9]+|0[xX][0-9a-fA-F]*)$`)
var connection = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
var unreserved = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

func printable(s string, low, high int) bool {
	if len(s) < low || len(s) > high {
		return false
	}
	for _, c := range []byte(s) {
		if c < 32 || c > 126 {
			return false
		}
	}
	return true
}
func plainURL(s string) (*url.URL, bool) {
	if !printable(s, 1, 4096) || strings.ContainsAny(s, " \\%?#") {
		return nil, false
	}
	u, e := url.Parse(s)
	return u, e == nil && u.User == nil && u.Opaque == "" && u.RawPath == "" && u.RawQuery == "" && u.Fragment == "" && !u.ForceQuery
}
func portOK(p string) bool {
	n, e := strconv.Atoi(p)
	return e == nil && n > 0 && n <= 65535 && strconv.Itoa(n) == p
}

// Surface is built exclusively from controlled deployment configuration.
// Zero values reject requests. It must never be built from Host/Forwarded headers.
type Surface struct{ origin string }

func NewSurface(origin string) (Surface, error) {
	u, ok := plainURL(origin)
	if !ok || u.Scheme != "https" || u.Path != "" || u.Host == "" {
		return Surface{}, invalid()
	}
	host := u.Hostname()
	labels := strings.Split(host, ".")
	if len(host) > 253 || numericHost.MatchString(labels[len(labels)-1]) {
		return Surface{}, invalid()
	}
	for _, label := range labels {
		if !dnsLabel.MatchString(label) {
			return Surface{}, invalid()
		}
	}
	authority := host
	if p := u.Port(); p != "" {
		if !portOK(p) || p == "443" {
			return Surface{}, invalid()
		}
		authority += ":" + p
	}
	if u.Host != authority || origin != "https://"+authority {
		return Surface{}, invalid()
	}
	return Surface{origin}, nil
}
func (s Surface) validResource(resource string) bool {
	if s.origin == "" {
		return false
	}
	u, ok := plainURL(resource)
	prefix := s.origin + "/mcp/desktop/"
	if !ok || u.Scheme != "https" || !strings.HasPrefix(resource, prefix) {
		return false
	}
	id := strings.TrimPrefix(resource, prefix)
	return id != "." && id != ".." && connection.MatchString(id)
}
func (s Surface) Issuer() string {
	if s.origin == "" {
		return ""
	}
	return s.origin + "/identity/desktop/oauth"
}
func (s Surface) AuthorizationMetadata() (map[string]any, error) {
	if s.origin == "" {
		return nil, invalid()
	}
	issuer := s.Issuer()
	return map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
		"token_endpoint": issuer + "/token", "registration_endpoint": issuer + "/register", "revocation_endpoint": issuer + "/revoke",
		"response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code"},
		"token_endpoint_auth_methods_supported": []string{"none"}, "revocation_endpoint_auth_methods_supported": []string{"none"},
		"code_challenge_methods_supported": []string{"S256"}, "scopes_supported": []string{Scope}}, nil
}
func (s Surface) ResourceMetadata(resource string) (map[string]any, error) {
	if !s.validResource(resource) {
		return nil, invalid()
	}
	return map[string]any{"resource": resource, "authorization_servers": []string{s.Issuer()},
		"bearer_methods_supported": []string{"header"}, "scopes_supported": []string{Scope}}, nil
}
func (s Surface) Challenge(resource string) (string, error) {
	if !s.validResource(resource) {
		return "", invalid()
	}
	path := strings.TrimPrefix(resource, s.origin)
	return `Bearer resource_metadata="` + s.origin + `/.well-known/oauth-protected-resource` + path + `", scope="` + Scope + `"`, nil
}

// LoopbackRedirect only admits the exact WorkBuddy native callback shape.
func LoopbackRedirect(raw string) bool {
	u, ok := plainURL(raw)
	if !ok || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Path != "/oauth/callback" || !portOK(u.Port()) {
		return false
	}
	return raw == "http://127.0.0.1:"+u.Port()+"/oauth/callback"
}

// AuthorizationRedirect permits only RFC 8252's dynamic port exception. Token
// exchange must instead compare against the FULL URI bound into the actual code.
func AuthorizationRedirect(registered, requested string) bool {
	return LoopbackRedirect(registered) && LoopbackRedirect(requested)
}

type ClientMetadata struct {
	Name          string   `json:"client_name,omitempty"`
	RedirectURIs  []string `json:"redirect_uris"`
	GrantTypes    []string `json:"grant_types"`
	ResponseTypes []string `json:"response_types"`
	AuthMethod    string   `json:"token_endpoint_auth_method"`
	Scope         string   `json:"scope,omitempty"`
}

// Registration parses untrusted public client metadata without URL fetches,
// registrations, credentials or permissions. Returned names remain unverified.
func Registration(raw []byte) (ClientMetadata, error) {
	var m ClientMetadata
	if len(raw) == 0 || len(raw) > maxInput {
		return m, invalid()
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return m, invalid()
	}
	seen := map[string]bool{}
	fields := map[string]any{"client_name": &m.Name, "redirect_uris": &m.RedirectURIs, "grant_types": &m.GrantTypes,
		"response_types": &m.ResponseTypes, "token_endpoint_auth_method": &m.AuthMethod, "scope": &m.Scope}
	for d.More() {
		t, e = d.Token()
		key, ok := t.(string)
		target, allowed := fields[key]
		if e != nil || !ok || !allowed || seen[key] {
			return ClientMetadata{}, invalid()
		}
		seen[key] = true
		var v json.RawMessage
		if d.Decode(&v) != nil || bytes.Equal(bytes.TrimSpace(v), []byte("null")) || json.Unmarshal(v, target) != nil {
			return ClientMetadata{}, invalid()
		}
	}
	if t, e = d.Token(); e != nil || t != json.Delim('}') {
		return ClientMetadata{}, invalid()
	}
	if d.Decode(new(any)) != io.EOF {
		return ClientMetadata{}, invalid()
	}
	if len(m.RedirectURIs) != 1 || !LoopbackRedirect(m.RedirectURIs[0]) {
		return ClientMetadata{}, invalidRedirect()
	}
	if !printable(m.Name, 0, 128) || m.AuthMethod != "none" || len(m.ResponseTypes) != 1 || m.ResponseTypes[0] != "code" || (m.Scope != "" && m.Scope != Scope) {
		return ClientMetadata{}, invalid()
	}
	grants := map[string]bool{}
	for _, g := range m.GrantTypes {
		if grants[g] || (g != "authorization_code" && g != "refresh_token") {
			return ClientMetadata{}, invalid()
		}
		grants[g] = true
	}
	if !grants["authorization_code"] {
		return ClientMetadata{}, invalid()
	}
	m.GrantTypes = []string{"authorization_code"}
	return m, nil
}

type AuthorizationRequest struct {
	ClientID, RedirectURI, State, Challenge, Resource, Scope string
}

// Authorization only parses and binds protocol input; it is not consent. The
// registered client ID/redirect and exact resource must come from trusted state.
func (s Surface) Authorization(query, clientID, registeredRedirect, resource string) (AuthorizationRequest, error) {
	var a AuthorizationRequest
	if len(query) == 0 || len(query) > maxInput || !s.validResource(resource) || clientID == "" {
		return a, invalid()
	}
	q, e := url.ParseQuery(query)
	if e != nil || len(q) != 8 {
		return a, invalid()
	}
	for _, k := range []string{"client_id", "redirect_uri", "response_type", "state", "code_challenge", "code_challenge_method", "resource", "scope"} {
		if len(q[k]) != 1 {
			return a, invalid()
		}
	}
	a = AuthorizationRequest{q.Get("client_id"), q.Get("redirect_uri"), q.Get("state"), q.Get("code_challenge"), q.Get("resource"), q.Get("scope")}
	if a.ClientID != clientID || !AuthorizationRedirect(registeredRedirect, a.RedirectURI) || q.Get("response_type") != "code" || !printable(a.State, 1, 1024) || q.Get("code_challenge_method") != "S256" || a.Resource != resource || a.Scope != Scope || !validChallenge(a.Challenge) {
		return AuthorizationRequest{}, invalid()
	}
	return a, nil
}
func validChallenge(challenge string) bool {
	raw, e := base64.RawURLEncoding.Strict().DecodeString(challenge)
	return e == nil && len(raw) == sha256.Size && base64.RawURLEncoding.EncodeToString(raw) == challenge
}
func VerifyPKCE(verifier, challenge string) bool {
	if !unreserved.MatchString(verifier) || !validChallenge(challenge) {
		return false
	}
	digest := sha256.Sum256([]byte(verifier))
	actual := base64.RawURLEncoding.EncodeToString(digest[:])
	return subtle.ConstantTimeCompare([]byte(actual), []byte(challenge)) == 1
}
