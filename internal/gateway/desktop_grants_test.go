package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/verdantflarehub/verdantflare-station-core/internal/desktopoauth"
	"github.com/verdantflarehub/verdantflare-station-core/internal/serviceidentity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
)

type internalGrantBrowserFixture struct{ identity desktopoauth.GrantIdentity }

func (b internalGrantBrowserFixture) ResolveBrowser(_ context.Context, secret string) (desktopoauth.GrantIdentity, error) {
	if secret != "browser-secret-fixture" {
		return desktopoauth.GrantIdentity{}, desktopoauth.ErrGrantDenied
	}
	return b.identity, nil
}
func (b internalGrantBrowserFixture) RecheckBrowser(_ context.Context, id string) (desktopoauth.GrantIdentity, error) {
	if id != b.identity.SessionID {
		return desktopoauth.GrantIdentity{}, desktopoauth.ErrGrantDenied
	}
	return b.identity, nil
}

type internalGrantConnectionFixture struct {
	connection desktopoauth.ConnectionContext
}

func (c internalGrantConnectionFixture) Current(_ context.Context, id string) (desktopoauth.ConnectionContext, error) {
	if id != c.connection.ConnectionID {
		return desktopoauth.ConnectionContext{}, desktopoauth.ErrConnectionDenied
	}
	return c.connection, nil
}

type internalGrantFixture struct {
	pool                                                           *pgxpool.Pool
	registry                                                       *serviceidentity.Registry
	handler                                                        http.Handler
	station, secret, query, client, verifier, resource, connection string
}

func grantFixtureID() string { return uuid.Must(uuid.NewV7()).String() }
func newInternalGrantFixture(t *testing.T) internalGrantFixture {
	t.Helper()
	ctx := t.Context()
	pool := testdb.New(t)
	station := grantFixtureID()
	if e := migrations.Apply(ctx, pool, station); e != nil {
		t.Fatal(e)
	}
	user, org, mapping := grantFixtureID(), grantFixtureID(), grantFixtureID()
	for _, entry := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO station.users(user_id,username,password_hash,identity_kind,provider_ref,provider_subject_ref) VALUES($1,'gateway-member-fixture',NULL,'federated','fixture-provider','fixture-subject')`, []any{user}},
		{`INSERT INTO station.organizations(organization_id,name) VALUES($1,'gateway-org-fixture')`, []any{org}},
		{`INSERT INTO station.memberships(user_id,organization_id,role) VALUES($1,$2,'member')`, []any{user, org}},
		{`INSERT INTO station.external_identity_mappings(mapping_id,station_id,provider_ref,external_subject_ref,external_organization_ref,directory_revision,local_user_id,local_organization_id) VALUES($1,$2,'fixture-provider','fixture-subject','fixture-org','1',$3,$4)`, []any{mapping, station, user, org}},
	} {
		if _, e := pool.Exec(ctx, entry.sql, entry.args...); e != nil {
			t.Fatal(e)
		}
	}
	registration, e := desktopoauth.NewRegistrationService(pool, station)
	if e != nil {
		t.Fatal(e)
	}
	client, e := registration.Register(ctx, strings.Repeat("f", 64), []byte(`{"client_name":"unverified native fixture","redirect_uris":["http://127.0.0.1:49152/oauth/callback"],"grant_types":["authorization_code"],"response_types":["code"],"token_endpoint_auth_method":"none"}`))
	if e != nil {
		t.Fatal(e)
	}
	connection := grantFixtureID()
	resource := "https://studio.example.invalid/mcp/desktop/" + connection
	surface, _ := desktopoauth.NewSurface("https://studio.example.invalid")
	browser := internalGrantBrowserFixture{desktopoauth.GrantIdentity{SessionID: grantFixtureID(), StationID: station, OrganizationID: org, SubjectID: user, MappingID: mapping, MappingEpoch: 1, Kind: "business_browser", ExpiresAt: time.Now().Add(time.Hour).UTC(), SubjectLabel: "member fixture", OrganizationLabel: "organization fixture"}}
	authority := internalGrantConnectionFixture{desktopoauth.ConnectionContext{ConnectionID: connection, StationID: station, OrganizationID: org, OwnerUserID: user, DeviceID: "native-fixture", HostProductID: "workbuddy", ScopeID: "workbuddy-b01-v1", Status: "active", Revision: 1, AuthorizationEpoch: 1, Resource: resource}}
	service, e := desktopoauth.NewGrantService(pool, station, surface, browser, authority)
	if e != nil {
		t.Fatal(e)
	}
	registry, e := serviceidentity.New(pool, station, "core")
	if e != nil {
		t.Fatal(e)
	}
	revocation, e := desktopoauth.NewRevocationService(pool, station)
	if e != nil {
		t.Fatal(e)
	}
	handler, e := NewDesktopIdentityHandler(registry, registration, revocation, service)
	if e != nil {
		t.Fatal(e)
	}
	secret := serviceidentity.SecretPrefix + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("g", 32)))
	digest, _ := serviceidentity.DigestSecret(secret)
	paths := []string{desktopGrantPrefix + "authorize", desktopGrantPrefix + "decision", desktopGrantPrefix + "token", desktopGrantPrefix + "revoke", desktopIntrospectPath, desktopLocatePath, contentCredentialResolvePath}
	routes := []serviceidentity.Route{}
	for _, path := range paths {
		routes = append(routes, serviceidentity.Route{Method: "POST", Path: path})
	}
	if e = registry.Enroll(ctx, serviceidentity.Enrollment{KeyID: "studio-grant-fixture", Digest: digest, NotBefore: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), Routes: routes}); e != nil {
		t.Fatal(e)
	}
	verifier := strings.Repeat("v", 43)
	challenge := sha256.Sum256([]byte(verifier))
	query := url.Values{"client_id": {client.ClientID}, "redirect_uri": {"http://127.0.0.1:49153/oauth/callback"}, "response_type": {"code"}, "state": {"state-fixture"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"}, "resource": {resource}, "scope": {"vf:mcp"}}.Encode()
	return internalGrantFixture{pool, registry, handler, station, secret, query, client.ClientID, verifier, resource, connection}
}

// A real TLS service client plus PostgreSQL exercises the actual HTTP/domain
// chain. Browser, provider and Studio connection authorities remain fixtures.
func TestInternalGrantTLSAuthorizationTokenIntrospectionAndRevoke(t *testing.T) {
	f := newInternalGrantFixture(t)
	ctx := t.Context()
	server := httptest.NewUnstartedServer(f.handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	transport, e := serviceidentity.NewClient(server.URL, "core", roots, func() (string, string, error) { return "studio-grant-fixture", f.secret, nil })
	if e != nil {
		t.Fatal(e)
	}
	defer transport.CloseIdleConnections()
	call := func(op string, in any, status int) oauthProxyTestEnvelope {
		t.Helper()
		raw, err := transport.Call(ctx, desktopGrantPrefix+op, in)
		if err != nil {
			t.Fatal("service call failed", err)
		}
		var out oauthProxyTestEnvelope
		if json.Unmarshal(raw, &out) != nil || out.Status != status {
			t.Fatal("unexpected protocol envelope", op, out.Status)
		}
		return out
	}
	authorize := call("authorize", map[string]any{"request_id": grantFixtureID(), "station_id": f.station, "query": f.query, "browser_session_ref": "browser-secret-fixture", "source_rate_key": strings.Repeat("b", 64)}, 200)
	var confirmation desktopoauth.ConfirmationModel
	if json.Unmarshal(authorize.Body, &confirmation) != nil || confirmation.CSRFProof == "" || authorize.Redirect != nil {
		t.Fatal("invalid confirmation")
	}
	decision := map[string]any{"request_id": grantFixtureID(), "authorization_request_id": confirmation.RequestID, "browser_session_ref": "browser-secret-fixture", "decision": "allow", "csrf_proof": confirmation.CSRFProof, "source_rate_key": strings.Repeat("c", 64)}
	redirect := call("decision", decision, 302)
	if redirect.Redirect == nil || string(redirect.Body) != "null" {
		t.Fatal("invalid decision redirect")
	}
	u, e := url.Parse(*redirect.Redirect)
	if e != nil || u.Host != "127.0.0.1:49153" || u.Query().Get("state") != "state-fixture" {
		t.Fatal("invalid native callback")
	}
	call("decision", decision, 403)
	form := map[string]string{"grant_type": "authorization_code", "client_id": f.client, "code": u.Query().Get("code"), "redirect_uri": "http://127.0.0.1:49153/oauth/callback", "code_verifier": f.verifier, "resource": f.resource}
	payload := map[string]any{"request_id": grantFixtureID(), "station_id": f.station, "form": form, "source_rate_key": strings.Repeat("d", 64)}
	tokenReply := call("token", payload, 200)
	var token desktopoauth.GrantToken
	if json.Unmarshal(tokenReply.Body, &token) != nil || token.AccessToken == "" || tokenReply.Redirect != nil {
		t.Fatal("invalid token")
	}
	call("token", payload, 400)
	in := desktopoauth.CredentialIntrospection{Token: token.AccessToken, StationID: f.station, ConnectionID: f.connection, Resource: f.resource, ScopeID: "workbuddy-b01-v1"}
	raw, e := transport.Call(ctx, desktopIntrospectPath, in)
	if e != nil {
		t.Fatal("introspection rejected", e)
	}
	var principal desktopoauth.CredentialPrincipal
	if json.Unmarshal(raw, &principal) != nil || principal.Kind != "business_mcp" || principal.ConnectionID != f.connection || strings.Contains(string(raw), token.AccessToken) {
		t.Fatal("invalid principal")
	}
	location := desktopoauth.CredentialLocation{Token: token.AccessToken, StationID: f.station}
	for range 2 {
		raw, e = transport.Call(ctx, desktopLocatePath, location)
		var located desktopoauth.CredentialPrincipal
		if e != nil || json.Unmarshal(raw, &located) != nil || located.CredentialID != principal.CredentialID || located.ConnectionID != f.connection || strings.Contains(string(raw), token.AccessToken) {
			t.Fatal("live locator failed or disclosed secret", e)
		}
		raw, e = transport.Call(ctx, contentCredentialResolvePath, location)
		var resolved desktopoauth.ContentCredentialResolution
		var fields map[string]json.RawMessage
		if e != nil || json.Unmarshal(raw, &resolved) != nil || json.Unmarshal(raw, &fields) != nil || len(fields) != 2 || resolved.Kind != "business_mcp" || resolved.StationID != f.station || strings.Contains(string(raw), token.AccessToken) {
			t.Fatal("live content type failed or disclosed identity", e)
		}
	}
	call("revoke", map[string]any{"request_id": grantFixtureID(), "station_id": f.station, "form": map[string]string{"client_id": f.client, "token": token.AccessToken}, "source_rate_key": strings.Repeat("e", 64)}, 200)
	if _, e = transport.Call(ctx, desktopIntrospectPath, in); !errors.Is(e, serviceidentity.ErrDenied) {
		t.Fatal("revoked token accepted", e)
	}
	if _, e = transport.Call(ctx, desktopLocatePath, location); !errors.Is(e, serviceidentity.ErrDenied) {
		t.Fatal("locator cached revoked token", e)
	}
	if _, e = transport.Call(ctx, contentCredentialResolvePath, location); !errors.Is(e, serviceidentity.ErrDenied) {
		t.Fatal("type resolver cached revoked token", e)
	}
	if e = f.registry.Revoke(ctx, "studio-grant-fixture"); e != nil {
		t.Fatal(e)
	}
	if _, e = transport.Call(ctx, desktopIntrospectPath, in); !errors.Is(e, serviceidentity.ErrDenied) {
		t.Fatal("revoked service accepted", e)
	}
}

type oauthProxyTestEnvelope struct {
	Status   int             `json:"status"`
	Body     json.RawMessage `json:"body"`
	Redirect *string         `json:"redirect_uri"`
}

func TestInternalGrantRejectsUnauthenticatedAndMalformedRequests(t *testing.T) {
	f := newInternalGrantFixture(t)
	request := func(path, body string) (*http.Request, *trackedOAuthBody) {
		tracked := &trackedOAuthBody{Reader: strings.NewReader(body)}
		r := httptest.NewRequest("POST", "https://core.example.invalid"+path, tracked)
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+f.secret)
		r.Header.Set("X-Service-Key-Id", "studio-grant-fixture")
		return r, tracked
	}
	for _, path := range []string{desktopGrantPrefix + "authorize", desktopGrantPrefix + "decision", desktopGrantPrefix + "token", desktopGrantPrefix + "revoke", desktopIntrospectPath, desktopLocatePath} {
		for _, mutate := range []func(*http.Request){
			func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("x", 43)) },
			func(r *http.Request) { r.Header.Add("Authorization", r.Header.Get("Authorization")) },
			func(r *http.Request) { r.TLS = nil; r.Header.Set("X-Forwarded-Proto", "https") },
			func(r *http.Request) { r.Header.Set("Cookie", "admin=fixture") },
			func(r *http.Request) { r.URL.RawQuery = "token=fixture" },
			func(r *http.Request) { r.URL.RawPath = strings.Replace(r.URL.Path, "identity", "%69dentity", 1) },
		} {
			r, tracked := request(path, `{"secret":"do-not-read"}`)
			mutate(r)
			w := httptest.NewRecorder()
			f.handler.ServeHTTP(w, r)
			if w.Code != 401 || tracked.reads != 0 || strings.Contains(w.Body.String(), f.secret) {
				t.Fatal("authentication did not precede body", path, w.Code, tracked.reads)
			}
		}
	}
	for _, body := range []string{`null`, `{"request_id":null}`, `{"request_id":"` + grantFixtureID() + `","request_id":"` + grantFixtureID() + `"}`, `{"user_id":"spoof"}`, strings.Repeat("x", 17<<10)} {
		r, _ := request(desktopGrantPrefix+"authorize", body)
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, r)
		var out oauthProxyTestEnvelope
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Status != 400 || out.Redirect != nil {
			t.Fatal("malformed grant accepted", w.Code, out.Status)
		}
	}
	for _, path := range []string{desktopGrantPrefix + "token/", desktopGrantPrefix + "refresh", desktopIntrospectPath + "/"} {
		r, _ := request(path, `{}`)
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, r)
		if w.Code != 404 {
			t.Fatal("unexpected alias", w.Code)
		}
	}
	if _, e := f.pool.Exec(t.Context(), `UPDATE station.identity_service_rate_buckets SET available=0,updated_at=clock_timestamp()+interval '1 hour'`); e != nil {
		t.Fatal(e)
	}
	r, _ := request(desktopGrantPrefix+"authorize", `{}`)
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	if w.Code != 429 || w.Header().Get("Retry-After") != "1" {
		t.Fatal("shared service limit bypass", w.Code)
	}
}
