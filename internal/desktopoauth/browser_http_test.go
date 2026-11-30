package desktopoauth

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/verdantflarehub/verdantflare-station-core/internal/serviceidentity"
)

type browserHTTPFixture struct {
	handoffFixture
	registry *serviceidentity.Registry
	handler  *BrowserServiceHandler
	client   *serviceidentity.Client
	secret   string
}

func newBrowserHTTPFixture(t *testing.T) browserHTTPFixture {
	t.Helper()
	f := browserHTTPFixture{handoffFixture: newHandoffFixture(t)}
	var e error
	f.registry, e = serviceidentity.New(f.pool, f.station, "core")
	if e != nil {
		t.Fatal(e)
	}
	f.secret = serviceidentity.SecretPrefix + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{83}, 32))
	digest, e := serviceidentity.DigestSecret(f.secret)
	if e != nil {
		t.Fatal(e)
	}
	var routes []serviceidentity.Route
	for _, op := range []string{"begin", "complete", "resolve", "revoke", "cancel", "recover"} {
		routes = append(routes, serviceidentity.Route{Method: "POST", Path: browserServicePrefix + op})
	}
	if e = f.registry.Enroll(t.Context(), serviceidentity.Enrollment{KeyID: "browser-fixture", Digest: digest, NotBefore: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), Routes: routes}); e != nil {
		t.Fatal(e)
	}
	f.handler, e = NewBrowserServiceHandler(f.registry, f.flow, f.browser)
	if e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewUnstartedServer(f.handler)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	f.client, e = serviceidentity.NewClient(srv.URL, "core", roots, func() (string, string, error) { return "browser-fixture", f.secret, nil })
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(f.client.CloseIdleConnections)
	return f
}
func (f browserHTTPFixture) call(t *testing.T, op string, input any, code string) json.RawMessage {
	t.Helper()
	request := revocationID()
	raw, e := f.client.Call(t.Context(), browserServicePrefix+op, browserServiceRequest[any]{request, f.station, input})
	if e != nil {
		t.Fatal("controlled request failed", e)
	}
	var out struct {
		RequestID string          `json:"request_id"`
		StationID string          `json:"station_id"`
		Code      string          `json:"code"`
		Body      json.RawMessage `json:"body"`
	}
	if json.Unmarshal(raw, &out) != nil || out.RequestID != request || out.StationID != f.station || out.Code != code {
		t.Fatal("wrong bound response", op)
	}
	if code != "ok" && string(out.Body) != "{}" {
		t.Fatal("error leaked partial body")
	}
	return out.Body
}
func (f browserHTTPFixture) beginInput() browserBeginInput {
	i := f.start
	return browserBeginInput{i.IntentID, i.ProviderRef, i.OrganizationID, i.ContextSHA256, i.BrowserBinding, i.ExpiresAt}
}
func (f browserHTTPFixture) refInput() browserReferenceInput {
	i := f.start
	return browserReferenceInput{i.IntentID, i.ContextSHA256, i.BrowserBinding}
}

func TestBusinessBrowserHTTPRealDomainTLSLifecycle(t *testing.T) {
	f := newBrowserHTTPFixture(t)
	var intent browserBeginReply
	if json.Unmarshal(f.call(t, "begin", f.beginInput(), "ok"), &intent) != nil || intent.IntentID != f.start.IntentID {
		t.Fatal("intent lost")
	}
	var delivery browserDeliveryReply
	complete := browserCompleteInput{f.refInput(), "fixture-handoff"}
	if json.Unmarshal(f.call(t, "complete", complete, "ok"), &delivery) != nil || !validBrowserSecret(delivery.Secret) || delivery.State != "pending_delivery" {
		t.Fatal("delivery lost")
	}
	f.call(t, "complete", complete, "intent_consumed")
	var identity GrantIdentity
	if json.Unmarshal(f.call(t, "resolve", browserSecretInput{delivery.Secret}, "ok"), &identity) != nil || identity.SubjectID != f.user || identity.OrganizationID != f.org || identity.Kind != "business_browser" {
		t.Fatal("not ordinary bound member")
	}
	f.call(t, "recover", f.refInput(), "intent_consumed")
	f.call(t, "resolve", browserSecretInput{delivery.Secret}, "ok")
	f.call(t, "resolve", browserSecretInput{delivery.SessionID}, "denied")
	f.call(t, "resolve", browserSecretInput{"vf-mcp-v1.fixture"}, "denied")
	f.call(t, "revoke", browserSecretInput{delivery.Secret}, "ok")
	f.call(t, "revoke", browserSecretInput{delivery.Secret}, "ok")
	f.call(t, "resolve", browserSecretInput{delivery.Secret}, "denied")
	if e := f.registry.Revoke(t.Context(), "browser-fixture"); e != nil {
		t.Fatal(e)
	}
	if _, e := f.client.Call(t.Context(), browserServicePrefix+"resolve", browserServiceRequest[browserSecretInput]{revocationID(), f.station, browserSecretInput{delivery.Secret}}); !errors.Is(e, serviceidentity.ErrDenied) {
		t.Fatal("revoked service accepted")
	}
}

func TestBusinessBrowserHTTPRecoveryAndCancellation(t *testing.T) {
	f := newBrowserHTTPFixture(t)
	f.call(t, "begin", f.beginInput(), "ok")
	complete := browserCompleteInput{f.refInput(), "fixture-handoff"}
	var delivery browserDeliveryReply
	if json.Unmarshal(f.call(t, "complete", complete, "ok"), &delivery) != nil {
		t.Fatal("invalid delivery")
	}
	raw := f.call(t, "recover", f.refInput(), "ok")
	if string(raw) != `{"state":"restart_required"}` || strings.Contains(string(raw), delivery.Secret) || strings.Contains(string(raw), delivery.SessionID) {
		t.Fatal("recovery exposed authority")
	}
	f.call(t, "resolve", browserSecretInput{delivery.Secret}, "denied")
	f.call(t, "complete", complete, "intent_consumed")
	f.call(t, "recover", f.refInput(), "ok")
	g := newBrowserHTTPFixture(t)
	g.call(t, "begin", g.beginInput(), "ok")
	g.call(t, "cancel", g.refInput(), "ok")
	g.call(t, "cancel", g.refInput(), "ok")
	g.call(t, "complete", browserCompleteInput{g.refInput(), "fixture-handoff"}, "denied")
}

type browserTrackedBody struct {
	io.Reader
	reads int
}

func (b *browserTrackedBody) Read(p []byte) (int, error) { b.reads++; return b.Reader.Read(p) }
func (*browserTrackedBody) Close() error                 { return nil }

func TestBusinessBrowserHTTPIdentityBeforeBodyAndClosedRoutes(t *testing.T) {
	f := newBrowserHTTPFixture(t)
	request := func(op, body string) (*http.Request, *browserTrackedBody) {
		b := &browserTrackedBody{Reader: strings.NewReader(body)}
		r := httptest.NewRequest("POST", "https://core.example.invalid"+browserServicePrefix+op, b)
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+f.secret)
		r.Header.Set("X-Service-Key-Id", "browser-fixture")
		return r, b
	}
	for _, op := range []string{"begin", "complete", "resolve", "revoke", "cancel", "recover"} {
		for _, mutate := range []func(*http.Request){
			func(r *http.Request) { r.Header.Del("Authorization") },
			func(r *http.Request) { r.Header.Set("Cookie", "admin=fixture") },
			func(r *http.Request) { r.Header.Set("X-User-Id", "fixture") },
			func(r *http.Request) { r.Header.Add("Authorization", r.Header.Get("Authorization")) },
			func(r *http.Request) { r.TLS = nil },
			func(r *http.Request) { r.URL.RawQuery = "secret=fixture" },
			func(r *http.Request) { r.URL.RawPath = strings.Replace(r.URL.Path, "identity", "%69dentity", 1) },
		} {
			r, b := request(op, `{"secret":"never-read"}`)
			mutate(r)
			w := httptest.NewRecorder()
			f.handler.ServeHTTP(w, r)
			if w.Code != 401 || b.reads != 0 || strings.Contains(w.Body.String(), f.secret) {
				t.Fatal("authentication boundary", op, w.Code, b.reads)
			}
		}
	}
	for _, op := range []string{"resolve/", "recheck", "resolve-session", "../resolve"} {
		r, b := request(op, `{}`)
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, r)
		if w.Code != 404 || b.reads != 0 {
			t.Fatal("route alias accepted", op)
		}
	}
	valid := browserServiceRequest[browserSecretInput]{revocationID(), f.station, browserSecretInput{f.start.BrowserBinding}}
	b, _ := json.Marshal(valid)
	for _, body := range []string{`null`, `{}`, strings.Replace(string(b), f.station, revocationID(), 1), strings.Replace(string(b), `"input":`, `"request_id":"duplicate","input":`, 1), strings.Replace(string(b), `"browser_secret":`, `"session_id":`, 1), strings.Replace(string(b), `"browser_secret":`, `"browser_secret":null,"other":`, 1), strings.Repeat("x", 17<<10)} {
		r, _ := request("resolve", body)
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, r)
		if w.Code != 400 {
			t.Fatal("bad schema accepted", w.Code)
		}
	}
	if _, e := f.pool.Exec(t.Context(), `UPDATE station.identity_service_rate_buckets SET available=0,updated_at=clock_timestamp()+interval '1 hour'`); e != nil {
		t.Fatal(e)
	}
	r, bod := request("resolve", string(b))
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	if w.Code != 429 || w.Header().Get("Retry-After") != "1" || bod.reads != 0 {
		t.Fatal("service quota bypass")
	}
}
