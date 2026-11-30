package gateway

import (
	"crypto/tls"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/verdantflarehub/verdantflare-station-core/internal/serviceidentity"
)

func TestInternalCredentialLocatorStrictAndScoped(t *testing.T) {
	testInternalCredentialLocatorStrictAndScoped(t, desktopLocatePath)
}

func TestInternalContentCredentialStrictAndScoped(t *testing.T) {
	testInternalCredentialLocatorStrictAndScoped(t, contentCredentialResolvePath)
}

func testInternalCredentialLocatorStrictAndScoped(t *testing.T, path string) {
	t.Helper()
	f := newInternalGrantFixture(t)
	request := func(body string) (*http.Request, *trackedOAuthBody) {
		tracked := &trackedOAuthBody{Reader: strings.NewReader(body)}
		r := httptest.NewRequest("POST", path, tracked)
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
		r.Header.Set("Authorization", "Bearer "+f.secret)
		r.Header.Set("X-Service-Key-Id", "studio-grant-fixture")
		r.Header.Set("Content-Type", "application/json")
		return r, tracked
	}
	for _, mutate := range []func(*http.Request){
		func(r *http.Request) { r.Header.Del("Authorization") },
		func(r *http.Request) { r.Header.Set("Cookie", "admin=fixture") },
		func(r *http.Request) { r.Header.Add("Authorization", "Bearer "+f.secret) },
		func(r *http.Request) { r.URL.RawQuery = "connection_id=forged" },
		func(r *http.Request) { r.URL.RawPath = "/internal/identity/desktop-credentials/%6cocate/v1" },
	} {
		r, body := request(`{}`)
		mutate(r)
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, r)
		if w.Code != 401 || body.reads != 0 {
			t.Fatal("service check did not precede body", w.Code, body.reads)
		}
	}
	isolatedSecret := serviceidentity.SecretPrefix + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("l", 32)))
	digest, _ := serviceidentity.DigestSecret(isolatedSecret)
	routes := []serviceidentity.Route{{Method: "POST", Path: desktopIntrospectPath}}
	if path == contentCredentialResolvePath {
		routes = append(routes, serviceidentity.Route{Method: "POST", Path: desktopLocatePath})
	}
	if err := f.registry.Enroll(t.Context(), serviceidentity.Enrollment{KeyID: "introspection-only", Digest: digest, NotBefore: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(5 * time.Minute), Routes: routes}); err != nil {
		t.Fatal(err)
	}
	r, body := request(`{}`)
	r.Header.Set("X-Service-Key-Id", "introspection-only")
	r.Header.Set("Authorization", "Bearer "+isolatedSecret)
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	if w.Code != 401 || body.reads != 0 {
		t.Fatal("old scope gained locator access", w.Code)
	}
	for _, body := range []string{
		`{"token":"fixture","station_id":"` + f.station + `","connection_id":"` + f.connection + `"}`,
		`{"token":"fixture","token":"other","station_id":"` + f.station + `"}`,
		`{"Token":"fixture","station_id":"` + f.station + `"}`,
		`{"token":null,"station_id":"` + f.station + `"}`,
		`{"token":"fixture","station_id":"` + f.station + `"} {}`,
		strings.Repeat("x", 16<<10+1),
	} {
		r, _ := request(body)
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, r)
		if w.Code != 400 || strings.Contains(w.Body.String(), "fixture") || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("malformed locator accepted or echoed", w.Code)
		}
	}
	// Set the exact service budget to empty; malformed requests cannot bypass it.
	if _, err := f.pool.Exec(t.Context(), `UPDATE station.identity_service_rate_buckets SET available=0,updated_at=clock_timestamp()+interval '1 hour' WHERE station_id=$1`, f.station); err != nil {
		t.Fatal(err)
	}
	r, _ = request(`{}`)
	w = httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	if w.Code != 429 {
		t.Fatal("malformed locator bypassed shared budget", w.Code)
	}
}
