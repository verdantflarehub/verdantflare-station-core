package gateway

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/desktopoauth"
	"github.com/verdantflarehub/verdantflare-station-core/internal/serviceidentity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
)

type trackedOAuthBody struct {
	io.Reader
	reads int
}

// Uses a real loopback TLS connection and PostgreSQL only on 5090 dev. It is
// service integration evidence, not a real user or desktop acceptance result.
func TestInternalOAuthServiceTLSRoundTripAndImmediateRevoke(t *testing.T) {
	ctx := t.Context()
	pool := testdb.New(t)
	station := uuid.Must(uuid.NewV7()).String()
	if err := migrations.Apply(ctx, pool, station); err != nil {
		t.Fatal(err)
	}
	registry, err := serviceidentity.New(pool, station, "core")
	if err != nil {
		t.Fatal(err)
	}
	registration, err := desktopoauth.NewRegistrationService(pool, station)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewDesktopOAuthHandler(registry, registration)
	if err != nil {
		t.Fatal(err)
	}
	secret := serviceidentity.SecretPrefix + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("t", 32)))
	digest, _ := serviceidentity.DigestSecret(secret)
	if err := registry.Enroll(ctx, serviceidentity.Enrollment{KeyID: "studio-tls", Digest: digest,
		NotBefore: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour),
		Routes: []serviceidentity.Route{{Method: "POST", Path: desktopRegisterPath}}}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, err := serviceidentity.NewClient(server.URL, "core", roots, func() (string, string, error) { return "studio-tls", secret, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	payload := struct {
		RequestID     string                      `json:"request_id"`
		StationID     string                      `json:"station_id"`
		Metadata      desktopoauth.ClientMetadata `json:"metadata"`
		SourceRateKey string                      `json:"source_rate_key"`
	}{uuid.Must(uuid.NewV7()).String(), station, desktopoauth.ClientMetadata{
		Name: "Unverified native client", RedirectURIs: []string{"http://127.0.0.1:49152/oauth/callback"},
		GrantTypes: []string{"authorization_code", "refresh_token"}, ResponseTypes: []string{"code"}, AuthMethod: "none"}, strings.Repeat("b", 64)}
	raw, err := client.Call(ctx, desktopRegisterPath, payload)
	if err != nil {
		t.Fatal("trusted TLS service call failed", err)
	}
	var response struct {
		Status   int                           `json:"status"`
		Body     desktopoauth.RegisteredClient `json:"body"`
		Redirect *string                       `json:"redirect_uri"`
	}
	if json.Unmarshal(raw, &response) != nil || response.Status != 201 || response.Redirect != nil || response.Body.ClientID == "" {
		t.Fatal("TLS service returned invalid DCR envelope")
	}
	if err := registry.Revoke(ctx, "studio-tls"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Call(ctx, desktopRegisterPath, payload); !errors.Is(err, serviceidentity.ErrDenied) {
		t.Fatal("already-connected HTTP client bypassed committed key revocation", err)
	}
	var clients int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM station.desktop_oauth_clients").Scan(&clients); err != nil || clients != 1 {
		t.Fatal("revoked TLS request changed DCR storage", err)
	}
}

func (r *trackedOAuthBody) Read(p []byte) (int, error) {
	r.reads++
	return r.Reader.Read(p)
}

func TestInternalOAuthRegistrationAuthenticatesBeforeBodyAndPreservesProtocol(t *testing.T) {
	ctx := t.Context()
	pool := testdb.New(t)
	station := uuid.Must(uuid.NewV7()).String()
	if err := migrations.Apply(ctx, pool, station); err != nil {
		t.Fatal(err)
	}
	registry, err := serviceidentity.New(pool, station, "core")
	if err != nil {
		t.Fatal(err)
	}
	registration, err := desktopoauth.NewRegistrationService(pool, station)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewDesktopOAuthHandler(registry, registration)
	if err != nil {
		t.Fatal(err)
	}
	secret := serviceidentity.SecretPrefix + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("s", 32)))
	digest, _ := serviceidentity.DigestSecret(secret)
	if err := registry.Enroll(ctx, serviceidentity.Enrollment{KeyID: "studio-current", Digest: digest,
		NotBefore: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour),
		Routes: []serviceidentity.Route{{Method: "POST", Path: desktopRegisterPath}}}); err != nil {
		t.Fatal(err)
	}
	metadata := `{"client_name":"WorkBuddy unverified","redirect_uris":["http://127.0.0.1:49152/oauth/callback"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"}`
	body := `{"request_id":"` + uuid.Must(uuid.NewV7()).String() + `","station_id":"` + station + `","metadata":` + metadata + `,"source_rate_key":"` + strings.Repeat("a", 64) + `"}`
	request := func(raw, token string) (*http.Request, *trackedOAuthBody) {
		tracked := &trackedOAuthBody{Reader: strings.NewReader(raw)}
		r := httptest.NewRequest("POST", "https://core.example.invalid"+desktopRegisterPath, tracked)
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("X-Service-Key-Id", "studio-current")
		return r, tracked
	}
	for _, mutate := range []func(*http.Request){
		func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("u", 43)) },
		func(r *http.Request) { r.TLS = nil; r.Header.Set("X-Forwarded-Proto", "https") },
		func(r *http.Request) { r.Header.Add("Authorization", r.Header.Get("Authorization")) },
		func(r *http.Request) { r.Header.Set("Cookie", "admin=fixture") },
	} {
		r, tracked := request(body, secret)
		mutate(r)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != 401 || tracked.reads != 0 || strings.Contains(w.Body.String(), secret) {
			t.Fatal("unauthorized internal request read body or leaked secret", w.Code, tracked.reads)
		}
	}
	decodeResponse := func(raw string) (int, json.RawMessage) {
		r, _ := request(raw, secret)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		var out struct {
			Status   int             `json:"status"`
			Body     json.RawMessage `json:"body"`
			Redirect *string         `json:"redirect_uri"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Redirect != nil ||
			w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" || strings.Contains(w.Body.String(), secret) {
			t.Fatal("invalid or credential-bearing internal response", w.Code)
		}
		return out.Status, out.Body
	}
	for _, invalid := range []string{
		strings.Replace(body, station, uuid.Must(uuid.NewV7()).String(), 1),
		strings.TrimSuffix(body, "}") + `,"station_id":"` + station + `"}`,
		strings.TrimSuffix(body, "}") + `,"user_id":"someone"}`,
		body + `{}`,
		strings.Repeat(" ", 16<<10) + body,
	} {
		if status, _ := decodeResponse(invalid); status != 400 {
			t.Fatal("ambiguous internal envelope accepted", status)
		}
	}
	status, raw := decodeResponse(body)
	var client desktopoauth.RegisteredClient
	if status != 201 || json.Unmarshal(raw, &client) != nil || client.ClientID == "" || len(client.GrantTypes) != 1 || client.GrantTypes[0] != "authorization_code" {
		t.Fatal("internal DCR did not return public code-only client metadata", status)
	}
	deepLink := strings.Replace(body, "http://127.0.0.1:49152/oauth/callback", "workbuddy://oauth/callback", 1)
	status, raw = decodeResponse(deepLink)
	var protocol desktopoauth.ProtocolError
	if status != 400 || json.Unmarshal(raw, &protocol) != nil || protocol.Code != "invalid_redirect_uri" ||
		protocol.Description != "redirect_uri is not supported; use 127.0.0.1 loopback" {
		t.Fatal("native loopback-fallback error was replaced by generic Core error")
	}
	if err := registry.Revoke(ctx, "studio-current"); err != nil {
		t.Fatal(err)
	}
	r, tracked := request(body, secret)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 401 || tracked.reads != 0 {
		t.Fatal("revoked service request reached DCR")
	}
	var clients int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM station.desktop_oauth_clients").Scan(&clients); err != nil || clients != 1 {
		t.Fatal("invalid or unauthorized request changed registration state", err)
	}
	// The original administrator handler still has no identity-service route.
	legacy := &Server{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	r, _ = request(body, secret)
	w = httptest.NewRecorder()
	legacy.ServeHTTP(w, r)
	if w.Code != 404 {
		t.Fatal("internal identity handler leaked into administrator listener", w.Code)
	}
	foreign, err := serviceidentity.New(pool, uuid.Must(uuid.NewV7()).String(), "core")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewDesktopOAuthHandler(foreign, registration); err == nil {
		t.Fatal("handler accepted inconsistent receiver and registration Stations")
	}
}
