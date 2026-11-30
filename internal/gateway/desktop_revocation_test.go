package gateway

import (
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

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/desktopoauth"
	"github.com/verdantflarehub/verdantflare-station-core/internal/serviceidentity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
)

func TestInternalConnectionRevocationTLSAndPersistentReplay(t *testing.T) {
	ctx := t.Context()
	pool := testdb.New(t)
	id := func() string { return uuid.Must(uuid.NewV7()).String() }
	station := id()
	if err := migrations.Apply(ctx, pool, station); err != nil {
		t.Fatal(err)
	}
	registry, _ := serviceidentity.New(pool, station, "core")
	registration, _ := desktopoauth.NewRegistrationService(pool, station)
	revocation, _ := desktopoauth.NewRevocationService(pool, station)
	handler, err := NewDesktopIdentityHandler(registry, registration, revocation)
	if err != nil {
		t.Fatal(err)
	}
	secret := serviceidentity.SecretPrefix + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("r", 32)))
	digest, _ := serviceidentity.DigestSecret(secret)
	if err = registry.Enroll(ctx, serviceidentity.Enrollment{KeyID: "studio-revocation", Digest: digest, NotBefore: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour),
		Routes: []serviceidentity.Route{{Method: "POST", Path: desktopRevokeConnectionPath}}}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, err := serviceidentity.NewClient(server.URL, "core", roots, func() (string, string, error) { return "studio-revocation", secret, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	in := desktopoauth.ConnectionRevocationRequest{OperationID: id(), StationID: station, ConnectionID: id(), Epoch: 2}
	var first []byte
	for range 2 {
		raw, err := client.Call(ctx, desktopRevokeConnectionPath, in)
		var out desktopoauth.ConnectionRevocationReceipt
		if err != nil || json.Unmarshal(raw, &out) != nil || out.OperationID != in.OperationID || out.State != "revoked" || out.Epoch != 2 {
			t.Fatal("TLS receipt mismatch", err)
		}
		if first != nil && string(first) != string(raw) {
			t.Fatal("replay receipt differs")
		}
		first = raw
	}
	bad := in
	bad.Epoch = 3
	if _, err = client.Call(ctx, desktopRevokeConnectionPath, bad); !errors.Is(err, serviceidentity.ErrUnavailable) {
		t.Fatal("same-operation different-body did not fail", err)
	}
	if err = registry.Revoke(ctx, "studio-revocation"); err != nil {
		t.Fatal(err)
	}
	if _, err = client.Call(ctx, desktopRevokeConnectionPath, in); !errors.Is(err, serviceidentity.ErrDenied) {
		t.Fatal("revoked peer could replay successful operation", err)
	}
	var count int
	var floor int64
	if err = pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM station.desktop_credential_audit),revoked_through_epoch
 FROM station.desktop_credential_epochs WHERE station_id=$1 AND connection_id=$2`, station, in.ConnectionID).Scan(&count, &floor); err != nil || count != 1 || floor != 2 {
		t.Fatal("TLS requests changed unintended persistent state", err)
	}
}

func TestInternalConnectionRevocationAuthenticatesBeforeBodyAndIsStrict(t *testing.T) {
	ctx := t.Context()
	pool := testdb.New(t)
	id := func() string { return uuid.Must(uuid.NewV7()).String() }
	station := id()
	if err := migrations.Apply(ctx, pool, station); err != nil {
		t.Fatal(err)
	}
	registry, _ := serviceidentity.New(pool, station, "core")
	service, _ := desktopoauth.NewRevocationService(pool, station)
	handler, _ := NewDesktopRevocationHandler(registry, service)
	secret := serviceidentity.SecretPrefix + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("v", 32)))
	digest, _ := serviceidentity.DigestSecret(secret)
	if err := registry.Enroll(ctx, serviceidentity.Enrollment{KeyID: "studio-revocation", Digest: digest, NotBefore: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), Routes: []serviceidentity.Route{{Method: "POST", Path: desktopRevokeConnectionPath}}}); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(desktopoauth.ConnectionRevocationRequest{OperationID: id(), StationID: station, ConnectionID: id(), Epoch: 2})
	body := string(raw)
	request := func(body string) (*http.Request, *trackedOAuthBody) {
		tracked := &trackedOAuthBody{Reader: strings.NewReader(body)}
		r := httptest.NewRequest("POST", "https://core.example.invalid"+desktopRevokeConnectionPath, tracked)
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
		r.Header.Set("Authorization", "Bearer "+secret)
		r.Header.Set("X-Service-Key-Id", "studio-revocation")
		r.Header.Set("Content-Type", "application/json")
		return r, tracked
	}
	for _, mutate := range []func(*http.Request){
		func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("a", 43)) },
		func(r *http.Request) { r.Header.Set("X-Service-Key-Id", "unknown") },
		func(r *http.Request) { r.Header.Set("Cookie", "admin=fixture") },
		func(r *http.Request) { r.Header.Set("X-User-Id", id()) },
		func(r *http.Request) { r.Header.Add("Authorization", r.Header.Get("Authorization")) },
		func(r *http.Request) { r.TLS = nil; r.Header.Set("X-Forwarded-Proto", "https") },
		func(r *http.Request) { r.URL.RawQuery = "ignored=1" },
		func(r *http.Request) { r.URL.RawPath = desktopRevokeConnectionPath },
	} {
		r, tracked := request(body)
		mutate(r)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != 401 || tracked.reads != 0 || strings.Contains(w.Body.String(), secret) {
			t.Fatal("untrusted peer read body or leaked credential", w.Code, tracked.reads)
		}
	}
	for _, bad := range []string{
		strings.TrimSuffix(body, "}") + `,"authorization_epoch":3}`,
		strings.TrimSuffix(body, "}") + `,"subject_id":"self-reported"}`,
		strings.Replace(body, `"authorization_epoch":2`, `"authorization_epoch":null`, 1),
		strings.Replace(body, `"authorization_epoch":2`, `"authorization_epoch":0`, 1),
		strings.Replace(body, station, id(), 1), body + `{}`, strings.Repeat(" ", 16<<10) + body,
	} {
		r, _ := request(bad)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != 400 || strings.Contains(w.Body.String(), secret) {
			t.Fatal("ambiguous revocation accepted", w.Code)
		}
	}
	for _, mutate := range []func(*http.Request){
		func(r *http.Request) { r.Header.Add("Content-Type", "application/json") },
		func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") },
	} {
		r, _ := request(body)
		mutate(r)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != 400 {
			t.Fatal("ambiguous transport accepted", w.Code)
		}
	}
	for _, path := range []string{desktopRevokeConnectionPath + "/", desktopRevokeConnectionPath + "/extra", "/identity/desktop/revoke"} {
		r, tracked := request(body)
		r.URL.Path = path
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != 404 || tracked.reads != 0 || w.Header().Get("Location") != "" {
			t.Fatal("route normalized or fell through")
		}
	}
	r, _ := request(body)
	r.Method = "GET"
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 405 || w.Header().Get("Allow") != "POST" {
		t.Fatal("non-POST accepted")
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM station.desktop_credential_revocations`).Scan(&count); err != nil || count != 0 {
		t.Fatal("rejected requests changed revocation state", err)
	}
	r, _ = request(body)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("exact request failed", w.Code)
	}
}
