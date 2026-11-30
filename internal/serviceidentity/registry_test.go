package serviceidentity

import (
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
)

const registrationRoute = "/internal/identity/desktop-oauth/v1/register"

func fixtureSecret(fill byte) string {
	return SecretPrefix + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat(string(fill), 32)))
}

func serviceRequest(secret, id string) *http.Request {
	r := httptest.NewRequest("POST", "https://core.example.invalid"+registrationRoute, nil)
	r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
	r.Header.Set("Authorization", "Bearer "+secret)
	r.Header.Set("X-Service-Key-Id", id)
	return r
}

func TestServiceIdentityRefusesUserTokensAndAmbiguousRequests(t *testing.T) {
	s := &Registry{station: "fixture", caller: "studio", receiver: "core", schema: "station"}
	// No database is installed: every case must be refused before any lookup.
	for _, token := range []string{"", strings.Repeat("x", 43), "eyJ.fixture.jwt", SecretPrefix, fixtureSecret('a') + "=", " " + fixtureSecret('a')} {
		if _, err := s.Authenticate(t.Context(), serviceRequest(token, "current")); !errors.Is(err, ErrDenied) {
			t.Fatal("non-service credential reached registry")
		}
	}
	mutations := []func(*http.Request){
		func(r *http.Request) { r.TLS = nil; r.Header.Set("X-Forwarded-Proto", "https") },
		func(r *http.Request) { r.TLS.Version = tls.VersionTLS11 },
		func(r *http.Request) { r.Header.Add("Authorization", r.Header.Get("Authorization")) },
		func(r *http.Request) { r.Header.Add("X-Service-Key-Id", "current") },
		func(r *http.Request) { r.Header.Set("Cookie", "administrator=fixture") },
		func(r *http.Request) { r.Header.Set("X-User-Id", uuid.Must(uuid.NewV7()).String()) },
		func(r *http.Request) { r.URL.RawQuery = "station_id=other" },
		func(r *http.Request) { r.URL.RawPath = "/internal/identity/desktop-oauth/v1/%72egister" },
		func(r *http.Request) { r.Method = "GET" },
		func(r *http.Request) { r.URL.Path = "/identity/admin/external-mappings/v1" },
		func(r *http.Request) { r.Header.Set("X-Service-Key-Id", "../other") },
	}
	for _, mutate := range mutations {
		r := serviceRequest(fixtureSecret('a'), "current")
		mutate(r)
		if _, err := s.Authenticate(t.Context(), r); !errors.Is(err, ErrDenied) {
			t.Fatal("ambiguous or unauthenticated transport reached registry")
		}
	}
}

// All identities, keys and timestamps below are synthetic disposable database
// fixtures. They do not enroll a real service or prove WorkBuddy acceptance.
func TestServiceRegistryCurrentScopeRotationAndRevocation(t *testing.T) {
	ctx := t.Context()
	pool := testdb.New(t)
	station := uuid.Must(uuid.NewV7()).String()
	if err := migrations.Apply(ctx, pool, station); err != nil {
		t.Fatal(err)
	}
	s, err := New(pool, station, "core")
	if err != nil {
		t.Fatal(err)
	}
	second, err := New(pool, station, "core")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	oldSecret, newSecret := fixtureSecret('a'), fixtureSecret('b')
	oldHash, _ := DigestSecret(oldSecret)
	newHash, _ := DigestSecret(newSecret)
	old := Enrollment{"previous", oldHash, now.Add(-time.Minute), now.Add(4 * time.Minute), []Route{{"POST", registrationRoute}}}
	if err := s.Enroll(ctx, old); err != nil {
		t.Fatal("initial service enrollment failed", err)
	}
	peer, err := second.Authenticate(ctx, serviceRequest(oldSecret, "previous"))
	if err != nil || peer.KeyID() != "previous" {
		t.Fatal("registered exact peer refused", err)
	}
	r := serviceRequest(oldSecret, "previous")
	r.URL.Path = "/internal/identity/desktop-oauth/v1/token"
	if _, err := s.Authenticate(ctx, r); !errors.Is(err, ErrDenied) {
		t.Fatal("service expanded its exact route scope", err)
	}
	foreign, err := New(pool, uuid.Must(uuid.NewV7()).String(), "core")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := foreign.Authenticate(ctx, serviceRequest(oldSecret, "previous")); !errors.Is(err, ErrDenied) {
		t.Fatal("key crossed Station scope", err)
	}
	if _, err := s.Authenticate(ctx, serviceRequest(newSecret, "previous")); !errors.Is(err, ErrDenied) {
		t.Fatal("unregistered digest matched a key ID")
	}
	next := Enrollment{"current", newHash, now, now.Add(time.Hour), []Route{{"POST", registrationRoute}}}
	if err := s.Enroll(ctx, next); err != nil {
		t.Fatal("bounded two-key rotation refused", err)
	}
	thirdHash, _ := DigestSecret(fixtureSecret('c'))
	if err := s.Enroll(ctx, Enrollment{"third", thirdHash, now, now.Add(2 * time.Minute), next.Routes}); !errors.Is(err, ErrConflict) {
		t.Fatal("third overlapping service key accepted", err)
	}
	if err := s.Enroll(ctx, Enrollment{"long-overlap", thirdHash, now.Add(5 * time.Minute), now.Add(2 * time.Hour), next.Routes}); !errors.Is(err, ErrConflict) {
		t.Fatal("rotation exceeding ten-minute overlap accepted", err)
	}
	if err := s.Revoke(ctx, "previous"); err != nil {
		t.Fatal(err)
	}
	if _, err := second.Authenticate(ctx, serviceRequest(oldSecret, "previous")); !errors.Is(err, ErrDenied) {
		t.Fatal("second replica retained revoked peer in a positive cache", err)
	}
	if _, err := second.Authenticate(ctx, serviceRequest(newSecret, "current")); err != nil {
		t.Fatal("revoking old version also revoked new version", err)
	}
	if err := s.Enroll(ctx, old); !errors.Is(err, ErrConflict) {
		t.Fatal("revoked service key ID was reactivated", err)
	}
	future := Enrollment{"future", thirdHash, now.Add(2 * time.Hour), now.Add(3 * time.Hour), next.Routes}
	if err := s.Enroll(ctx, future); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, serviceRequest(fixtureSecret('c'), "future")); !errors.Is(err, ErrDenied) {
		t.Fatal("future service key accepted before not_before", err)
	}
	if _, err := pool.Exec(ctx, "UPDATE station.identity_service_keys SET expires_at=clock_timestamp()-interval '1 second',not_before=clock_timestamp()-interval '1 hour' WHERE key_id='current'"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, serviceRequest(newSecret, "current")); !errors.Is(err, ErrDenied) {
		t.Fatal("expired service key accepted", err)
	}
	for _, route := range []Route{{"GET", registrationRoute}, {"POST", "/identity/me"}, {"POST", "/internal/identity/*"}, {"POST", "/internal/identity/desktop-connections/context/v1"}} {
		invalid := Enrollment{"invalid", thirdHash, now, now.Add(time.Hour), []Route{route}}
		if err := s.Enroll(ctx, invalid); !errors.Is(err, ErrInvalid) {
			t.Fatal("unregistered route family accepted", err)
		}
	}
}

func TestServiceRateBucketsShareQuotaAndRollbackTogether(t *testing.T) {
	ctx := t.Context()
	pool := testdb.New(t)
	station := uuid.Must(uuid.NewV7()).String()
	if err := migrations.Apply(ctx, pool, station); err != nil {
		t.Fatal(err)
	}
	s, err := New(pool, station, "core")
	if err != nil {
		t.Fatal(err)
	}
	second, err := New(pool, station, "core")
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := DigestSecret(fixtureSecret('d'))
	if err := s.Enroll(ctx, Enrollment{"current", digest, time.Now().Add(-time.Minute), time.Now().Add(time.Hour), []Route{{"POST", registrationRoute}}}); err != nil {
		t.Fatal(err)
	}
	peer, err := s.Authenticate(ctx, serviceRequest(fixtureSecret('d'), "current"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Limit(ctx, peer, ""); err != nil {
		t.Fatal(err)
	}
	var serviceKey []byte
	if err := pool.QueryRow(ctx, "SELECT bucket_key FROM station.identity_service_rate_buckets").Scan(&serviceKey); err != nil {
		t.Fatal(err)
	}
	object := uuid.Must(uuid.NewV7()).String()
	if err := second.Limit(ctx, peer, object); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE station.identity_service_rate_buckets SET available=CASE WHEN bucket_key=$1 THEN 400 ELSE 0 END,
 updated_at=clock_timestamp()+interval '1 hour'`, serviceKey); err != nil {
		t.Fatal(err)
	}
	for _, replica := range []*Registry{s, second} {
		if err := replica.Limit(ctx, peer, object); !errors.Is(err, ErrRateLimited) {
			t.Fatal("replica bypassed shared object quota", err)
		}
	}
	var balance float64
	if err := pool.QueryRow(ctx, "SELECT available FROM station.identity_service_rate_buckets WHERE bucket_key=$1", serviceKey).Scan(&balance); err != nil || balance != 400 {
		t.Fatal("object refusal partially consumed the service allowance", err, balance)
	}
	if _, err := pool.Exec(ctx, "UPDATE station.identity_service_rate_buckets SET available=0 WHERE bucket_key=$1", serviceKey); err != nil {
		t.Fatal(err)
	}
	if err := second.Limit(ctx, peer, ""); !errors.Is(err, ErrRateLimited) {
		t.Fatal("second replica bypassed service-wide quota", err)
	}
}
