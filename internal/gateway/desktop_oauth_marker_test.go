package gateway

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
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

// Run on 5090 dev with a disposable PostgreSQL database. The public proxy's
// bounded invalid marker must traverse the actual closed Core envelope and
// consume its real shared source bucket, not only a fake Studio-side limiter.
func TestInternalOAuthPublicFailureMarkerConsumesSharedQuota(t *testing.T) {
	ctx := t.Context()
	pool := testdb.New(t)
	station := uuid.Must(uuid.NewV7()).String()
	if e := migrations.Apply(ctx, pool, station); e != nil {
		t.Fatal(e)
	}
	registry, e := serviceidentity.New(pool, station, "core")
	if e != nil {
		t.Fatal(e)
	}
	registration, e := desktopoauth.NewRegistrationService(pool, station)
	if e != nil {
		t.Fatal(e)
	}
	handler, e := NewDesktopOAuthHandler(registry, registration)
	if e != nil {
		t.Fatal(e)
	}
	secret := serviceidentity.SecretPrefix + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("m", 32)))
	digest, _ := serviceidentity.DigestSecret(secret)
	if e := registry.Enroll(ctx, serviceidentity.Enrollment{KeyID: "studio-marker", Digest: digest, NotBefore: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), Routes: []serviceidentity.Route{{Method: "POST", Path: desktopRegisterPath}}}); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 6; i++ {
		payload := `{"request_id":"` + uuid.Must(uuid.NewV7()).String() + `","station_id":"` + station + `","metadata":{"invalid_public_request":true},"source_rate_key":"` + strings.Repeat("e", 64) + `"}`
		r := httptest.NewRequest("POST", desktopRegisterPath, strings.NewReader(payload))
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+secret)
		r.Header.Set("X-Service-Key-Id", "studio-marker")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		var result struct {
			Status   int                        `json:"status"`
			Body     desktopoauth.ProtocolError `json:"body"`
			Redirect *string                    `json:"redirect_uri"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Redirect != nil {
			t.Fatal("marker rejected before protocol envelope")
		}
		expected, code := 400, "invalid_request"
		if i == 5 {
			expected, code = 429, "temporarily_unavailable"
		}
		if result.Status != expected || result.Body.Code != code {
			t.Fatalf("attempt %d: unexpected status %d", i+1, result.Status)
		}
	}
	var clients, buckets int
	if e := pool.QueryRow(ctx, "SELECT count(*) FROM station.desktop_oauth_clients").Scan(&clients); e != nil || clients != 0 {
		t.Fatal("invalid input created a client", e)
	}
	if e := pool.QueryRow(ctx, "SELECT count(*) FROM station.desktop_oauth_rate_buckets").Scan(&buckets); e != nil || buckets != 1 {
		t.Fatal("source bucket missing or split", e)
	}
}
