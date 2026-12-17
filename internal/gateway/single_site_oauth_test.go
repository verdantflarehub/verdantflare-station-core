package gateway

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/serviceidentity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
)

func TestSiteOAuthServiceTLS(t *testing.T) {
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	pool := testdb.New(t)
	station := uuid.Must(uuid.NewV7()).String()
	must(migrations.Apply(ctx, pool, station))
	svc, err := identity.New(pool, station, time.Hour)
	must(err)
	handler, err := NewSiteService(svc, "https://studio.example.com", []string{"/mcp"}, false, http.NotFoundHandler())
	must(err)
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	key := make([]byte, 32)
	_, err = rand.Read(key)
	must(err)
	secret := serviceidentity.SecretPrefix + base64.RawURLEncoding.EncodeToString(key)
	digest, err := serviceidentity.DigestSecret(secret)
	must(err)
	const path = serviceidentity.SiteOAuthRoot + "register"
	must(handler.registry.Enroll(ctx, serviceidentity.Enrollment{KeyID: "studio-site", Digest: digest, NotBefore: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), Routes: []serviceidentity.Route{{Method: "POST", Path: path}}}))
	body := func(id string) []byte {
		raw, e := json.Marshal(map[string]any{"station_id": id, "action": "register", "payload": map[string]string{"source": strings.Repeat("a", 64), "metadata": `{"redirect_uris":["http://127.0.0.1:49152/callback"],"grant_types":["authorization_code"],"response_types":["code"],"token_endpoint_auth_method":"none"}`}})
		must(e)
		return raw
	}
	check := func(raw, signed []byte, want int) {
		t.Helper()
		req, e := http.NewRequestWithContext(ctx, "POST", server.URL+path, bytes.NewReader(raw))
		must(e)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+secret)
		req.Header.Set("X-Service-Key-Id", "studio-site")
		req.Header.Set("X-Site-OAuth-Signature", serviceidentity.SiteOAuthSignature(secret, path, signed))
		resp, e := server.Client().Do(req)
		must(e)
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("expected %d got %d", want, resp.StatusCode)
		}
		if want == 200 {
			var result identity.NativeRegistration
			if json.NewDecoder(resp.Body).Decode(&result) != nil || result.ClientID == "" {
				t.Fatal("invalid registration")
			}
		}
	}
	raw := body(station)
	other := body(uuid.Must(uuid.NewV7()).String())
	check(other, raw, 401)
	check(other, other, 400)
	check(raw, raw, 200)
	must(handler.registry.Revoke(ctx, "studio-site"))
	check(raw, raw, 401)
}
