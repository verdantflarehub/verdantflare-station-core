package gateway

import (
	"crypto/tls"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInternalGrantMalformedFormConsumesSourceQuota(t *testing.T) {
	f := newInternalGrantFixture(t)
	for _, operation := range []string{"token", "revoke"} {
		source := strings.Repeat("a", 64)
		if operation == "revoke" {
			source = strings.Repeat("b", 64)
		}
		for attempt := 0; attempt < 11; attempt++ {
			raw, _ := json.Marshal(map[string]any{"request_id": grantFixtureID(), "station_id": f.station, "form": map[string]string{"invalid_public_request": "true"}, "source_rate_key": source})
			r := httptest.NewRequest("POST", "https://core.example.invalid"+desktopGrantPrefix+operation, strings.NewReader(string(raw)))
			r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Authorization", "Bearer "+f.secret)
			r.Header.Set("X-Service-Key-Id", "studio-grant-fixture")
			w := httptest.NewRecorder()
			f.handler.ServeHTTP(w, r)
			var out oauthProxyTestEnvelope
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
				t.Fatal("bad quota envelope")
			}
			expected := 400
			if attempt == 10 {
				expected = 429
			}
			if out.Status != expected || out.Redirect != nil {
				t.Fatal("malformed form did not consume source allowance", operation, attempt, out.Status)
			}
		}
	}
	var count int
	if e := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM station.desktop_credentials`).Scan(&count); e != nil || count != 0 {
		t.Fatal("invalid forms issued credentials", e)
	}
	if e := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM station.desktop_oauth_rate_buckets`).Scan(&count); e != nil || count != 3 {
		t.Fatal("failure marker created client quota or identity bucket", count, e)
	}
}
