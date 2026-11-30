package desktopoauth

import (
	"bytes"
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

type verificationBodyProbe struct{ reads int }

func (p *verificationBodyProbe) Read([]byte) (int, error) {
	p.reads++
	return 0, errors.New("body should not have been read")
}
func (*verificationBodyProbe) Close() error { return nil }

func TestVerificationContextHTTPAuthenticatedTLSAndClosedEnvelope(t *testing.T) {
	f := newVerificationContextFixture(t)
	registry, e := serviceidentity.New(f.pool, f.station, "core")
	if e != nil {
		t.Fatal(e)
	}
	secret := serviceidentity.SecretPrefix + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{91}, 32))
	digest, e := serviceidentity.DigestSecret(secret)
	if e != nil {
		t.Fatal(e)
	}
	if e = registry.Enroll(t.Context(), serviceidentity.Enrollment{KeyID: "verification-fixture", Digest: digest, NotBefore: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), Routes: []serviceidentity.Route{{Method: "POST", Path: verificationContextRoute}}}); e != nil {
		t.Fatal(e)
	}
	h, e := NewVerificationContextHTTPHandler(registry, f.grants)
	if e != nil {
		t.Fatal(e)
	}
	// Unauthenticated requests cannot touch even a hostile request stream.
	probe := &verificationBodyProbe{}
	r := httptest.NewRequest("POST", verificationContextRoute, probe)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 || probe.reads != 0 {
		t.Fatal("service authentication did not precede body", w.Code)
	}
	server := httptest.NewUnstartedServer(h)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, e := serviceidentity.NewClient(server.URL, "core", roots, func() (string, string, error) { return "verification-fixture", secret, nil })
	if e != nil {
		t.Fatal(e)
	}
	defer client.CloseIdleConnections()
	call := func(input any) (string, json.RawMessage) {
		t.Helper()
		requestID := revocationID()
		raw, e := client.Call(t.Context(), verificationContextRoute, browserServiceRequest[any]{requestID, f.station, input})
		if e != nil {
			t.Fatal("controlled TLS call failed", e)
		}
		var reply struct {
			RequestID string          `json:"request_id"`
			StationID string          `json:"station_id"`
			Code      string          `json:"code"`
			Body      json.RawMessage `json:"body"`
		}
		if json.Unmarshal(raw, &reply) != nil || reply.RequestID != requestID || reply.StationID != f.station || bytes.Contains(raw, []byte(f.secret)) || bytes.Contains(raw, []byte("token_hash")) {
			t.Fatal("unbound envelope or secret disclosure")
		}
		return reply.Code, reply.Body
	}
	code, body := call(verificationContextInput{f.secret, f.connection.connection.ConnectionID})
	var out VerificationContextResult
	if code != "ok" || json.Unmarshal(body, &out) != nil || out.SubjectID != f.user || len(out.IdentitySHA256) != 64 {
		t.Fatal("fresh current context missing")
	}
	code, body = call(verificationContextInput{strings.Repeat("A", 43), f.connection.connection.ConnectionID})
	if code != "denied" || string(body) != "{}" {
		t.Fatal("unknown browser returned identity facts")
	}
	_, e = client.Call(t.Context(), verificationContextRoute, browserServiceRequest[any]{revocationID(), f.station, map[string]string{"browser_secret": f.secret, "connection_id": f.connection.connection.ConnectionID, "subject_id": f.user}})
	if e == nil {
		t.Fatal("client-selected identity extension accepted")
	}
	f.connection.connection.OwnerUserID = revocationID()
	code, body = call(verificationContextInput{f.secret, f.connection.connection.ConnectionID})
	if code != "denied" || string(body) != "{}" {
		t.Fatal("wrong owner returned partial identity")
	}
}

func TestVerificationContextBoundaryClosedRoutesAndMethods(t *testing.T) {
	h := &VerificationContextHTTPHandler{}
	for _, path := range []string{verificationContextRoute + "/", verificationContextRoute + "?extra=x", "/unrelated"} {
		r := httptest.NewRequest("POST", path, &verificationBodyProbe{})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 404 {
			t.Fatal("unknown route reached dependencies")
		}
	}
	r := httptest.NewRequest("GET", verificationContextRoute, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "POST" {
		t.Fatal("wrong method reached dependencies")
	}
	if _, e := NewVerificationContextHTTPHandler(nil, nil); e == nil {
		t.Fatal("missing dependencies enabled current context")
	}
}
