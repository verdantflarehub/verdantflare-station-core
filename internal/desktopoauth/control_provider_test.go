package desktopoauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type controlPKI struct {
	material ControlHandoffTLS
	server   tls.Certificate
	caPEM    []byte
	certPEM  []byte
	keyPEM   []byte
}

func controlTestPKI(t *testing.T) controlPKI {
	t.Helper()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-only-control-ca"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, private)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	leaf := func(serial int64, identity string, usage x509.ExtKeyUsage) (tls.Certificate, []byte, []byte) {
		t.Helper()
		uri, err := url.Parse(identity)
		if err != nil {
			t.Fatal(err)
		}
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cert := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "test-only-service"},
			URIs: []*url.URL{uri}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		der, err := x509.CreateCertificate(rand.Reader, cert, ca, pub, private)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		certPEM, keyPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return pair, certPEM, keyPEM
	}
	server, _, _ := leaf(2, "spiffe://fixture.invalid/control-handoff", x509.ExtKeyUsageServerAuth)
	client, certPEM, keyPEM := leaf(3, "spiffe://fixture.invalid/station-handoff", x509.ExtKeyUsageClientAuth)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("CA rejected")
	}
	digest := sha256.Sum256(server.Certificate[0])
	return controlPKI{ControlHandoffTLS{roots, client, "spiffe://fixture.invalid/control-handoff", []string{hex.EncodeToString(digest[:])}}, server, caPEM, certPEM, keyPEM}
}

func controlTestIntent(t *testing.T) (browserProviderIntent, browserHandoffProof) {
	t.Helper()
	b, proof, now := browserProofFixture(t)
	b.ProviderRef, proof.ProviderRef = controlHandoffProviderRef, controlHandoffProviderRef
	b.CreatedAt = now
	return browserProviderIntent{b, "fixture-callback", proof.Nonce}, proof
}

func controlTestConfig(in browserProviderIntent, material ControlHandoffTLS) ControlHandoffConfig {
	return ControlHandoffConfig{Origin: "https://control.example.invalid", BrowserOrigin: "https://hub.example.invalid", Issuer: in.Issuer,
		RecipientClientRef: in.RecipientClientRef, StationID: in.StationID, CallbackRef: in.CallbackRef,
		Organizations: map[string]string{in.LocalOrganizationID: in.ExternalOrganizationRef},
		TLS:           func() (ControlHandoffTLS, error) { return material, nil }}
}

func controlTestServer(t *testing.T, pki controlPKI, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates[0].URIs) != 1 ||
			r.TLS.PeerCertificates[0].URIs[0].String() != "spiffe://fixture.invalid/station-handoff" {
			t.Error("missing registered client TLS identity")
			w.WriteHeader(403)
			return
		}
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" || len(r.Cookies()) != 0 {
			t.Error("wrong protocol or leaked browser/service bearer")
		}
		handler(w, r)
	}))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{pki.server}, MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pki.material.Roots}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func controlWriteJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(value)
}

func controlRegistrationReply(in browserProviderIntent) map[string]any {
	return map[string]any{"protocol_version": 1, "request_ref": "fixture-request", "expires_at": in.ExpiresAt,
		"browser_url": "https://hub.example.invalid/agent-handoff#request_ref=fixture-request"}
}

func controlProofReply(p browserHandoffProof) controlProofWire {
	return controlProofWire{1, p.Issuer, p.EventRef, p.IntentID, p.ProviderRef, p.RecipientClientRef, p.StationID, p.LocalOrganizationID,
		p.SubjectRef, p.CenterUserRef, p.ExternalOrganizationRef, p.Nonce, p.Active, p.IssuedAt, p.ExpiresAt, p.LoginExpiresAt, p.CheckedAt,
		p.IdentityRevision, p.AuthenticationRef, "1"}
}

func controlStatusReply(p browserHandoffProof) map[string]any {
	return map[string]any{"protocol_version": 1, "active": true, "subject_ref": p.SubjectRef, "center_user_ref": p.CenterUserRef,
		"external_organization_ref": p.ExternalOrganizationRef, "authentication_ref": p.AuthenticationRef, "authentication_epoch": "1",
		"identity_revision": p.IdentityRevision, "checked_at": time.Now().UTC(), "login_expires_at": p.LoginExpiresAt}
}

func TestControlHandoffEpochCanonicalPositiveInt64(t *testing.T) {
	for _, input := range []string{"", "0", "-1", "+1", "01", " 1", "1 ", "1.0", "1e1", "9223372036854775808", "18446744073709551615"} {
		if _, err := controlEpoch(input); !errors.Is(err, ErrGrantDenied) {
			t.Fatal("unsafe epoch accepted", input)
		}
	}
	for _, input := range []string{"1", "9223372036854775807"} {
		if n, err := controlEpoch(input); err != nil || n < 1 {
			t.Fatal("canonical epoch rejected")
		}
	}
}

func TestControlHandoffConfigCopiesOrganizationsAndRejectsUnsafeOrigins(t *testing.T) {
	in, _ := controlTestIntent(t)
	c := controlTestConfig(in, ControlHandoffTLS{})
	p, err := NewControlHandoffProvider(c)
	if err != nil {
		t.Fatal(err)
	}
	c.Organizations[in.LocalOrganizationID] = "changed"
	if !p.intentAllowed(in) {
		t.Fatal("constructor retained mutable map")
	}
	for _, origin := range []string{"http://control.invalid", "https://u:p@control.invalid", "https://control.invalid/", "https://control.invalid?", "https://control.invalid/#x", "https://control.invalid/%2e", "https://control.invalid\\other"} {
		c := controlTestConfig(in, ControlHandoffTLS{})
		c.Origin = origin
		if _, err := NewControlHandoffProvider(c); err == nil {
			t.Fatal("unsafe origin accepted", origin)
		}
	}
}

func TestControlHandoffFileMaterialsStrictAndFresh(t *testing.T) {
	pki := controlTestPKI(t)
	path := filepath.Join(t.TempDir(), "tls.json")
	bundle := map[string]any{"ca_pem": string(pki.caPEM), "certificate_pem": string(pki.certPEM), "private_key_pem": string(pki.keyPEM),
		"server_uri": pki.material.ServerURI, "server_certificate_sha256": pki.material.ServerCertificateSHA256}
	raw, _ := json.Marshal(bundle)
	write := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(raw)
	source := FileControlHandoffTLS(path)
	if material, err := source(); err != nil || !validControlTLS(material) {
		t.Fatal("valid secret bundle rejected")
	}
	for _, bad := range [][]byte{[]byte(`{}`), append(append([]byte(nil), raw...), []byte(`{}`)...),
		bytes.Replace(raw, []byte(`"server_uri":`), []byte(`"unknown":`), 1),
		bytes.Replace(raw, []byte(`"server_uri":`), []byte(`"server_uri":"x","server_uri":`), 1), bytes.Repeat([]byte("x"), (128<<10)+1)} {
		write(bad)
		if _, err := source(); !errors.Is(err, ErrConnectionUnavailable) {
			t.Fatal("invalid rotated bundle accepted")
		}
	}
	write(raw)
	if _, err := source(); err != nil {
		t.Fatal("valid rotation failed")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := source(); !errors.Is(err, ErrConnectionUnavailable) {
		t.Fatal("revoked bundle cached")
	}
	if _, err := FileControlHandoffTLS("relative.json")(); err == nil {
		t.Fatal("relative path accepted")
	}
}

func TestControlHandoffActualV1WireAndOriginalKeys(t *testing.T) {
	in, proof := controlTestIntent(t)
	pki := controlTestPKI(t)
	exchange := browserProviderExchange{in, "fixture-request", "fixture-handoff", revocationID()}
	requests := map[string][]byte{}
	server := controlTestServer(t, pki, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if old := requests[r.URL.Path]; old != nil && !bytes.Equal(old, raw) && !strings.HasSuffix(r.URL.Path, "/check") {
			t.Error("retry changed immutable input")
		}
		requests[r.URL.Path] = raw
		var got map[string]any
		if json.Unmarshal(raw, &got) != nil || got["protocol_version"] != float64(1) || got["recipient_client_ref"] != in.RecipientClientRef || got["station_id"] != in.StationID {
			t.Error("incorrect delivered v1 protocol")
		}
		switch r.URL.Path {
		case "/internal/agent-handoff/v1/intents":
			if len(got) != 11 || got["nonce"] != in.Nonce || got["expected_external_organization_ref"] != in.ExternalOrganizationRef || got["callback_ref"] != in.CallbackRef {
				t.Error("wrong registration wire")
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(controlRegistrationReply(in))
		case "/internal/agent-handoff/v1/exchanges":
			if len(got) != 10 || got["exchange_id"] != exchange.ExchangeID || got["handoff_ref"] != exchange.HandoffRef || got["intent_id"] != in.IntentID || got["nonce"] != in.Nonce {
				t.Error("wrong exchange wire")
			}
			controlWriteJSON(w, controlProofReply(proof))
		case "/internal/agent-handoff/v1/authentications/check":
			if len(got) != 8 || got["authentication_epoch"] != "1" || got["authentication_ref"] != proof.AuthenticationRef || got["subject_ref"] != proof.SubjectRef {
				t.Error("wrong authentication query wire")
			}
			controlWriteJSON(w, controlStatusReply(proof))
		default:
			t.Error("unexpected endpoint")
		}
	})
	c := controlTestConfig(in, pki.material)
	c.Origin = server.URL
	p, err := NewControlHandoffProvider(c)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		registered, err := p.RegisterIntent(context.Background(), in)
		if err != nil || registered.RequestRef != exchange.RequestRef || !registered.ExpiresAt.Equal(in.ExpiresAt) {
			t.Fatal("registration failed", err)
		}
		got, err := p.ExchangeIntent(context.Background(), exchange)
		if err != nil || !reflect.DeepEqual(got, proof) {
			t.Fatal("proof mapping failed", err)
		}
		status, err := p.CheckAuthentication(context.Background(), proof.BrowserAuthentication)
		if err != nil || status.BrowserAuthentication != proof.BrowserAuthentication || !status.Active {
			t.Fatal("live query failed", err)
		}
	}
}

func TestControlHandoffRegistrationRejectsMalformedResponses(t *testing.T) {
	in, _ := controlTestIntent(t)
	pki := controlTestPKI(t)
	good, _ := json.Marshal(controlRegistrationReply(in))
	var reply []byte
	var contentType = "application/json; charset=utf-8"
	var encoding string
	server := controlTestServer(t, pki, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		if encoding != "" {
			w.Header().Set("Content-Encoding", encoding)
		}
		_, _ = w.Write(reply)
	})
	c := controlTestConfig(in, pki.material)
	c.Origin = server.URL
	p, _ := NewControlHandoffProvider(c)
	cases := map[string][]byte{"missing": []byte(`{}`), "null": []byte(`null`), "array": []byte(`[]`),
		"trailing": append(append([]byte(nil), good...), []byte(`{}`)...), "limit": bytes.Repeat([]byte("x"), (16<<10)+1),
		"duplicate":    bytes.Replace(good, []byte(`"protocol_version":1`), []byte(`"protocol_version":1,"protocol_version":1`), 1),
		"case":         bytes.Replace(good, []byte(`"protocol_version"`), []byte(`"Protocol_Version"`), 1),
		"unknown":      bytes.Replace(good, []byte(`"protocol_version"`), []byte(`"extra"`), 1),
		"numeric-type": bytes.Replace(good, []byte(`"protocol_version":1`), []byte(`"protocol_version":"1"`), 1)}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			reply = raw
			if _, err := p.RegisterIntent(context.Background(), in); !errors.Is(err, ErrConnectionUnavailable) {
				t.Fatal("malformed success accepted", err)
			}
		})
	}
	reply = good
	for _, ct := range []string{"text/html", "application/json; charset=latin1", "application/json; extra=x", "application/json; charset=utf-8; charset=utf-8"} {
		contentType = ct
		if _, err := p.RegisterIntent(context.Background(), in); !errors.Is(err, ErrConnectionUnavailable) {
			t.Fatal("bad content type accepted")
		}
	}
	contentType, encoding = "application/json", "gzip"
	if _, err := p.RegisterIntent(context.Background(), in); !errors.Is(err, ErrConnectionUnavailable) {
		t.Fatal("encoded response accepted")
	}
}

func TestControlHandoffRegistrationRejectsBrowserAndExpiryMismatch(t *testing.T) {
	in, _ := controlTestIntent(t)
	pki := controlTestPKI(t)
	var reply map[string]any
	server := controlTestServer(t, pki, func(w http.ResponseWriter, r *http.Request) { controlWriteJSON(w, reply) })
	c := controlTestConfig(in, pki.material)
	c.Origin = server.URL
	p, _ := NewControlHandoffProvider(c)
	for _, change := range []func(map[string]any){
		func(v map[string]any) {
			v["browser_url"] = "https://evil.invalid/agent-handoff#request_ref=fixture-request"
		},
		func(v map[string]any) {
			v["browser_url"] = "https://hub.example.invalid/agent-handoff#request_ref=other"
		},
		func(v map[string]any) {
			v["browser_url"] = "https://hub.example.invalid/agent-handoff?request_ref=fixture-request"
		},
		func(v map[string]any) { v["expires_at"] = time.Now().Add(-time.Second) },
		func(v map[string]any) { v["expires_at"] = in.ExpiresAt.Add(time.Second) },
		func(v map[string]any) { v["request_ref"] = "" },
		func(v map[string]any) { v["protocol_version"] = 2 },
	} {
		reply = controlRegistrationReply(in)
		change(reply)
		if _, err := p.RegisterIntent(context.Background(), in); !errors.Is(err, ErrGrantDenied) {
			t.Fatal("untrusted registration accepted", err)
		}
	}
}

func TestControlHandoffExchangeRejectsProofForgeryAndEpoch(t *testing.T) {
	in, proof := controlTestIntent(t)
	pki := controlTestPKI(t)
	var response controlProofWire
	server := controlTestServer(t, pki, func(w http.ResponseWriter, r *http.Request) { controlWriteJSON(w, response) })
	c := controlTestConfig(in, pki.material)
	c.Origin = server.URL
	p, _ := NewControlHandoffProvider(c)
	exchange := browserProviderExchange{in, "fixture-request", "fixture-handoff", revocationID()}
	mutations := map[string]func(*controlProofWire){
		"epoch-overflow": func(v *controlProofWire) { v.AuthenticationEpoch = "9223372036854775808" },
		"epoch-zero":     func(v *controlProofWire) { v.AuthenticationEpoch = "0" },
		"epoch-padded":   func(v *controlProofWire) { v.AuthenticationEpoch = "01" },
		"issuer":         func(v *controlProofWire) { v.Issuer = "other" },
		"organization":   func(v *controlProofWire) { v.ExternalOrganizationRef = "other" },
		"station":        func(v *controlProofWire) { v.StationID = revocationID() },
		"nonce":          func(v *controlProofWire) { v.Nonce = strings.Repeat("A", 43) },
		"intent":         func(v *controlProofWire) { v.IntentID = revocationID() },
		"inactive":       func(v *controlProofWire) { v.Active = false },
		"expiry":         func(v *controlProofWire) { v.ExpiresAt = v.IssuedAt.Add(61 * time.Second) },
		"stale":          func(v *controlProofWire) { v.CheckedAt = time.Now().Add(-6 * time.Second) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			response = controlProofReply(proof)
			mutate(&response)
			if _, err := p.ExchangeIntent(context.Background(), exchange); !errors.Is(err, ErrGrantDenied) {
				t.Fatal("forged proof accepted", err)
			}
		})
	}
}

func TestControlHandoffStatusLiveRevocationAndRevision(t *testing.T) {
	in, proof := controlTestIntent(t)
	pki := controlTestPKI(t)
	var response map[string]any
	var code int
	var calls int
	server := controlTestServer(t, pki, func(w http.ResponseWriter, r *http.Request) {
		calls++
		if code != 0 {
			w.WriteHeader(code)
			return
		}
		controlWriteJSON(w, response)
	})
	c := controlTestConfig(in, pki.material)
	c.Origin = server.URL
	p, _ := NewControlHandoffProvider(c)
	response = controlStatusReply(proof)
	if _, err := p.CheckAuthentication(context.Background(), proof.BrowserAuthentication); err != nil {
		t.Fatal(err)
	}
	response["identity_revision"] = "new-current-revision"
	status, err := p.CheckAuthentication(context.Background(), proof.BrowserAuthentication)
	if err != nil || status.IdentityRevision != "new-current-revision" || status.BrowserAuthentication == proof.BrowserAuthentication {
		t.Fatal("revision change hidden")
	}
	for _, change := range []func(map[string]any){
		func(v map[string]any) { v["active"] = false }, func(v map[string]any) { v["subject_ref"] = "other" },
		func(v map[string]any) { v["center_user_ref"] = "other" }, func(v map[string]any) { v["external_organization_ref"] = "other" },
		func(v map[string]any) { v["authentication_ref"] = "other" }, func(v map[string]any) { v["authentication_epoch"] = "2" },
		func(v map[string]any) { v["checked_at"] = time.Now().Add(-6 * time.Second) },
		func(v map[string]any) { v["login_expires_at"] = time.Now().Add(-time.Second) },
	} {
		response = controlStatusReply(proof)
		change(response)
		if _, err := p.CheckAuthentication(context.Background(), proof.BrowserAuthentication); !errors.Is(err, ErrGrantDenied) {
			t.Fatal("stale or mismatched status accepted", err)
		}
	}
	code = 403
	if _, err := p.CheckAuthentication(context.Background(), proof.BrowserAuthentication); !errors.Is(err, ErrGrantDenied) || calls != 11 {
		t.Fatal("positive status cached or revocation ignored", calls)
	}
}

func TestControlHandoffRejectsCrossTargetBeforeNetwork(t *testing.T) {
	in, proof := controlTestIntent(t)
	c := controlTestConfig(in, ControlHandoffTLS{})
	called := false
	c.TLS = func() (ControlHandoffTLS, error) { called = true; return ControlHandoffTLS{}, ErrConnectionUnavailable }
	p, _ := NewControlHandoffProvider(c)
	bad := in
	bad.StationID = revocationID()
	if _, err := p.RegisterIntent(context.Background(), bad); !errors.Is(err, ErrGrantDenied) || called {
		t.Fatal("invalid target reached TLS source")
	}
	auth := proof.BrowserAuthentication
	auth.ExternalOrganizationRef = "other"
	if _, err := p.CheckAuthentication(context.Background(), auth); !errors.Is(err, ErrGrantDenied) || called {
		t.Fatal("cross organization reached TLS source")
	}
}

func TestControlHandoffTLSRejectsUnregisteredPeersAndUsesFreshMaterials(t *testing.T) {
	in, _ := controlTestIntent(t)
	pki := controlTestPKI(t)
	var calls atomic.Int64
	server := controlTestServer(t, pki, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		controlWriteJSON(w, controlRegistrationReply(in))
	})
	c := controlTestConfig(in, pki.material)
	c.Origin = server.URL
	material := pki.material
	revoked := false
	var reads int
	c.TLS = func() (ControlHandoffTLS, error) {
		reads++
		if revoked {
			return ControlHandoffTLS{}, errors.New("private-material-details")
		}
		return material, nil
	}
	p, _ := NewControlHandoffProvider(c)
	if _, err := p.RegisterIntent(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*ControlHandoffTLS){
		func(v *ControlHandoffTLS) { v.ServerURI = "spiffe://fixture.invalid/another-service" },
		func(v *ControlHandoffTLS) { v.ServerCertificateSHA256 = []string{strings.Repeat("0", 64)} },
		func(v *ControlHandoffTLS) { v.Roots = x509.NewCertPool() },
		func(v *ControlHandoffTLS) { v.Certificate = pki.server },
	} {
		material = pki.material
		mutate(&material)
		if _, err := p.RegisterIntent(context.Background(), in); !errors.Is(err, ErrConnectionUnavailable) || calls.Load() != 1 {
			t.Fatal("unregistered peer reached HTTP")
		}
	}
	material = pki.material
	revoked = true
	if _, err := p.RegisterIntent(context.Background(), in); err != ErrConnectionUnavailable || strings.Contains(err.Error(), "private-material") || calls.Load() != 1 || reads != 6 {
		t.Fatal("old trust or private error retained")
	}
}

func TestControlHandoffNeverFollowsRedirectsOrEnvironmentProxy(t *testing.T) {
	in, _ := controlTestIntent(t)
	pki := controlTestPKI(t)
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")
	var sinkCalls atomic.Int64
	sink := controlTestServer(t, pki, func(w http.ResponseWriter, r *http.Request) { sinkCalls.Add(1) })
	redirect := false
	server := controlTestServer(t, pki, func(w http.ResponseWriter, r *http.Request) {
		if redirect {
			w.Header().Set("Location", sink.URL+"/collect")
			w.WriteHeader(307)
			return
		}
		controlWriteJSON(w, controlRegistrationReply(in))
	})
	c := controlTestConfig(in, pki.material)
	c.Origin = server.URL
	p, _ := NewControlHandoffProvider(c)
	if _, err := p.RegisterIntent(context.Background(), in); err != nil {
		t.Fatal("environment proxy affected fixed transport", err)
	}
	redirect = true
	if _, err := p.RegisterIntent(context.Background(), in); !errors.Is(err, ErrConnectionUnavailable) || sinkCalls.Load() != 0 {
		t.Fatal("redirect followed")
	}
}

func TestControlHandoffHonorsCancellationAndFailureClasses(t *testing.T) {
	in, _ := controlTestIntent(t)
	pki := controlTestPKI(t)
	code := 200
	server := controlTestServer(t, pki, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(code)
		_, _ = w.Write([]byte("private-response-details"))
	})
	c := controlTestConfig(in, pki.material)
	c.Origin = server.URL
	p, _ := NewControlHandoffProvider(c)
	for _, status := range []int{401, 403, 404, 409, 410, 429, 500, 503} {
		code = status
		_, err := p.RegisterIntent(context.Background(), in)
		expected := ErrConnectionUnavailable
		if status < 429 {
			expected = ErrGrantDenied
		}
		if err != expected || strings.Contains(err.Error(), "private-response") {
			t.Fatal("wrong failure class or body disclosure", status, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.RegisterIntent(ctx, in); err != ErrConnectionUnavailable {
		t.Fatal("cancellation ignored")
	}
}
