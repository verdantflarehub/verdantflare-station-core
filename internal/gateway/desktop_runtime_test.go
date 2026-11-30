package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/verdantflarehub/verdantflare-station-core/internal/desktopoauth"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/serviceidentity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
)

func runtimeWrite(t *testing.T, path string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil || os.WriteFile(path, raw, 0600) != nil {
		t.Fatal("could not prepare controlled test configuration")
	}
}
func runtimeConfigFixture(t *testing.T, station string) (desktopRuntimeConfig, string) {
	t.Helper()
	dir := t.TempDir()
	c := desktopRuntimeConfig{1, station, "https://studio.example.invalid", "https://studio-internal.example.invalid",
		filepath.Join(dir, "studio-ca.pem"), filepath.Join(dir, "studio-credential.json"),
		desktopControlConfig{"https://control.example.invalid", "https://hub.example.invalid", "fixture-issuer", "station-client", "station-callback", map[string]string{grantFixtureID(): "external-org"}, filepath.Join(dir, "control-tls.json"), ""}}
	return c, filepath.Join(dir, "runtime.json")
}
func TestDesktopRuntimeConfigurationClosedShapeAndFileBoundary(t *testing.T) {
	station := grantFixtureID()
	c, path := runtimeConfigFixture(t, station)
	runtimeWrite(t, path, c)
	if _, err := loadDesktopRuntimeConfig(path, station); err != nil {
		t.Fatal("controlled configuration rejected")
	}
	if directory, err := OpenDesktopBusinessDirectory(station, path); err != nil || directory != nil {
		t.Fatal("unconfigured directory changed legacy startup")
	}
	if _, err := loadDesktopRuntimeConfig(path, grantFixtureID()); err == nil {
		t.Fatal("foreign Station accepted")
	}
	raw, _ := json.Marshal(c)
	for _, invalid := range []string{
		strings.Replace(string(raw), `"schema_version":1`, `"schema_version":2`, 1),
		strings.Replace(string(raw), `"schema_version":1`, `"schema_version":1,"schema_version":1`, 1),
		strings.Replace(string(raw), `"schema_version":1`, `"Schema_version":1`, 1),
		strings.Replace(string(raw), `"schema_version":1,`, ``, 1),
		strings.Replace(string(raw), `"control":{`, `"control":{"extra":true,`, 1),
		strings.Replace(string(raw), `"control":{`, `"extra":true,"control":{`, 1),
		strings.Replace(string(raw), `"studio_ca_file":`, `"studio_ca_file":null,"ignored":`, 1),
		string(raw) + `{}`, strings.Repeat(" ", 64<<10) + string(raw),
	} {
		if os.WriteFile(path, []byte(invalid), 0600) != nil {
			t.Fatal("could not prepare malformed fixture")
		}
		if _, err := loadDesktopRuntimeConfig(path, station); !errors.Is(err, serviceidentity.ErrInvalid) {
			t.Fatal("unclosed configuration accepted or leaked parser error")
		}
	}
	for _, ref := range []string{"relative.json", filepath.Dir(path), filepath.Join(filepath.Dir(path), "missing")} {
		if _, err := loadDesktopRuntimeConfig(ref, station); !errors.Is(err, serviceidentity.ErrInvalid) {
			t.Fatal("unsafe configuration reference accepted")
		}
	}
	c.Control.Organizations = nil
	runtimeWrite(t, path, c)
	if _, err := loadDesktopRuntimeConfig(path, station); err == nil {
		t.Fatal("empty provider organization registry accepted")
	}
}
func TestDesktopRuntimeAbsentDependenciesAndClosedRuntime(t *testing.T) {
	if _, err := OpenDesktopIdentityRuntime(nil, nil, grantFixtureID(), "unused"); err == nil {
		t.Fatal("missing dependencies accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := OpenDesktopIdentityRuntime(ctx, nil, grantFixtureID(), "unused"); err == nil {
		t.Fatal("cancelled initialization accepted")
	}
	var absent *DesktopIdentityRuntime
	absent.Close()
	s := &DesktopIdentityRuntime{handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("closed runtime handled request") })}
	s.Close()
	s.Close()
	for _, runtime := range []*DesktopIdentityRuntime{absent, s} {
		w := httptest.NewRecorder()
		runtime.ServeHTTP(w, httptest.NewRequest("POST", desktopRegisterPath, nil))
		if w.Code != 503 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("closed runtime did not fail safely")
		}
	}
}

type runtimePKI struct {
	server tls.Certificate
	roots  *x509.CertPool
	bundle map[string]any
	caPEM  []byte
}

func runtimeTestPKI(t *testing.T) runtimePKI {
	t.Helper()
	now := time.Now()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "runtime-test-only-ca"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	leaf := func(serial int64, identity string, usage x509.ExtKeyUsage) (tls.Certificate, []byte, []byte) {
		pub, private, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		uri, e := url.Parse(identity)
		if e != nil {
			t.Fatal(e)
		}
		certificate := &x509.Certificate{SerialNumber: big.NewInt(serial), URIs: []*url.URL{uri}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		raw, e := x509.CreateCertificate(rand.Reader, certificate, ca, pub, key)
		if e != nil {
			t.Fatal(e)
		}
		privateRaw, e := x509.MarshalPKCS8PrivateKey(private)
		if e != nil {
			t.Fatal(e)
		}
		certPEM, keyPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateRaw})
		pair, e := tls.X509KeyPair(certPEM, keyPEM)
		if e != nil {
			t.Fatal(e)
		}
		return pair, certPEM, keyPEM
	}
	server, _, _ := leaf(2, "spiffe://fixture.invalid/control-handoff", x509.ExtKeyUsageServerAuth)
	_, clientPEM, clientKey := leaf(3, "spiffe://fixture.invalid/station-handoff", x509.ExtKeyUsageClientAuth)
	root := x509.NewCertPool()
	if !root.AppendCertsFromPEM(caPEM) {
		t.Fatal("fixture CA rejected")
	}
	pin := sha256.Sum256(server.Certificate[0])
	return runtimePKI{server, root, map[string]any{"ca_pem": string(caPEM), "certificate_pem": string(clientPEM), "private_key_pem": string(clientKey),
		"server_uri": "spiffe://fixture.invalid/control-handoff", "server_certificate_sha256": []string{hex.EncodeToString(pin[:])}}, caPEM}
}

// Real PostgreSQL and three TLS legs exercise the production assembler. The
// Studio/Control peers remain explicit fixtures. Member/mapping provisioning
// uses the production management HTTP routes and controlled directory factory;
// this is not real provider deployment or desktop acceptance.
func TestDesktopRuntimeTLSFullIdentityComposition(t *testing.T) {
	ctx := t.Context()
	original := testdb.New(t)
	station := grantFixtureID()
	if migrations.Apply(ctx, original, station) != nil {
		t.Fatal("migrations failed")
	}
	bootstrapIdentity, err := identity.New(original, station, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := bootstrapIdentity.Bootstrap(ctx, "runtime-bootstrap", identity.BootstrapRequest{Username: "runtime-admin-fixture", Password: "runtime-password-fixture", OrganizationName: "runtime-org-fixture"})
	if err != nil {
		t.Fatal("fixture administrator bootstrap failed", err)
	}
	org, user := admin.OrganizationID, ""
	poolConfig := original.Config()
	poolConfig.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	c, path := runtimeConfigFixture(t, station)
	c.Control.Organizations = map[string]string{org: "external-org"}
	c.Control.MemberLookupPath = "/internal/agent-handoff/v1/directory/members/check"
	pki := runtimeTestPKI(t)
	var registered map[string]any
	var registeredMu sync.Mutex
	var providerCalls, studioCalls atomic.Int64
	var denyProvider atomic.Bool
	loginExpiry := time.Now().Add(time.Hour).UTC()
	write := func(w http.ResponseWriter, body any) {
		w.Header().Set("Content-Type", "application/json")
		if json.NewEncoder(w).Encode(body) != nil {
			t.Error("fixture reply failed")
		}
	}
	control := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		providerCalls.Add(1)
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates[0].URIs) != 1 || r.TLS.PeerCertificates[0].URIs[0].String() != "spiffe://fixture.invalid/station-handoff" || r.Header.Get("Authorization") != "" {
			t.Error("wrong provider service identity")
			w.WriteHeader(403)
			return
		}
		// Management mutations deliberately retain their administrator lock
		// while checking the directory. Browser/OAuth calls must release it.
		if r.URL.Path != c.Control.MemberLookupPath {
			var one int
			if pool.QueryRow(r.Context(), "SELECT 1").Scan(&one) != nil {
				t.Error("pool held across browser provider call")
				w.WriteHeader(503)
				return
			}
		}
		if denyProvider.Load() {
			w.WriteHeader(403)
			return
		}
		var in map[string]any
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			w.WriteHeader(400)
			return
		}
		now := time.Now().UTC()
		switch r.URL.Path {
		case c.Control.MemberLookupPath:
			if in["subject_ref"] != "fixture-subject" || in["station_id"] != station || in["target_local_organization_ref"] != org || in["expected_identity_revision"] != "1" || in["callback_ref"] != nil || in["identity_revision"] != nil {
				t.Error("member directory binding lost")
				w.WriteHeader(403)
				return
			}
			write(w, map[string]any{"protocol_version": 1, "provider_ref": "verdantflare-center", "recipient_client_ref": c.Control.RecipientClientRef,
				"station_id": station, "target_local_organization_ref": org, "subject_ref": "fixture-subject", "center_user_ref": "fixture-center-user", "external_organization_ref": "external-org", "identity_revision": "1", "active": true, "checked_at": now})
		case "/internal/agent-handoff/v1/intents":
			registeredMu.Lock()
			registered = in
			registeredMu.Unlock()
			write(w, map[string]any{"protocol_version": 1, "request_ref": "fixture-request", "expires_at": in["expires_at"], "browser_url": "https://hub.example.invalid/agent-handoff#request_ref=fixture-request"})
		case "/internal/agent-handoff/v1/exchanges":
			registeredMu.Lock()
			defer registeredMu.Unlock()
			if registered == nil || in["nonce"] != registered["nonce"] || in["intent_id"] != registered["intent_id"] || in["handoff_ref"] != "fixture-handoff" {
				t.Error("original intent lost")
				w.WriteHeader(403)
				return
			}
			write(w, map[string]any{"protocol_version": 1, "issuer": c.Control.Issuer, "event_id": grantFixtureID(), "intent_id": in["intent_id"], "provider_ref": "verdantflare-center", "recipient_client_ref": c.Control.RecipientClientRef,
				"station_id": station, "target_local_organization_ref": org, "subject_ref": "fixture-subject", "center_user_ref": "fixture-center-user", "external_organization_ref": "external-org", "nonce": in["nonce"], "active": true,
				"issued_at": now, "expires_at": now.Add(time.Minute), "login_expires_at": loginExpiry, "checked_at": now, "identity_revision": "1", "authentication_ref": "fixture-auth", "authentication_epoch": "1"})
		case "/internal/agent-handoff/v1/authentications/check":
			if in["subject_ref"] != "fixture-subject" || in["station_id"] != station || in["authentication_ref"] != "fixture-auth" {
				t.Error("wrong current subject")
				w.WriteHeader(403)
				return
			}
			write(w, map[string]any{"protocol_version": 1, "active": true, "subject_ref": "fixture-subject", "center_user_ref": "fixture-center-user", "external_organization_ref": "external-org", "authentication_ref": "fixture-auth", "authentication_epoch": "1", "identity_revision": "1", "checked_at": now, "login_expires_at": loginExpiry})
		default:
			t.Error("unexpected provider route")
			w.WriteHeader(404)
		}
	}))
	control.Config.ErrorLog = log.New(io.Discard, "", 0)
	control.TLS = &tls.Config{Certificates: []tls.Certificate{pki.server}, MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pki.roots}
	control.StartTLS()
	defer control.Close()
	c.Control.Origin = control.URL
	connection := grantFixtureID()
	resource := c.PublicOrigin + "/mcp/desktop/" + connection
	studioSecret := serviceidentity.SecretPrefix + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{62}, 32))
	studio := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		studioCalls.Add(1)
		if r.URL.Path != "/internal/identity/desktop-connections/context/v1" || r.Header.Get("Authorization") != "Bearer "+studioSecret || r.Header.Get("X-Service-Key-Id") != "core-runtime-fixture" {
			t.Error("wrong Studio service boundary")
			w.WriteHeader(403)
			return
		}
		var in map[string]string
		if json.NewDecoder(r.Body).Decode(&in) != nil || in["station_id"] != station || in["connection_id"] != connection {
			t.Error("wrong original connection")
			w.WriteHeader(403)
			return
		}
		write(w, desktopoauth.ConnectionContext{ConnectionID: connection, StationID: station, OrganizationID: org, OwnerUserID: user, DeviceID: "runtime-fixture", HostProductID: "workbuddy", ScopeID: "workbuddy-b01-v1", Status: "active", Revision: 1, AuthorizationEpoch: 1, Resource: resource})
	}))
	defer studio.Close()
	c.StudioOrigin = studio.URL
	if os.WriteFile(c.StudioCAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: studio.Certificate().Raw}), 0600) != nil {
		t.Fatal("CA write failed")
	}
	runtimeWrite(t, c.StudioCredentialFile, map[string]string{"key_id": "core-runtime-fixture", "secret": studioSecret})
	runtimeWrite(t, c.Control.TLSFile, pki.bundle)
	runtimeWrite(t, path, c)
	// Configuration and material failures must precede any network call or
	// enrollment. Check the actual production constructor, not only its parser.
	for _, badFile := range []struct {
		name string
		path string
	}{
		{"studio-ca", c.StudioCAFile},
		{"studio-credential", c.StudioCredentialFile},
		{"control-tls", c.Control.TLSFile},
	} {
		t.Run("startup-rejects-"+badFile.name, func(t *testing.T) {
			original, err := os.ReadFile(badFile.path)
			if err != nil || os.WriteFile(badFile.path, []byte(`{}`), 0600) != nil {
				t.Fatal("could not prepare invalid material")
			}
			if runtime, err := OpenDesktopIdentityRuntime(ctx, pool, station, path); !errors.Is(err, serviceidentity.ErrInvalid) || runtime != nil {
				t.Fatal("invalid startup material accepted or error leaked")
			}
			if os.WriteFile(badFile.path, original, 0600) != nil {
				t.Fatal("could not restore controlled material")
			}
		})
	}
	wrongStation := c
	wrongStation.StationID = grantFixtureID()
	runtimeWrite(t, path, wrongStation)
	if runtime, err := OpenDesktopIdentityRuntime(ctx, pool, wrongStation.StationID, path); !errors.Is(err, serviceidentity.ErrUnavailable) || runtime != nil {
		t.Fatal("database Station mismatch accepted")
	}
	runtimeWrite(t, path, c)
	t.Run("startup-rejects-unmigrated-pool", func(t *testing.T) {
		unmigrated := testdb.New(t)
		if runtime, err := OpenDesktopIdentityRuntime(ctx, unmigrated, station, path); !errors.Is(err, serviceidentity.ErrUnavailable) || runtime != nil {
			t.Fatal("runtime accepted or migrated an unprepared database")
		}
		var schemaExists bool
		if unmigrated.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='station')").Scan(&schemaExists) != nil || schemaExists {
			t.Fatal("runtime performed an implicit migration")
		}
	})
	runtime, err := OpenDesktopIdentityRuntime(ctx, pool, station, path)
	if err != nil {
		t.Fatal("production composition failed", err)
	}
	defer runtime.Close()
	if providerCalls.Load() != 0 || studioCalls.Load() != 0 {
		t.Fatal("construction made external calls")
	}
	directory, err := OpenDesktopBusinessDirectory(station, path)
	if err != nil || directory == nil {
		t.Fatal("production directory factory failed")
	}
	memberQuery := identity.DirectoryQuery{StationID: station, LocalOrganizationID: org, SubjectRef: "fixture-subject", ExternalOrganizationRef: "external-org", Revision: "1"}
	if member, err := directory.LookupMember(ctx, memberQuery); err != nil || !member.Active || member.DirectoryQuery != memberQuery {
		t.Fatal("production member directory not connected", err)
	}
	denyProvider.Store(true)
	if member, err := directory.LookupMember(ctx, memberQuery); err != nil || member.Active {
		t.Fatal("directory revocation lost")
	}
	denyProvider.Store(false)
	auth, err := identity.New(pool, station, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	business, err := identity.NewBusinessService(auth, map[string]identity.BusinessDirectory{"verdantflare-center": directory})
	if err != nil {
		t.Fatal(err)
	}
	management := &Server{Identity: auth, BusinessIdentity: business, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	manage := func(route, token, key string, body any, want int) []byte {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", route, bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", key)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		management.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("management %s expected %d got %d", route, want, w.Code)
		}
		return w.Body.Bytes()
	}
	memberRequest := identity.BusinessMemberRequest{ProviderRef: "verdantflare-center", ExternalSubjectRef: "fixture-subject", ExternalOrganizationRef: "external-org", DirectoryRevision: "1"}
	beforeManagement := providerCalls.Load()
	manage(membersPath, "", "anonymous-fixture", memberRequest, http.StatusUnauthorized)
	if providerCalls.Load() != beforeManagement {
		t.Fatal("anonymous administration reached provider")
	}
	denyProvider.Store(true)
	manage(membersPath, admin.AccessToken, "member-fixture", memberRequest, http.StatusForbidden)
	denyProvider.Store(false)
	var member identity.BusinessMember
	if json.Unmarshal(manage(membersPath, admin.AccessToken, "member-fixture", memberRequest, http.StatusCreated), &member) != nil || member.Role != "member" || member.OrganizationID != org || member.UserID == admin.UserID || member.UserID == "" {
		t.Fatal("production directory member provisioning failed")
	}
	user = member.UserID
	var mapped identity.ExternalMapping
	mapRequest := identity.ExternalMappingRequest{BusinessMemberRequest: memberRequest, LocalMemberRef: user}
	if json.Unmarshal(manage(mappingsPath, admin.AccessToken, "mapping-fixture", mapRequest, http.StatusCreated), &mapped) != nil || mapped.UserID != user || mapped.OrganizationID != org || !mapped.Active || mapped.Revision != 1 || mapped.MappingID == "" {
		t.Fatal("production directory mapping creation failed")
	}
	// An idempotent replay must still consult today's directory; it may not
	// bypass a revocation with a previously successful operation receipt.
	denyProvider.Store(true)
	manage(membersPath, admin.AccessToken, "member-fixture", memberRequest, http.StatusForbidden)
	manage(mappingsPath, admin.AccessToken, "mapping-fixture", mapRequest, http.StatusForbidden)
	denyProvider.Store(false)
	registry, _ := serviceidentity.New(pool, station, "core")
	clientSecret := serviceidentity.SecretPrefix + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{63}, 32))
	digest, _ := serviceidentity.DigestSecret(clientSecret)
	paths := []string{desktopRegisterPath, desktopRevokeConnectionPath, desktopGrantPrefix + "authorize", desktopGrantPrefix + "decision", desktopGrantPrefix + "token", desktopGrantPrefix + "revoke", desktopIntrospectPath, desktopLocatePath, contentCredentialResolvePath, "/internal/identity/desktop-verifications/context/v1"}
	for _, op := range []string{"begin", "complete", "resolve", "revoke", "cancel", "recover", "native-context"} {
		paths = append(paths, "/internal/identity/business-browser/v1/"+op)
	}
	routes := []serviceidentity.Route{}
	for _, route := range paths {
		routes = append(routes, serviceidentity.Route{Method: "POST", Path: route})
	}
	if registry.Enroll(ctx, serviceidentity.Enrollment{KeyID: "studio-runtime-fixture", Digest: digest, NotBefore: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), Routes: routes}) != nil {
		t.Fatal("fixture service registration failed")
	}
	core := httptest.NewTLSServer(runtime)
	defer core.Close()
	roots := x509.NewCertPool()
	roots.AddCert(core.Certificate())
	client, err := serviceidentity.NewClient(core.URL, "core", roots, func() (string, string, error) { return "studio-runtime-fixture", clientSecret, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	type envelope struct {
		Code string          `json:"code"`
		Body json.RawMessage `json:"body"`
	}
	browserCall := func(op string, input any, want string) json.RawMessage {
		t.Helper()
		raw, e := client.Call(ctx, "/internal/identity/business-browser/v1/"+op, map[string]any{"request_id": grantFixtureID(), "station_id": station, "input": input})
		var out envelope
		if e != nil || json.Unmarshal(raw, &out) != nil || out.Code != want {
			t.Fatalf("browser %s expected %s got %s", op, want, out.Code)
		}
		return out.Body
	}
	intent, binding := grantFixtureID(), base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{64}, 32))
	contextHash := strings.Repeat("a", 64)
	browserCall("begin", map[string]any{"intent_id": intent, "provider_ref": "verdantflare-center", "organization_id": org, "context_sha256": contextHash, "browser_binding": binding, "expires_at": time.Now().Add(4 * time.Minute).UTC()}, "ok")
	ref := map[string]any{"intent_id": intent, "context_sha256": contextHash, "browser_binding": binding, "handoff_ref": "fixture-handoff"}
	var delivered struct {
		SessionID string `json:"session_id"`
		Secret    string `json:"secret"`
	}
	if json.Unmarshal(browserCall("complete", ref, "ok"), &delivered) != nil || delivered.Secret == "" {
		t.Fatal("session delivery missing")
	}
	var identity desktopoauth.GrantIdentity
	if json.Unmarshal(browserCall("resolve", map[string]string{"browser_secret": delivered.Secret}, "ok"), &identity) != nil || identity.SubjectID != user || identity.OrganizationID != org {
		t.Fatal("wrong composed browser identity")
	}
	var native desktopoauth.NativeBrowserContext
	if json.Unmarshal(browserCall("native-context", map[string]string{"browser_secret": delivered.Secret}, "ok"), &native) != nil || native.GrantIdentity != identity || native.ProviderRef != "verdantflare-center" || native.Issuer != c.Control.Issuer || native.RecipientClientRef != c.Control.RecipientClientRef || native.ExternalOrganizationRef != "external-org" || native.IdentityRevision != "1" || !native.ValidUntil.After(native.CheckedAt) || native.ValidUntil.Sub(native.CheckedAt) > 2*time.Second {
		t.Fatal("composed native context lost current identity or provider binding")
	}
	registerRaw, err := client.Call(ctx, desktopRegisterPath, map[string]any{"request_id": grantFixtureID(), "station_id": station, "source_rate_key": strings.Repeat("b", 64), "metadata": map[string]any{"client_name": "runtime WorkBuddy fixture", "redirect_uris": []string{"http://127.0.0.1:49152/oauth/callback"}, "grant_types": []string{"authorization_code"}, "response_types": []string{"code"}, "token_endpoint_auth_method": "none"}})
	var registeredClient oauthProxyTestEnvelope
	var registration struct {
		ClientID string `json:"client_id"`
	}
	if err != nil || json.Unmarshal(registerRaw, &registeredClient) != nil || registeredClient.Status != 201 || json.Unmarshal(registeredClient.Body, &registration) != nil || registration.ClientID == "" {
		t.Fatal("composed registration failed")
	}
	verifier := strings.Repeat("v", 43)
	challenge := sha256.Sum256([]byte(verifier))
	query := url.Values{"client_id": {registration.ClientID}, "redirect_uri": {"http://127.0.0.1:49153/oauth/callback"}, "response_type": {"code"}, "state": {"fixture-state"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"}, "resource": {resource}, "scope": {"vf:mcp"}}.Encode()
	grantCall := func(op string, in any, status int) oauthProxyTestEnvelope {
		t.Helper()
		raw, e := client.Call(ctx, desktopGrantPrefix+op, in)
		var out oauthProxyTestEnvelope
		if e != nil || json.Unmarshal(raw, &out) != nil || out.Status != status {
			t.Fatalf("grant %s expected %d got %d", op, status, out.Status)
		}
		return out
	}
	authorized := grantCall("authorize", map[string]any{"request_id": grantFixtureID(), "station_id": station, "query": query, "browser_session_ref": delivered.Secret, "source_rate_key": strings.Repeat("c", 64)}, 200)
	var confirmation desktopoauth.ConfirmationModel
	if json.Unmarshal(authorized.Body, &confirmation) != nil || confirmation.CSRFProof == "" {
		t.Fatal("composed confirmation missing")
	}
	decision := grantCall("decision", map[string]any{"request_id": grantFixtureID(), "authorization_request_id": confirmation.RequestID, "browser_session_ref": delivered.Secret, "decision": "allow", "csrf_proof": confirmation.CSRFProof, "source_rate_key": strings.Repeat("d", 64)}, 302)
	if decision.Redirect == nil {
		t.Fatal("callback missing")
	}
	callback, err := url.Parse(*decision.Redirect)
	if err != nil || callback.Query().Get("state") != "fixture-state" {
		t.Fatal("wrong callback")
	}
	tokenEnvelope := grantCall("token", map[string]any{"request_id": grantFixtureID(), "station_id": station, "source_rate_key": strings.Repeat("e", 64), "form": map[string]string{"grant_type": "authorization_code", "client_id": registration.ClientID, "code": callback.Query().Get("code"), "redirect_uri": "http://127.0.0.1:49153/oauth/callback", "code_verifier": verifier, "resource": resource}}, 200)
	var token desktopoauth.GrantToken
	if json.Unmarshal(tokenEnvelope.Body, &token) != nil || token.AccessToken == "" {
		t.Fatal("token missing")
	}
	introspect := desktopoauth.CredentialIntrospection{Token: token.AccessToken, StationID: station, ConnectionID: connection, Resource: resource, ScopeID: "workbuddy-b01-v1"}
	raw, err := client.Call(ctx, desktopIntrospectPath, introspect)
	var principal desktopoauth.CredentialPrincipal
	if err != nil || json.Unmarshal(raw, &principal) != nil || principal.SubjectID != user || principal.OrganizationID != org || principal.ConnectionID != connection {
		t.Fatal("composed credential identity changed")
	}
	raw, err = client.Call(ctx, "/internal/identity/desktop-verifications/context/v1", map[string]any{"request_id": grantFixtureID(), "station_id": station, "input": map[string]string{"browser_secret": delivered.Secret, "connection_id": connection}})
	var verified envelope
	if err != nil || json.Unmarshal(raw, &verified) != nil || verified.Code != "ok" {
		t.Fatal("composed verification unavailable")
	}
	for _, route := range paths {
		probe := &trackedOAuthBody{Reader: strings.NewReader(`{"do_not_read":true}`)}
		request := httptest.NewRequest("POST", route, probe)
		request.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
		w := httptest.NewRecorder()
		runtime.ServeHTTP(w, request)
		if w.Code != 401 || probe.reads != 0 {
			t.Fatal("composed route skipped service authentication", route, w.Code)
		}
	}
	// A valid secret with only a different route cannot open these handlers.
	limitedSecret := serviceidentity.SecretPrefix + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{65}, 32))
	limitedDigest, _ := serviceidentity.DigestSecret(limitedSecret)
	if registry.Enroll(ctx, serviceidentity.Enrollment{KeyID: "studio-limited-fixture", Digest: limitedDigest, NotBefore: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(5 * time.Minute), Routes: []serviceidentity.Route{{Method: "POST", Path: desktopRegisterPath}}}) != nil {
		t.Fatal("limited fixture registration failed")
	}
	for _, route := range []string{desktopIntrospectPath, "/internal/identity/business-browser/v1/begin", "/internal/identity/business-browser/v1/native-context", "/internal/identity/desktop-verifications/context/v1"} {
		probe := &trackedOAuthBody{Reader: strings.NewReader(`{"do_not_read":true}`)}
		request := httptest.NewRequest("POST", route, probe)
		request.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
		request.Header.Set("Authorization", "Bearer "+limitedSecret)
		request.Header.Set("X-Service-Key-Id", "studio-limited-fixture")
		w := httptest.NewRecorder()
		runtime.ServeHTTP(w, request)
		if w.Code != 401 || probe.reads != 0 {
			t.Fatal("composed route ignored service route scope", route, w.Code)
		}
	}
	for _, route := range []string{"/identity/admin/external-mappings/v1", desktopRegisterPath + "/", desktopRegisterPath + "?x=y", desktopRegisterPath + "?"} {
		w := httptest.NewRecorder()
		runtime.ServeHTTP(w, httptest.NewRequest("POST", route, nil))
		if w.Code != 404 || w.Header().Get("Location") != "" {
			t.Fatal("runtime crossed route boundary", w.Code)
		}
	}
	wrongScope := introspect
	wrongScope.ScopeID = "different-scope"
	wrongScopeJSON, _ := json.Marshal(wrongScope)
	wrongScopeRequest, _ := http.NewRequestWithContext(ctx, "POST", core.URL+desktopIntrospectPath, bytes.NewReader(wrongScopeJSON))
	wrongScopeRequest.Header.Set("Authorization", "Bearer "+clientSecret)
	wrongScopeRequest.Header.Set("X-Service-Key-Id", "studio-runtime-fixture")
	wrongScopeRequest.Header.Set("Content-Type", "application/json")
	wrongScopeReply, err := core.Client().Do(wrongScopeRequest)
	if err != nil {
		t.Fatal("scope rejection transport failed")
	}
	wrongScopeReply.Body.Close()
	if wrongScopeReply.StatusCode != 400 {
		t.Fatal("composed introspection did not reject unsupported scope")
	}
	wrongConnection := introspect
	wrongConnection.ConnectionID = grantFixtureID()
	wrongConnection.Resource = c.PublicOrigin + "/mcp/desktop/" + wrongConnection.ConnectionID
	if _, err := client.Call(ctx, desktopIntrospectPath, wrongConnection); !errors.Is(err, serviceidentity.ErrDenied) {
		t.Fatal("composed introspection accepted another connection")
	}
	credential, err := os.ReadFile(c.StudioCredentialFile)
	if err != nil || os.Remove(c.StudioCredentialFile) != nil {
		t.Fatal("Studio credential withdrawal failed")
	}
	studioBefore := studioCalls.Load()
	if _, err := client.Call(ctx, desktopIntrospectPath, introspect); !errors.Is(err, serviceidentity.ErrUnavailable) || studioCalls.Load() != studioBefore {
		t.Fatal("withdrawn Studio credential was cached or ignored")
	}
	if os.WriteFile(c.StudioCredentialFile, credential, 0600) != nil {
		t.Fatal("Studio credential restore failed")
	}
	denyProvider.Store(true)
	browserCall("native-context", map[string]string{"browser_secret": delivered.Secret}, "denied")
	if _, err := client.Call(ctx, desktopIntrospectPath, introspect); !errors.Is(err, serviceidentity.ErrDenied) {
		t.Fatal("provider revocation ignored")
	}
	denyProvider.Store(false)
	if os.Remove(c.Control.TLSFile) != nil {
		t.Fatal("material withdrawal failed")
	}
	browserCall("resolve", map[string]string{"browser_secret": delivered.Secret}, "unavailable")
	browserCall("native-context", map[string]string{"browser_secret": delivered.Secret}, "unavailable")
	if providerCalls.Load() == 0 || studioCalls.Load() == 0 {
		t.Fatal("real transport legs were not exercised")
	}
	runtime.Close()
	runtime.Close()
	w := httptest.NewRecorder()
	runtime.ServeHTTP(w, httptest.NewRequest("POST", desktopRegisterPath, nil))
	if w.Code != 503 {
		t.Fatal("closed runtime accepted work")
	}
	var one int
	if pool.QueryRow(ctx, "SELECT 1").Scan(&one) != nil {
		t.Fatal("runtime closed borrowed database pool")
	}
	runtimeWrite(t, c.Control.TLSFile, pki.bundle)
	c.StationID = grantFixtureID()
	runtimeWrite(t, path, c)
	if _, err := OpenDesktopIdentityRuntime(ctx, pool, station, path); err == nil {
		t.Fatal("foreign runtime configuration accepted")
	}
}
