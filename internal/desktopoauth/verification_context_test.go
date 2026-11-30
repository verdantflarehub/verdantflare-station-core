package desktopoauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type verificationContextFixture struct {
	browserFixture
	grants     *GrantService
	connection *fixtureGrantConnection
}

func newVerificationContextFixture(t *testing.T) verificationContextFixture {
	t.Helper()
	f := verificationContextFixture{browserFixture: newBrowserFixture(t)}
	id := revocationID()
	f.connection = &fixtureGrantConnection{connection: ConnectionContext{ConnectionID: id, StationID: f.station, OrganizationID: f.org, OwnerUserID: f.user, DeviceID: "fixture-device", HostProductID: "workbuddy", ScopeID: "workbuddy-b01-v1", Status: "active", Revision: 1, AuthorizationEpoch: 1, Resource: "https://studio.example.invalid/mcp/desktop/" + id}}
	surface, _ := NewSurface("https://studio.example.invalid")
	var e error
	f.grants, e = NewGrantService(f.pool, f.station, surface, f.browser, f.connection)
	if e != nil {
		t.Fatal(e)
	}
	return f
}

func (f verificationContextFixture) issue(t *testing.T) GrantToken {
	t.Helper()
	verifier := strings.Repeat("v", 43)
	challenge := sha256.Sum256([]byte(verifier))
	// Reuse only the protocol preparation of an explicit fixture. Identity is
	// resolved by the real durable BrowserSessionService in this test chain.
	query := url.Values{"client_id": {f.client}, "redirect_uri": {"http://127.0.0.1:49153/oauth/callback"}, "response_type": {"code"}, "state": {"fixture-state"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"}, "resource": {f.connection.connection.Resource}, "scope": {Scope}}.Encode()
	m, e := f.grants.Authorize(t.Context(), revocationID(), query, f.secret, grantSource())
	if e != nil {
		t.Fatal(e)
	}
	redirect, e := f.grants.Decide(t.Context(), m.RequestID, f.secret, "allow", m.CSRFProof, grantSource())
	if e != nil {
		t.Fatal(e)
	}
	u, e := url.Parse(redirect)
	if e != nil {
		t.Fatal(e)
	}
	out, e := f.grants.Exchange(t.Context(), grantSource(), TokenRequest{f.client, u.Query().Get("code"), "http://127.0.0.1:49153/oauth/callback", verifier, f.connection.connection.Resource})
	if e != nil {
		t.Fatal(e)
	}
	return out
}

func TestVerificationContextRealBrowserAndCredentialChanges(t *testing.T) {
	f := newVerificationContextFixture(t)
	ctx := t.Context()
	read := func() VerificationContextResult {
		t.Helper()
		out, e := f.grants.VerificationContext(ctx, f.secret, f.connection.connection.ConnectionID)
		if e != nil || len(out.IdentitySHA256) != 64 || out.SubjectID != f.user || out.MappingID != f.mapping || out.ConnectionRevision != 1 || !out.ValidUntil.After(out.CheckedAt) || out.ValidUntil.After(out.CheckedAt.Add(2*time.Second)) {
			t.Fatal("current verification facts not returned", e)
		}
		return out
	}
	empty := read()
	if again := read(); again.IdentitySHA256 != empty.IdentitySHA256 {
		t.Fatal("browser activity/observation time changed a stable digest")
	}
	var epochs, credentials int
	if e := f.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM station.desktop_credential_epochs),(SELECT count(*) FROM station.desktop_credentials)`).Scan(&epochs, &credentials); e != nil || epochs != 0 || credentials != 0 {
		t.Fatal("read created credential or issuance state", e)
	}
	token := f.issue(t)
	issued := read()
	if issued.IdentitySHA256 == empty.IdentitySHA256 {
		t.Fatal("issuance did not change credential context")
	}
	if e := f.grants.RevokeToken(ctx, grantSource(), RevocationRequest{ClientID: f.client, Token: token.AccessToken}); e != nil {
		t.Fatal(e)
	}
	revoked := read()
	if revoked.IdentitySHA256 == issued.IdentitySHA256 || read().IdentitySHA256 != revoked.IdentitySHA256 {
		t.Fatal("revocation context cached or unstable")
	}
	if f.provider.calls.Load() < 8 {
		t.Fatal("provider not rechecked per operation")
	}
}

func TestVerificationContextRejectsIdentityConnectionAndMappingChanges(t *testing.T) {
	f := newVerificationContextFixture(t)
	ctx := t.Context()
	for _, secret := range []string{f.id, "admin-session", strings.Repeat("A", 43)} {
		if _, e := f.grants.VerificationContext(ctx, secret, f.connection.connection.ConnectionID); !errors.Is(e, ErrGrantDenied) {
			t.Fatal("unrelated identity authenticated verification", e)
		}
	}
	before := f.connection.connection
	for _, mutate := range []func(*ConnectionContext){func(c *ConnectionContext) { c.OwnerUserID = revocationID() }, func(c *ConnectionContext) { c.OrganizationID = revocationID() }, func(c *ConnectionContext) { c.Status = "deleted" }, func(c *ConnectionContext) { c.HostProductID = "codex" }} {
		f.connection.connection = before
		mutate(&f.connection.connection)
		if _, e := f.grants.VerificationContext(ctx, f.secret, before.ConnectionID); !errors.Is(e, ErrGrantDenied) {
			t.Fatal("wrong connection escaped ownership/context validation", e)
		}
	}
	f.connection.connection = before
	if _, e := f.pool.Exec(ctx, `UPDATE station.external_identity_mappings SET active=false,mapping_epoch=mapping_epoch+1,revision=revision+1,revoked_at=clock_timestamp() WHERE mapping_id=$1`, f.mapping); e != nil {
		t.Fatal(e)
	}
	if _, e := f.grants.VerificationContext(ctx, f.secret, before.ConnectionID); !errors.Is(e, ErrGrantDenied) {
		t.Fatal("revoked mapping retained a verification snapshot", e)
	}
}

type verificationConnectionFixture struct {
	pool       *pgxpool.Pool
	connection ConnectionContext
	calls      int
	change     bool
}

func (f *verificationConnectionFixture) Current(ctx context.Context, _ string) (ConnectionContext, error) {
	f.calls++
	var one int
	if f.pool != nil {
		if e := f.pool.QueryRow(ctx, "SELECT 1").Scan(&one); e != nil {
			return ConnectionContext{}, e
		}
	}
	out := f.connection
	if f.change && f.calls == 2 {
		out.Revision++
	}
	return out, nil
}

func TestVerificationContextExternalChecksReleaseSinglePoolAndRecheckConnection(t *testing.T) {
	f := newVerificationContextFixture(t)
	ctx := t.Context()
	cfg := f.pool.Config()
	cfg.MaxConns = 1
	one, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(one.Close)
	f.browser.pool, f.grants.pool = one, one
	connection := &verificationConnectionFixture{pool: one, connection: f.connection.connection}
	f.grants.connections = connection
	f.provider.check = func(ctx context.Context, in BrowserAuthentication) (BrowserAuthenticationStatus, error) {
		var n int
		if e := one.QueryRow(ctx, "SELECT 1").Scan(&n); e != nil {
			return BrowserAuthenticationStatus{}, e
		}
		return BrowserAuthenticationStatus{in, true, time.Now().UTC(), time.Now().Add(time.Hour).UTC()}, nil
	}
	if _, e = f.grants.VerificationContext(ctx, f.secret, connection.connection.ConnectionID); e != nil {
		t.Fatal("verification held a pool lease during an external check", e)
	}
	connection.calls, connection.change = 0, true
	if _, e = f.grants.VerificationContext(ctx, f.secret, connection.connection.ConnectionID); !errors.Is(e, ErrGrantDenied) {
		t.Fatal("two different connection revisions formed one snapshot", e)
	}
}

func TestVerificationContextCredentialMutationDuringProviderCheckRejectsSnapshot(t *testing.T) {
	f := newVerificationContextFixture(t)
	token := f.issue(t)
	f.provider.calls.Store(0)
	f.provider.check = func(ctx context.Context, in BrowserAuthentication) (BrowserAuthenticationStatus, error) {
		if f.provider.calls.Load() == 2 {
			if e := f.grants.RevokeToken(ctx, grantSource(), RevocationRequest{ClientID: f.client, Token: token.AccessToken}); e != nil {
				return BrowserAuthenticationStatus{}, e
			}
		}
		return BrowserAuthenticationStatus{in, true, time.Now().UTC(), time.Now().Add(time.Hour).UTC()}, nil
	}
	if _, e := f.grants.VerificationContext(t.Context(), f.secret, f.connection.connection.ConnectionID); !errors.Is(e, ErrConnectionUnavailable) {
		t.Fatal("credential set changed during external checks but snapshot survived", e)
	}
}

func TestVerificationContextReplacementAndOriginalBrowserLogoutDuringRead(t *testing.T) {
	f := newVerificationContextFixture(t)
	ctx := t.Context()
	f.issue(t)
	one, e := f.grants.VerificationContext(ctx, f.secret, f.connection.connection.ConnectionID)
	if e != nil {
		t.Fatal(e)
	}
	f.issue(t)
	two, e := f.grants.VerificationContext(ctx, f.secret, f.connection.connection.ConnectionID)
	if e != nil || one.IdentitySHA256 == two.IdentitySHA256 {
		t.Fatal("replacement did not change context", e)
	}
	var candidates int
	if e := f.pool.QueryRow(ctx, `SELECT count(*) FROM station.desktop_credentials WHERE state IN ('current','replacement')`).Scan(&candidates); e != nil || candidates != 2 {
		t.Fatal("fixture did not exercise current plus replacement", e)
	}
	// A different real persisted browser for the same member can inspect the
	// connection, but cannot take ownership of either old browser's credential.
	secret, hash, e := grantSecret()
	if e != nil {
		t.Fatal(e)
	}
	_, e = f.pool.Exec(ctx, `INSERT INTO station.business_browser_sessions(session_id,secret_hash,station_id,
 organization_id,subject_id,mapping_id,mapping_epoch,user_revocation_version,subject_label,organization_label,
 provider_ref,issuer,recipient_client_ref,external_subject_ref,center_user_ref,external_organization_ref,
 authentication_ref,authentication_epoch,identity_revision,handoff_event_ref,login_intent_id,created_at,expires_at,last_seen_at,activated_at)
 SELECT $1,$2,station_id,organization_id,subject_id,mapping_id,mapping_epoch,user_revocation_version,subject_label,organization_label,
 provider_ref,issuer,recipient_client_ref,external_subject_ref,center_user_ref,external_organization_ref,
 authentication_ref,authentication_epoch,identity_revision,$3,$4,created_at,expires_at,last_seen_at,activated_at
 FROM station.business_browser_sessions WHERE session_id=$5`, revocationID(), hash, revocationID(), revocationID(), f.id)
	if e != nil {
		t.Fatal(e)
	}
	before, e := f.grants.VerificationContext(ctx, secret, f.connection.connection.ConnectionID)
	if e != nil {
		t.Fatal(e)
	}
	f.provider.calls.Store(0)
	f.provider.check = func(ctx context.Context, in BrowserAuthentication) (BrowserAuthenticationStatus, error) {
		// Current browser -> original current/replacement browsers -> current
		// browser again. Logout here changes no credential row, so the final
		// local session recheck is necessary to avoid a false usable flag.
		if f.provider.calls.Load() == 4 {
			if e := f.browser.RevokeBrowser(ctx, f.secret); e != nil {
				return BrowserAuthenticationStatus{}, e
			}
		}
		return BrowserAuthenticationStatus{in, true, time.Now().UTC(), time.Now().Add(time.Hour).UTC()}, nil
	}
	after, e := f.grants.VerificationContext(ctx, secret, f.connection.connection.ConnectionID)
	if e != nil || before.IdentitySHA256 == after.IdentitySHA256 {
		t.Fatal("original browser logout escaped context", e)
	}
	f.provider.check = nil
	stable, e := f.grants.VerificationContext(ctx, secret, f.connection.connection.ConnectionID)
	if e != nil || stable.IdentitySHA256 != after.IdentitySHA256 {
		t.Fatal("logout result was not stable", e)
	}
}
