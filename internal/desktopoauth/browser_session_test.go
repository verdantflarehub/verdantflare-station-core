package desktopoauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type browserProviderFixture struct {
	calls atomic.Int32
	check func(context.Context, BrowserAuthentication) (BrowserAuthenticationStatus, error)
}

func (p *browserProviderFixture) CheckAuthentication(ctx context.Context, in BrowserAuthentication) (BrowserAuthenticationStatus, error) {
	p.calls.Add(1)
	if p.check != nil {
		return p.check(ctx, in)
	}
	return BrowserAuthenticationStatus{in, true, time.Now().UTC(), time.Now().Add(time.Hour).UTC()}, nil
}

type browserFixture struct {
	revocationFixture
	browser  *BrowserSessionService
	provider *browserProviderFixture
	id       string
	secret   string
}

// Explicit persisted fixtures are not evidence of real provider delivery or
// browser login. There is intentionally no public identity-import method.
func newBrowserFixture(t *testing.T) browserFixture {
	t.Helper()
	return newBrowserFixtureTimes(t, -10*time.Minute, 2*time.Hour, -5*time.Minute)
}

func newBrowserFixtureTimes(t *testing.T, created, expires, seen time.Duration) browserFixture {
	t.Helper()
	f := browserFixture{revocationFixture: newRevocationFixture(t), provider: &browserProviderFixture{}, id: revocationID()}
	var err error
	f.browser, err = NewBrowserSessionService(f.pool, f.station, map[string]BrowserProviderRegistration{
		"fixture-provider": {Issuer: "https://login.example.invalid", RecipientClientRef: "fixture-recipient", Client: f.provider},
	})
	if err != nil {
		t.Fatal(err)
	}
	var hash []byte
	f.secret, hash, err = grantSecret()
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.pool.Exec(t.Context(), `INSERT INTO station.business_browser_sessions(session_id,secret_hash,station_id,
 organization_id,subject_id,mapping_id,mapping_epoch,user_revocation_version,subject_label,organization_label,
 provider_ref,issuer,recipient_client_ref,external_subject_ref,center_user_ref,external_organization_ref,
 authentication_ref,authentication_epoch,identity_revision,handoff_event_ref,login_intent_id,created_at,expires_at,last_seen_at,activated_at)
 VALUES($1,$2,$3,$4,$5,$6,1,0,'普通成员夹具','隔离组织','fixture-provider','https://login.example.invalid',
 'fixture-recipient','fixture-subject','fixture-center-user','fixture-external-org','fixture-authentication',1,'fixture-revision',
 $7,$8,$9,$10,$11,$9)`,
		f.id, hash, f.station, f.org, f.user, f.mapping, revocationID(), revocationID(),
		time.Now().Add(created).UTC(), time.Now().Add(expires).UTC(), time.Now().Add(seen).UTC())
	if err != nil {
		t.Fatal("session fixture insertion failed", err)
	}
	return f
}

func TestBrowserSessionExpiredIdleAndFutureFactsFailBeforeProvider(t *testing.T) {
	for _, scenario := range []struct {
		name                   string
		created, expires, seen time.Duration
	}{
		{"absolute-expired", -time.Hour, -time.Minute, -2 * time.Minute},
		{"idle-expired", -time.Hour, time.Hour, -31 * time.Minute},
		{"future-activity", -time.Hour, time.Hour, time.Minute},
		{"future-created", time.Minute, time.Hour, 2 * time.Minute},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			f := newBrowserFixtureTimes(t, scenario.created, scenario.expires, scenario.seen)
			if _, err := f.browser.ResolveBrowser(t.Context(), f.secret); !errors.Is(err, ErrGrantDenied) {
				t.Fatal("inactive session resolved", err)
			}
			if _, err := f.browser.RecheckBrowser(t.Context(), f.id); !errors.Is(err, ErrGrantDenied) {
				t.Fatal("inactive session internally rechecked", err)
			}
			if f.provider.calls.Load() != 0 {
				t.Fatal("inactive session reached provider")
			}
		})
	}
}

func TestBrowserSessionSecretBoundaries(t *testing.T) {
	for _, secret := range []string{"", "admin-session", revocationID(), strings.Repeat("A", 44), strings.Repeat("A", 42) + "B", strings.Repeat("a", 4097)} {
		if validBrowserSecret(secret) {
			t.Fatal("noncanonical secret accepted")
		}
	}
	secret, hash, err := grantSecret()
	if err != nil || !validBrowserSecret(secret) || len(hash) != 32 {
		t.Fatal("generated secret rejected")
	}
	now := time.Now().UTC()
	activated := now.Add(-time.Hour)
	f := browserSessionFact{created: activated, expires: now.Add(time.Hour), lastSeen: now.Add(-29 * time.Minute), delivery: "active", activated: &activated}
	if !f.active(now) {
		t.Fatal("active boundary rejected")
	}
	f.lastSeen = now.Add(-30 * time.Minute)
	if f.active(now) {
		t.Fatal("idle boundary accepted")
	}
}

func TestBrowserSessionRevalidatesProviderAndSeparatesBrowserActivity(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := t.Context()
	var initial, internal, touched time.Time
	if err := f.pool.QueryRow(ctx, `SELECT last_seen_at FROM station.business_browser_sessions WHERE session_id=$1`, f.id).Scan(&initial); err != nil {
		t.Fatal(err)
	}
	p, err := f.browser.RecheckBrowser(ctx, f.id)
	if err != nil || p.Kind != "business_browser" || p.SubjectID != f.user || p.OrganizationID != f.org || p.MappingID != f.mapping || p.ExpiresAt.After(time.Now().Add(time.Hour)) {
		t.Fatal("internal live identity failed", err)
	}
	if err = f.pool.QueryRow(ctx, `SELECT last_seen_at FROM station.business_browser_sessions WHERE session_id=$1`, f.id).Scan(&internal); err != nil || !initial.Equal(internal) {
		t.Fatal("internal request extended browser idle time")
	}
	if _, err = f.browser.ResolveBrowser(ctx, f.secret); err != nil {
		t.Fatal(err)
	}
	if err = f.pool.QueryRow(ctx, `SELECT last_seen_at FROM station.business_browser_sessions WHERE session_id=$1`, f.id).Scan(&touched); err != nil || !touched.After(internal) || f.provider.calls.Load() != 2 {
		t.Fatal("browser activity or repeated provider check missing")
	}
	for _, bad := range []string{f.id, "administrator-fixture", strings.Repeat("A", 43)} {
		if _, err = f.browser.ResolveBrowser(ctx, bad); !errors.Is(err, ErrGrantDenied) {
			t.Fatal("ID or unrelated credential authenticated browser")
		}
	}
	if f.provider.calls.Load() != 2 {
		t.Fatal("unknown credential reached provider")
	}
}

func TestBrowserSessionRejectsProviderBindingAndFreshnessChanges(t *testing.T) {
	for _, change := range []string{"inactive", "issuer", "recipient", "station", "organization", "subject", "center-user", "external-org", "authentication", "epoch", "revision", "stale", "future", "expired", "unavailable"} {
		t.Run(change, func(t *testing.T) {
			f := newBrowserFixture(t)
			f.provider.check = func(_ context.Context, in BrowserAuthentication) (BrowserAuthenticationStatus, error) {
				out := BrowserAuthenticationStatus{in, true, time.Now(), time.Now().Add(time.Hour)}
				switch change {
				case "inactive":
					out.Active = false
				case "issuer":
					out.Issuer = "https://other.example.invalid"
				case "recipient":
					out.RecipientClientRef = "other"
				case "station":
					out.StationID = revocationID()
				case "organization":
					out.LocalOrganizationID = revocationID()
				case "subject":
					out.SubjectRef = "other"
				case "center-user":
					out.CenterUserRef = "other"
				case "external-org":
					out.ExternalOrganizationRef = "other"
				case "authentication":
					out.AuthenticationRef = "other"
				case "epoch":
					out.AuthenticationEpoch++
				case "revision":
					out.IdentityRevision = "other"
				case "stale":
					out.CheckedAt = time.Now().Add(-6 * time.Second)
				case "future":
					out.CheckedAt = time.Now().Add(6 * time.Second)
				case "expired":
					out.LoginExpiresAt = time.Now().Add(-time.Second)
				case "unavailable":
					return out, errors.New("fixture unavailable")
				}
				return out, nil
			}
			_, err := f.browser.ResolveBrowser(t.Context(), f.secret)
			if err == nil || (change == "unavailable" && !errors.Is(err, ErrConnectionUnavailable)) {
				t.Fatal("changed provider result accepted")
			}
		})
	}
}

func TestBrowserSessionRejectsLocalRevocationAndMissingProvider(t *testing.T) {
	for _, change := range []string{"mapping", "user-version", "membership", "provider-absent", "registration", "concurrent-logout"} {
		t.Run(change, func(t *testing.T) {
			f := newBrowserFixture(t)
			ctx := t.Context()
			switch change {
			case "mapping":
				_, err := f.pool.Exec(ctx, `UPDATE station.external_identity_mappings SET active=false,mapping_epoch=mapping_epoch+1,revision=revision+1,revoked_at=clock_timestamp() WHERE mapping_id=$1`, f.mapping)
				if err != nil {
					t.Fatal(err)
				}
			case "user-version":
				if _, err := f.pool.Exec(ctx, `UPDATE station.users SET revocation_version=revocation_version+1 WHERE user_id=$1`, f.user); err != nil {
					t.Fatal(err)
				}
			case "membership":
				if _, err := f.pool.Exec(ctx, `UPDATE station.memberships SET active=false WHERE user_id=$1 AND organization_id=$2`, f.user, f.org); err != nil {
					t.Fatal(err)
				}
			case "provider-absent":
				f.browser.providers = nil
			case "registration":
				r := f.browser.providers["fixture-provider"]
				r.RecipientClientRef = "other"
				f.browser.providers["fixture-provider"] = r
			case "concurrent-logout":
				f.provider.check = func(ctx context.Context, in BrowserAuthentication) (BrowserAuthenticationStatus, error) {
					if err := f.browser.RevokeBrowser(ctx, f.secret); err != nil {
						return BrowserAuthenticationStatus{}, err
					}
					return BrowserAuthenticationStatus{in, true, time.Now(), time.Now().Add(time.Hour)}, nil
				}
			}
			if _, err := f.browser.ResolveBrowser(ctx, f.secret); err == nil {
				t.Fatal("invalid local authority authenticated")
			}
		})
	}
}

func TestBrowserSessionSinglePoolAndAtomicIdempotentLogout(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := t.Context()
	config := f.pool.Config()
	config.MaxConns = 1
	one, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(one.Close)
	f.browser.pool = one
	f.provider.check = func(ctx context.Context, in BrowserAuthentication) (BrowserAuthenticationStatus, error) {
		var v int
		if err := one.QueryRow(ctx, `SELECT 1`).Scan(&v); err != nil {
			return BrowserAuthenticationStatus{}, err
		}
		return BrowserAuthenticationStatus{in, true, time.Now(), time.Now().Add(time.Hour)}, nil
	}
	if _, err = f.browser.ResolveBrowser(ctx, f.secret); err != nil {
		t.Fatal("single-pool provider lookup starved", err)
	}
	f.browser.providers = nil // a provider outage cannot prevent local cleanup.
	var wg sync.WaitGroup
	results := make(chan error, 4)
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); results <- f.browser.RevokeBrowser(ctx, f.secret) }()
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	var count int
	if err = f.pool.QueryRow(ctx, `SELECT count(*) FROM station.business_browser_events WHERE session_id=$1 AND action='session_revoked'`, f.id).Scan(&count); err != nil || count != 1 {
		t.Fatal("logout audit was not exactly once", err)
	}
	if _, err = f.browser.RecheckBrowser(ctx, f.id); !errors.Is(err, ErrGrantDenied) {
		t.Fatal("revoked browser session remained active")
	}
	if err = f.browser.RevokeBrowser(ctx, strings.Repeat("A", 43)); err != nil {
		t.Fatal("unknown secret cleanup leaked existence")
	}
}

func TestBrowserSessionDatabaseBindingsAndLogoutRollback(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := t.Context()
	for _, fragment := range []string{`issuer='other'`, `mapping_epoch=2`, `expires_at=expires_at+interval '1 minute'`, `last_seen_at=last_seen_at-interval '1 minute'`, `credential_kind='business_mcp'`} {
		if _, err := f.pool.Exec(ctx, `UPDATE station.business_browser_sessions SET `+fragment+` WHERE session_id=$1`, f.id); err == nil {
			t.Fatal("immutable binding changed")
		}
	}
	if _, err := f.pool.Exec(ctx, `CREATE FUNCTION station.reject_browser_fixture_event() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture audit failure'; END; $$; CREATE TRIGGER reject_browser_fixture_event BEFORE INSERT ON station.business_browser_events FOR EACH ROW EXECUTE FUNCTION station.reject_browser_fixture_event()`); err != nil {
		t.Fatal(err)
	}
	if err := f.browser.RevokeBrowser(ctx, f.secret); !errors.Is(err, ErrConnectionUnavailable) {
		t.Fatal("audit failure committed logout")
	}
	hash := sha256.Sum256([]byte(f.secret))
	var revoked bool
	if err := f.pool.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM station.business_browser_sessions WHERE secret_hash=$1`, hash[:]).Scan(&revoked); err != nil || revoked {
		t.Fatal("failed transaction left partial logout")
	}
	if _, err := f.pool.Exec(ctx, `DROP TRIGGER reject_browser_fixture_event ON station.business_browser_events; DROP FUNCTION station.reject_browser_fixture_event()`); err != nil {
		t.Fatal(err)
	}
	if err := f.browser.RevokeBrowser(ctx, f.secret); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE station.business_browser_sessions SET revoked_at=NULL WHERE session_id=$1`, f.id); err == nil {
		t.Fatal("revoked session resurrected")
	}
}

func TestBrowserSessionPersistedAuthorityThroughGrantAndIntrospection(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := t.Context()
	id := revocationID()
	connection := &fixtureGrantConnection{connection: ConnectionContext{ConnectionID: id, StationID: f.station,
		OrganizationID: f.org, OwnerUserID: f.user, DeviceID: "fixture-device", HostProductID: "workbuddy", ScopeID: "workbuddy-b01-v1",
		Status: "active", Revision: 1, AuthorizationEpoch: 1, Resource: "https://studio.example.invalid/mcp/desktop/" + id}}
	surface, _ := NewSurface("https://studio.example.invalid")
	flow, err := NewGrantService(f.pool, f.station, surface, f.browser, connection)
	if err != nil {
		t.Fatal(err)
	}
	verifier := strings.Repeat("v", 43)
	challenge := sha256.Sum256([]byte(verifier))
	query := url.Values{"client_id": {f.client}, "redirect_uri": {"http://127.0.0.1:49153/oauth/callback"},
		"response_type": {"code"}, "state": {"fixture-state"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"}, "resource": {connection.connection.Resource}, "scope": {Scope}}.Encode()
	m, err := flow.Authorize(ctx, revocationID(), query, f.secret, grantSource())
	if err != nil {
		t.Fatal("persisted browser authorization failed", err)
	}
	redirect, err := flow.Decide(ctx, m.RequestID, f.secret, "allow", m.CSRFProof, grantSource())
	if err != nil {
		t.Fatal("persisted browser confirmation failed", err)
	}
	u, err := url.Parse(redirect)
	if err != nil {
		t.Fatal(err)
	}
	token, err := flow.Exchange(ctx, grantSource(), TokenRequest{f.client, u.Query().Get("code"), "http://127.0.0.1:49153/oauth/callback", verifier, connection.connection.Resource})
	if err != nil {
		t.Fatal("persisted browser exchange failed", err)
	}
	input := CredentialIntrospection{Token: token.AccessToken, StationID: f.station, ConnectionID: id, Resource: connection.connection.Resource, ScopeID: connection.connection.ScopeID}
	p, err := flow.Introspect(ctx, input)
	if err != nil || p.SubjectID != f.user || p.OrganizationID != f.org {
		t.Fatal("persisted browser introspection failed", err)
	}
	if f.provider.calls.Load() != 4 {
		t.Fatal("grant stages did not each recheck provider")
	}
	if _, err = f.browser.ResolveBrowser(ctx, token.AccessToken); !errors.Is(err, ErrGrantDenied) {
		t.Fatal("MCP bearer established browser identity")
	}
	if err = f.browser.RevokeBrowser(ctx, f.secret); err != nil {
		t.Fatal(err)
	}
	if _, err = flow.Introspect(ctx, input); !errors.Is(err, ErrGrantDenied) {
		t.Fatal("logout failed to reject derived credential", err)
	}
}
