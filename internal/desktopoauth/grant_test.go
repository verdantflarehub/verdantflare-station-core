package desktopoauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type fixtureGrantBrowser struct {
	mu       sync.RWMutex
	identity GrantIdentity
	err      error
}

func (b *fixtureGrantBrowser) ResolveBrowser(_ context.Context, secret string) (GrantIdentity, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if secret != "fixture-browser-only" {
		return GrantIdentity{}, ErrGrantDenied
	}
	return b.identity, b.err
}
func (b *fixtureGrantBrowser) RecheckBrowser(_ context.Context, id string) (GrantIdentity, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if id != b.identity.SessionID {
		return GrantIdentity{}, ErrGrantDenied
	}
	return b.identity, b.err
}

type fixtureGrantConnection struct {
	mu         sync.RWMutex
	connection ConnectionContext
	err        error
}

func (c *fixtureGrantConnection) Current(_ context.Context, id string) (ConnectionContext, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if id != c.connection.ConnectionID {
		return ConnectionContext{}, ErrConnectionDenied
	}
	return c.connection, c.err
}

type grantFixture struct {
	revocationFixture
	flow       *GrantService
	browser    *fixtureGrantBrowser
	connection *fixtureGrantConnection
	verifier   string
	query      string
}

func grantSource() string {
	sum := sha256.Sum256([]byte(revocationID()))
	return hex.EncodeToString(sum[:])
}
func newGrantFixture(t *testing.T) grantFixture {
	t.Helper()
	base := newRevocationFixture(t)
	b := &fixtureGrantBrowser{identity: GrantIdentity{SessionID: revocationID(), StationID: base.station, OrganizationID: base.org, SubjectID: base.user, MappingID: base.mapping, MappingEpoch: 1, Kind: "business_browser", ExpiresAt: time.Now().Add(2 * time.Hour).UTC(), SubjectLabel: "普通成员夹具", OrganizationLabel: "隔离组织"}}
	connection := revocationID()
	c := &fixtureGrantConnection{connection: ConnectionContext{ConnectionID: connection, StationID: base.station, OrganizationID: base.org, OwnerUserID: base.user, DeviceID: "fixture-device", HostProductID: "workbuddy", ScopeID: "workbuddy-b01-v1", Status: "active", Revision: 1, AuthorizationEpoch: 1, Resource: "https://studio.example.invalid/mcp/desktop/" + connection}}
	surface, _ := NewSurface("https://studio.example.invalid")
	flow, err := NewGrantService(base.pool, base.station, surface, b, c)
	if err != nil {
		t.Fatal(err)
	}
	verifier := strings.Repeat("v", 43)
	challenge := sha256.Sum256([]byte(verifier))
	query := url.Values{"client_id": {base.client}, "redirect_uri": {"http://127.0.0.1:49153/oauth/callback"}, "response_type": {"code"}, "state": {"fixture-state"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"}, "resource": {c.connection.Resource}, "scope": {Scope}}.Encode()
	return grantFixture{base, flow, b, c, verifier, query}
}
func (f grantFixture) start(t *testing.T) ConfirmationModel {
	t.Helper()
	out, err := f.flow.Authorize(t.Context(), revocationID(), f.query, "fixture-browser-only", grantSource())
	if err != nil {
		t.Fatal("confirmation failed", err)
	}
	if out.CSRFProof == "" || out.Scope != Scope || out.SubjectLabel != "普通成员夹具" {
		t.Fatal("invalid confirmation model")
	}
	return out
}
func (f grantFixture) allow(t *testing.T) TokenRequest {
	t.Helper()
	m := f.start(t)
	redirect, err := f.flow.Decide(t.Context(), m.RequestID, "fixture-browser-only", "allow", m.CSRFProof, grantSource())
	if err != nil {
		t.Fatal("confirmation decision failed", err)
	}
	u, err := url.Parse(redirect)
	if err != nil || u.Host != "127.0.0.1:49153" || u.Path != "/oauth/callback" || u.Query().Get("state") != "fixture-state" || len(u.Query().Get("code")) != 43 || len(u.Query()) != 2 {
		t.Fatal("callback binding differs")
	}
	return TokenRequest{f.client, u.Query().Get("code"), "http://127.0.0.1:49153/oauth/callback", f.verifier, f.connection.connection.Resource}
}
func (f grantFixture) issue(t *testing.T) GrantToken {
	t.Helper()
	in := f.allow(t)
	out, err := f.flow.Exchange(t.Context(), grantSource(), in)
	if err != nil {
		t.Fatal("exchange failed", err)
	}
	return out
}
func (f grantFixture) tokenState(t *testing.T, token string) string {
	t.Helper()
	hash := sha256.Sum256([]byte(token))
	var state string
	if err := f.pool.QueryRow(t.Context(), `SELECT state FROM station.desktop_credentials WHERE token_hash=$1`, hash[:]).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}

// Real PostgreSQL transactions below use explicitly synthetic browser/provider
// and connection authorities. They do not prove actual login or desktop use.
func TestPersistentGrantConfirmationExchangeAndSecretBoundaries(t *testing.T) {
	f := newGrantFixture(t)
	in := f.allow(t)
	out, err := f.flow.Exchange(t.Context(), grantSource(), in)
	if err != nil || len(out.AccessToken) != 43 || out.TokenType != "Bearer" || out.Scope != Scope || out.ExpiresIn < 7190 || out.ExpiresIn > 7200 {
		t.Fatal("invalid bounded code-only token", err)
	}
	if _, err = f.flow.Exchange(t.Context(), grantSource(), in); err == nil {
		t.Fatal("consumed code replayed token")
	}
	var state string
	var codeHash, tokenHash []byte
	var credentialSession string
	var generation int64
	if err = f.pool.QueryRow(t.Context(), `SELECT a.state,a.code_hash,c.token_hash,c.browser_session_id::text,e.grant_generation
 FROM station.desktop_oauth_authorizations a JOIN station.desktop_credentials c ON c.connection_id=a.connection_id
 JOIN station.desktop_credential_epochs e ON e.station_id=a.station_id AND e.connection_id=a.connection_id`).Scan(&state, &codeHash, &tokenHash, &credentialSession, &generation); err != nil {
		t.Fatal(err)
	}
	if state != "consumed" || len(codeHash) != 32 || len(tokenHash) != 32 || string(codeHash) == in.Code || string(tokenHash) == out.AccessToken || credentialSession != f.browser.identity.SessionID || generation != 1 {
		t.Fatal("secret boundary or generation differs")
	}
	raw, _ := json.Marshal(out)
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	if len(fields) != 4 || fields["refresh_token"] != nil || fields["diagnostics"] != nil {
		t.Fatal("unexpected token output fields")
	}
}

func TestPersistentGrantRejectsProtocolAndLiveBindingChanges(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*grantFixture, *TokenRequest)
	}{
		{"pkce", func(f *grantFixture, r *TokenRequest) { r.Verifier = strings.Repeat("x", 43) }},
		{"callback-port", func(f *grantFixture, r *TokenRequest) { r.RedirectURI = "http://127.0.0.1:49154/oauth/callback" }},
		{"resource", func(f *grantFixture, r *TokenRequest) {
			r.Resource = "https://studio.example.invalid/mcp/desktop/" + revocationID()
		}},
		{"client", func(f *grantFixture, r *TokenRequest) { r.ClientID = strings.Repeat("x", 43) }},
		{"connection-revision", func(f *grantFixture, r *TokenRequest) { f.connection.connection.Revision++ }},
		{"connection-deleted", func(f *grantFixture, r *TokenRequest) { f.connection.connection.Status = "deleted" }},
		{"organization", func(f *grantFixture, r *TokenRequest) { f.browser.identity.OrganizationID = revocationID() }},
		{"mapping-epoch", func(f *grantFixture, r *TokenRequest) { f.browser.identity.MappingEpoch++ }},
		{"administrator-kind", func(f *grantFixture, r *TokenRequest) { f.browser.identity.Kind = "session" }},
		{"expired-provider", func(f *grantFixture, r *TokenRequest) { f.browser.identity.ExpiresAt = time.Now().Add(-time.Second) }},
		{"provider-unavailable", func(f *grantFixture, r *TokenRequest) { f.browser.err = ErrConnectionUnavailable }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			f := newGrantFixture(t)
			in := f.allow(t)
			test.mutate(&f, &in)
			if _, err := f.flow.Exchange(t.Context(), grantSource(), in); err == nil {
				t.Fatal("changed binding accepted")
			}
			var credentials, consumed int
			if err := f.pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM station.desktop_credentials),
 (SELECT count(*) FROM station.desktop_oauth_authorizations WHERE state='consumed')`).Scan(&credentials, &consumed); err != nil || credentials != 0 || consumed != 0 {
				t.Fatal("failed exchange created effects", err)
			}
		})
	}
}

func TestPersistentGrantDecisionRequiresSameBrowserAndSingleCSRF(t *testing.T) {
	f := newGrantFixture(t)
	m := f.start(t)
	ctx := t.Context()
	if _, err := f.flow.Decide(ctx, m.RequestID, "wrong-browser", "allow", m.CSRFProof, grantSource()); err == nil {
		t.Fatal("foreign browser decided")
	}
	if _, err := f.flow.Decide(ctx, m.RequestID, "fixture-browser-only", "allow", strings.Repeat("x", 43), grantSource()); err == nil {
		t.Fatal("wrong CSRF decided")
	}
	redirect, err := f.flow.Decide(ctx, m.RequestID, "fixture-browser-only", "deny", m.CSRFProof, grantSource())
	u, _ := url.Parse(redirect)
	if err != nil || u.Query().Get("error") != "access_denied" || u.Query().Get("state") != "fixture-state" || u.Query().Get("code") != "" {
		t.Fatal("deny redirect differs", err)
	}
	if _, err = f.flow.Decide(ctx, m.RequestID, "fixture-browser-only", "allow", m.CSRFProof, grantSource()); err == nil {
		t.Fatal("CSRF or decision replayed")
	}
	var count int
	if err = f.pool.QueryRow(ctx, `SELECT count(*) FROM station.desktop_oauth_authorizations WHERE code_hash IS NOT NULL`).Scan(&count); err != nil || count != 0 {
		t.Fatal("denial created code", err)
	}
	for _, query := range []string{
		f.query + "&state=duplicate", strings.Replace(f.query, "S256", "plain", 1), strings.Replace(f.query, "127.0.0.1", "localhost", 1),
	} {
		if _, err = f.flow.Authorize(ctx, revocationID(), query, "fixture-browser-only", grantSource()); err == nil {
			t.Fatal("invalid authorization protocol accepted")
		}
	}
}

func TestPersistentGrantConcurrentCodeAndGenerationConsumption(t *testing.T) {
	for _, sameCode := range []bool{true, false} {
		t.Run(map[bool]string{true: "same-code", false: "same-generation"}[sameCode], func(t *testing.T) {
			f := newGrantFixture(t)
			a := f.allow(t)
			b := a
			if !sameCode {
				b = f.allow(t)
			}
			replica, _ := NewGrantService(f.pool, f.station, f.flow.surface, f.browser, f.connection)
			var wg sync.WaitGroup
			results := make(chan error, 2)
			for i, in := range []TokenRequest{a, b} {
				wg.Add(1)
				go func() {
					defer wg.Done()
					s := f.flow
					if i == 1 {
						s = replica
					}
					_, err := s.Exchange(t.Context(), grantSource(), in)
					results <- err
				}()
			}
			wg.Wait()
			close(results)
			accepted, rejected := 0, 0
			for err := range results {
				if err == nil {
					accepted++
				} else {
					var p *ProtocolError
					if errors.As(err, &p) && p.Code == "invalid_grant" {
						rejected++
					} else {
						t.Fatal("unexpected concurrent outcome", err)
					}
				}
			}
			if accepted != 1 || rejected != 1 {
				t.Fatal("parallel exchange was not single use", accepted, rejected)
			}
			var count, consumed int
			if err := f.pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM station.desktop_credentials),
 (SELECT count(*) FROM station.desktop_oauth_authorizations WHERE state='consumed')`).Scan(&count, &consumed); err != nil || count != 1 || consumed != 1 {
				t.Fatal("parallel issuance duplicated state", err)
			}
		})
	}
}

func TestPersistentGrantRotationAndClientSelfRevocation(t *testing.T) {
	f := newGrantFixture(t)
	ctx := t.Context()
	first := f.issue(t)
	second := f.issue(t)
	third := f.issue(t)
	if f.tokenState(t, first.AccessToken) != "current" || f.tokenState(t, second.AccessToken) != "revoked" || f.tokenState(t, third.AccessToken) != "replacement" {
		t.Fatal("replacement lifecycle differs")
	}
	if err := f.flow.RevokeToken(ctx, grantSource(), RevocationRequest{strings.Repeat("x", 43), first.AccessToken, "refresh_token"}); err != nil {
		t.Fatal(err)
	}
	if f.tokenState(t, first.AccessToken) != "current" {
		t.Fatal("other client revoked token")
	}
	for range 2 {
		if err := f.flow.RevokeToken(ctx, grantSource(), RevocationRequest{f.client, third.AccessToken, "unknown_hint"}); err != nil {
			t.Fatal(err)
		}
	}
	if f.tokenState(t, third.AccessToken) != "revoked" || f.tokenState(t, first.AccessToken) != "current" {
		t.Fatal("self revocation affected another grant")
	}
	registration, _ := NewRegistrationService(f.pool, f.station)
	newClient, err := registration.Register(ctx, grantSource(), registrationJSON(t))
	if err != nil {
		t.Fatal(err)
	}
	q, _ := url.ParseQuery(f.query)
	q.Set("client_id", newClient.ClientID)
	f.query = q.Encode()
	f.client = newClient.ClientID
	fourth := f.issue(t)
	if f.tokenState(t, first.AccessToken) != "revoked" || f.tokenState(t, fourth.AccessToken) != "current" {
		t.Fatal("fresh-client real authorization did not replace old grant")
	}
}

func TestPersistentGrantLocalRevocationAndCommitFailure(t *testing.T) {
	for _, mode := range []string{"member", "mapping", "connection", "audit-commit"} {
		t.Run(mode, func(t *testing.T) {
			f := newGrantFixture(t)
			ctx := t.Context()
			in := f.allow(t)
			switch mode {
			case "member":
				if _, err := f.pool.Exec(ctx, `UPDATE station.memberships SET active=false WHERE user_id=$1 AND organization_id=$2`, f.user, f.org); err != nil {
					t.Fatal(err)
				}
			case "mapping":
				if _, err := f.pool.Exec(ctx, `UPDATE station.external_identity_mappings SET active=false,revoked_at=clock_timestamp(),mapping_epoch=mapping_epoch+1 WHERE mapping_id=$1`, f.mapping); err != nil {
					t.Fatal(err)
				}
			case "connection":
				if _, err := f.service.RevokeConnection(ctx, "studio-fixture", ConnectionRevocationRequest{revocationID(), f.station, f.connection.connection.ConnectionID, 2}); err != nil {
					t.Fatal(err)
				}
			case "audit-commit":
				if _, err := f.pool.Exec(ctx, `CREATE FUNCTION station.fail_grant_commit() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN IF NEW.action='credential_issued' THEN RAISE EXCEPTION 'fixture commit failure'; END IF; RETURN NEW; END $$;
 CREATE CONSTRAINT TRIGGER fail_grant_commit AFTER INSERT ON station.desktop_oauth_events DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW EXECUTE FUNCTION station.fail_grant_commit()`); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.flow.Exchange(ctx, grantSource(), in); err == nil {
				t.Fatal("revoked or uncommitted grant returned success")
			}
			var credentials, consumed int
			if err := f.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM station.desktop_credentials),
 (SELECT count(*) FROM station.desktop_oauth_authorizations WHERE state='consumed')`).Scan(&credentials, &consumed); err != nil || credentials != 0 || consumed != 0 {
				t.Fatal("failed issuance leaked state", err)
			}
			if mode == "audit-commit" {
				if _, err := f.pool.Exec(ctx, `DROP TRIGGER fail_grant_commit ON station.desktop_oauth_events`); err != nil {
					t.Fatal(err)
				}
				if _, err := f.flow.Exchange(ctx, grantSource(), in); err != nil {
					t.Fatal("known failed commit could not retry original code", err)
				}
			}
		})
	}
}

func TestPersistentGrantSharedAtomicRateAndInvalidAttempts(t *testing.T) {
	f := newGrantFixture(t)
	ctx := t.Context()
	replica, _ := NewGrantService(f.pool, f.station, f.flow.surface, f.browser, f.connection)
	in := TokenRequest{f.client, "unknown-code", "http://127.0.0.1:49153/oauth/callback", f.verifier, f.connection.connection.Resource}
	for i := range 10 {
		service := f.flow
		if i%2 == 1 {
			service = replica
		}
		if _, err := service.Exchange(ctx, grantSource(), in); errors.Is(err, ErrRateLimited) || err == nil {
			t.Fatal("invalid attempts did not consume full shared client allowance", err)
		}
	}
	source := grantSource()
	for range 11 {
		if _, err := replica.Exchange(ctx, source, in); !errors.Is(err, ErrRateLimited) {
			t.Fatal("exhausted client allowance not shared", err)
		}
	}
	// Refused client attempts must not partially consume the new source bucket.
	in.ClientID = strings.Repeat("z", 43)
	if _, err := replica.Exchange(ctx, source, in); errors.Is(err, ErrRateLimited) || err == nil {
		t.Fatal("partial allowance consumed on refusal", err)
	}
	source = grantSource()
	for range 10 {
		if _, err := f.flow.TokenForm(ctx, source, "application/x-www-form-urlencoded", []byte("bad=form")); errors.Is(err, ErrRateLimited) || err == nil {
			t.Fatal("malformed forms bypassed source allowance", err)
		}
	}
	if _, err := replica.TokenForm(ctx, source, "application/x-www-form-urlencoded", []byte("bad=form")); !errors.Is(err, ErrRateLimited) {
		t.Fatal("malformed source flood not limited", err)
	}
}

func TestGrantIdentityAndDisabledDependencyBoundaries(t *testing.T) {
	p := GrantIdentity{SessionID: revocationID(), StationID: revocationID(), OrganizationID: revocationID(), SubjectID: revocationID(), MappingID: revocationID(), MappingEpoch: 1, Kind: "business_browser", ExpiresAt: time.Now().Add(time.Hour), SubjectLabel: "成员", OrganizationLabel: "组织"}
	if !validGrantIdentity(p, p.StationID) {
		t.Fatal("valid Unicode display labels rejected")
	}
	for _, mutate := range []func(*GrantIdentity){func(p *GrantIdentity) { p.Kind = "mcp" }, func(p *GrantIdentity) { p.MappingEpoch = 0 }, func(p *GrantIdentity) { p.UserRevocationVersion = -1 }, func(p *GrantIdentity) { p.SubjectLabel = "name\nheader" }} {
		bad := p
		mutate(&bad)
		if validGrantIdentity(bad, p.StationID) {
			t.Fatal("invalid grant identity accepted")
		}
	}
	s := &GrantService{station: p.StationID}
	if _, err := s.resolve(t.Context(), "fixture-browser-only", false); !errors.Is(err, ErrConnectionUnavailable) {
		t.Fatal("missing authority did not fail closed", err)
	}
	if _, err := NewGrantService(nil, p.StationID, Surface{}, nil, nil); err == nil {
		t.Fatal("invalid service configuration accepted")
	}
}

func TestPersistentGrantSingleConnectionPoolAndExpiredRecords(t *testing.T) {
	f := newGrantFixture(t)
	ctx := t.Context()
	cfg := f.pool.Config()
	cfg.MaxConns = 1
	small, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer small.Close()
	f.flow, err = NewGrantService(small, f.station, f.flow.surface, f.browser, f.connection)
	if err != nil {
		t.Fatal(err)
	}
	m := f.start(t)
	if _, err = f.flow.Decide(ctx, m.RequestID, "fixture-browser-only", "deny", m.CSRFProof, grantSource()); err != nil {
		t.Fatal("single-connection pool deadlocked", err)
	}
	seed := f.start(t)
	expiredID := revocationID()
	if _, err = f.pool.Exec(ctx, `INSERT INTO station.desktop_oauth_authorizations(authorization_request_id,station_id,connection_id,client_id,
 browser_session_id,identity_snapshot,connection_snapshot,protocol_snapshot,expected_generation,csrf_hash,created_at,expires_at)
 SELECT $1,station_id,connection_id,client_id,browser_session_id,identity_snapshot,connection_snapshot,protocol_snapshot,
 expected_generation,csrf_hash,clock_timestamp()-interval '6 minutes',clock_timestamp()-interval '2 minutes'
 FROM station.desktop_oauth_authorizations WHERE authorization_request_id=$2`, expiredID, seed.RequestID); err != nil {
		t.Fatal(err)
	}
	if _, err = f.flow.Decide(ctx, expiredID, "fixture-browser-only", "allow", seed.CSRFProof, grantSource()); err == nil {
		t.Fatal("expired intent decided")
	}
	code := strings.Repeat("e", 43)
	digest := sha256.Sum256([]byte(code))
	expiredCodeID := revocationID()
	if _, err = f.pool.Exec(ctx, `INSERT INTO station.desktop_oauth_authorizations(authorization_request_id,station_id,connection_id,client_id,
 browser_session_id,identity_snapshot,connection_snapshot,protocol_snapshot,expected_generation,csrf_hash,created_at,expires_at,state,code_hash,code_expires_at)
 SELECT $1,station_id,connection_id,client_id,browser_session_id,identity_snapshot,connection_snapshot,protocol_snapshot,
 expected_generation,csrf_hash,created_at,expires_at,'allowed',$3,clock_timestamp()-interval '1 second'
 FROM station.desktop_oauth_authorizations WHERE authorization_request_id=$2`, expiredCodeID, seed.RequestID, digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err = f.flow.Exchange(ctx, grantSource(), TokenRequest{f.client, code, "http://127.0.0.1:49153/oauth/callback", f.verifier, f.connection.connection.Resource}); err == nil {
		t.Fatal("expired code exchanged")
	}
}

func TestPersistentGrantConnectionQuotaPreservesExistingAuthorizations(t *testing.T) {
	f := newGrantFixture(t)
	ctx := t.Context()
	seed := f.start(t)
	// Twenty explicitly seeded valid-code records exercise the aggregate quota
	// without bypassing browser rate limits in the production consumer.
	for range 20 {
		id := revocationID()
		hash := sha256.Sum256([]byte(id))
		if _, err := f.pool.Exec(ctx, `INSERT INTO station.desktop_oauth_authorizations(authorization_request_id,station_id,connection_id,client_id,
 browser_session_id,identity_snapshot,connection_snapshot,protocol_snapshot,expected_generation,csrf_hash,created_at,expires_at,state,code_hash,code_expires_at)
 SELECT $1,station_id,connection_id,client_id,browser_session_id,identity_snapshot,connection_snapshot,protocol_snapshot,
 expected_generation,csrf_hash,created_at,expires_at,'allowed',$3,clock_timestamp()+interval '60 seconds'
 FROM station.desktop_oauth_authorizations WHERE authorization_request_id=$2`, id, seed.RequestID, hash[:]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.flow.Authorize(ctx, revocationID(), f.query, "fixture-browser-only", grantSource()); !errors.Is(err, ErrRateLimited) {
		t.Fatal("connection quota not enforced", err)
	}
	if _, err := f.flow.Decide(ctx, seed.RequestID, "fixture-browser-only", "allow", seed.CSRFProof, grantSource()); !errors.Is(err, ErrRateLimited) {
		t.Fatal("confirmation bypassed connection quota", err)
	}
	var pending, allowed int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FILTER(WHERE state='pending'),count(*) FILTER(WHERE state='allowed') FROM station.desktop_oauth_authorizations`).Scan(&pending, &allowed); err != nil || pending != 1 || allowed != 20 {
		t.Fatal("quota refusal evicted existing records", err)
	}
}
