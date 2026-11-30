package desktopoauth

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type handoffProviderFixture struct {
	mu               sync.Mutex
	registered       map[string]browserProviderIntent
	exchanged        map[string]browserHandoffProof
	exchangeIDs      []string
	registerCalls    int
	failExchangeOnce bool
	forceEvent       string
	mutate           func(*browserHandoffProof)
	afterExchange    func(context.Context) error
	pool             *pgxpool.Pool
}

func (p *handoffProviderFixture) poolCheck(ctx context.Context) error {
	if p.pool == nil {
		return nil
	}
	var one int
	return p.pool.QueryRow(ctx, `SELECT 1`).Scan(&one)
}
func (p *handoffProviderFixture) RegisterIntent(ctx context.Context, in browserProviderIntent) (browserProviderRequest, error) {
	if err := p.poolCheck(ctx); err != nil {
		return browserProviderRequest{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.registerCalls++
	if previous, ok := p.registered[in.IntentID]; ok {
		if previous.Nonce != in.Nonce || previous.Issuer != in.Issuer || previous.LocalOrganizationID != in.LocalOrganizationID {
			return browserProviderRequest{}, ErrGrantDenied
		}
	} else {
		p.registered[in.IntentID] = in
	}
	return browserProviderRequest{"fixture-request-" + in.IntentID, in.ExpiresAt}, nil
}
func (p *handoffProviderFixture) ExchangeIntent(ctx context.Context, in browserProviderExchange) (browserHandoffProof, error) {
	if err := p.poolCheck(ctx); err != nil {
		return browserHandoffProof{}, err
	}
	p.mu.Lock()
	p.exchangeIDs = append(p.exchangeIDs, in.ExchangeID)
	if p.failExchangeOnce {
		p.failExchangeOnce = false
		p.mu.Unlock()
		return browserHandoffProof{}, errors.New("fixture response lost")
	}
	original, ok := p.registered[in.IntentID]
	if !ok || original.Nonce != in.Nonce || in.RequestRef != "fixture-request-"+in.IntentID {
		p.mu.Unlock()
		return browserHandoffProof{}, ErrGrantDenied
	}
	proof, ok := p.exchanged[in.ExchangeID]
	if !ok {
		now := time.Now().UTC()
		event := revocationID()
		if p.forceEvent != "" {
			event = p.forceEvent
		}
		proof = browserHandoffProof{BrowserAuthentication: BrowserAuthentication{ProviderRef: in.ProviderRef, Issuer: in.Issuer,
			RecipientClientRef: in.RecipientClientRef, StationID: in.StationID, LocalOrganizationID: in.LocalOrganizationID,
			SubjectRef: "fixture-subject", CenterUserRef: "fixture-center-user", ExternalOrganizationRef: in.ExternalOrganizationRef,
			AuthenticationRef: "fixture-authentication", AuthenticationEpoch: 1, IdentityRevision: "fixture-revision"},
			ProtocolVersion: "1", EventRef: event, IntentID: in.IntentID, Nonce: in.Nonce, Active: true, IssuedAt: now,
			ExpiresAt: minTime(now.Add(time.Minute), in.ExpiresAt), LoginExpiresAt: now.Add(time.Hour)}
		p.exchanged[in.ExchangeID] = proof
	}
	proof.CheckedAt = time.Now().UTC()
	mutate, after := p.mutate, p.afterExchange
	p.mu.Unlock()
	if mutate != nil {
		mutate(&proof)
	}
	if after != nil {
		if err := after(ctx); err != nil {
			return browserHandoffProof{}, err
		}
	}
	return proof, nil
}
func (p *handoffProviderFixture) CheckAuthentication(ctx context.Context, in BrowserAuthentication) (BrowserAuthenticationStatus, error) {
	if err := p.poolCheck(ctx); err != nil {
		return BrowserAuthenticationStatus{}, err
	}
	return BrowserAuthenticationStatus{in, true, time.Now().UTC(), time.Now().Add(time.Hour).UTC()}, nil
}

type handoffFixture struct {
	revocationFixture
	flow     *BrowserHandoffService
	browser  *BrowserSessionService
	provider *handoffProviderFixture
	start    BrowserIntentStart
}

func newHandoffFixture(t *testing.T) handoffFixture {
	t.Helper()
	f := handoffFixture{revocationFixture: newRevocationFixture(t), provider: &handoffProviderFixture{registered: map[string]browserProviderIntent{}, exchanged: map[string]browserHandoffProof{}}}
	secret, _, err := grantSecret()
	if err != nil {
		t.Fatal(err)
	}
	f.start = BrowserIntentStart{revocationID(), "fixture-provider", f.org, strings.Repeat("a", 64), secret, time.Now().Add(4 * time.Minute).UTC().Truncate(time.Microsecond)}
	f.flow, err = NewBrowserHandoffService(f.pool, f.station, []HandoffRegistration{{ProviderRef: "fixture-provider", Issuer: "https://login.example.invalid", RecipientClientRef: "fixture-recipient", CallbackRef: "fixture-callback", Organizations: map[string]string{f.org: "fixture-external-org"}, Client: f.provider}})
	if err != nil {
		t.Fatal(err)
	}
	f.browser, err = NewBrowserSessionService(f.pool, f.station, map[string]BrowserProviderRegistration{"fixture-provider": {Issuer: "https://login.example.invalid", RecipientClientRef: "fixture-recipient", Client: f.provider}})
	if err != nil {
		t.Fatal(err)
	}
	return f
}
func (f handoffFixture) reference() BrowserIntentReference {
	return BrowserIntentReference{f.start.IntentID, f.start.ContextSHA256, f.start.BrowserBinding}
}
func (f handoffFixture) completeInput() BrowserIntentComplete {
	return BrowserIntentComplete{f.reference(), "fixture-handoff"}
}
func (f handoffFixture) begin(t *testing.T) {
	t.Helper()
	if _, err := f.flow.Begin(t.Context(), f.start); err != nil {
		t.Fatal("intent registration failed", err)
	}
}
func (f handoffFixture) complete(t *testing.T) BrowserSessionDelivery {
	t.Helper()
	f.begin(t)
	out, err := f.flow.Complete(t.Context(), f.completeInput())
	if err != nil {
		t.Fatal("proof consumption failed", err)
	}
	return out
}
func (f handoffFixture) sessionCount(t *testing.T) int {
	t.Helper()
	var count int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM station.business_browser_sessions`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestBrowserIntentDurableRegistrationAndImmutableRetry(t *testing.T) {
	f := newHandoffFixture(t)
	ctx := t.Context()
	first, err := f.flow.Begin(ctx, f.start)
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.flow.Begin(ctx, f.start)
	if err != nil || first != second {
		t.Fatal("idempotent begin changed original intent", err)
	}
	if first.ExpiresAt.Location() != time.UTC || second.ExpiresAt.Location() != time.UTC {
		t.Fatal("intent expiry was not canonical UTC")
	}
	if f.provider.registerCalls != 1 {
		t.Fatal("already registered intent repeated provider operation")
	}
	for _, field := range []string{"binding", "context", "organization", "expiry"} {
		in := f.start
		switch field {
		case "binding":
			in.BrowserBinding = strings.Repeat("A", 43)
		case "context":
			in.ContextSHA256 = strings.Repeat("b", 64)
		case "organization":
			in.OrganizationID = revocationID()
		case "expiry":
			in.ExpiresAt = in.ExpiresAt.Add(time.Second)
		}
		if _, err = f.flow.Begin(ctx, in); err == nil {
			t.Fatal("same intent ID accepted different binding")
		}
	}
	if f.sessionCount(t) != 0 {
		t.Fatal("registration established browser identity")
	}
	var raw, hash []byte
	if err = f.pool.QueryRow(ctx, `SELECT browser_binding_hash,nonce_hash FROM station.business_login_intents WHERE intent_id=$1`, f.start.IntentID).Scan(&raw, &hash); err != nil || len(raw) != 32 || len(hash) != 32 {
		t.Fatal("binding digests missing")
	}
}

func TestBrowserIntentSingleConsumptionAndPossessionActivation(t *testing.T) {
	f := newHandoffFixture(t)
	f.begin(t)
	ctx := t.Context()
	var wg sync.WaitGroup
	outputs := make(chan BrowserSessionDelivery, 5)
	results := make(chan error, 5)
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := f.flow.Complete(ctx, f.completeInput())
			outputs <- out
			results <- err
		}()
	}
	wg.Wait()
	close(outputs)
	close(results)
	var successes int
	for err := range results {
		if err == nil {
			successes++
		} else if !errors.Is(err, ErrBrowserIntentConsumed) {
			t.Fatal("unexpected concurrent exchange error", err)
		}
	}
	var delivery BrowserSessionDelivery
	for out := range outputs {
		if out.Secret != "" {
			if delivery.Secret != "" {
				t.Fatal("more than one secret returned")
			}
			delivery = out
		}
	}
	if successes != 1 || f.sessionCount(t) != 1 || !validBrowserSecret(delivery.Secret) || delivery.State != "pending_delivery" {
		t.Fatal("single-use delivery failed")
	}
	if _, err := f.browser.RecheckBrowser(ctx, delivery.SessionID); !errors.Is(err, ErrGrantDenied) {
		t.Fatal("internal ID activated undelivered session")
	}
	p, err := f.browser.ResolveBrowser(ctx, delivery.Secret)
	if err != nil || p.SubjectID != f.user || p.OrganizationID != f.org {
		t.Fatal("cookie possession did not activate original session", err)
	}
	if _, err = f.browser.RecheckBrowser(ctx, delivery.SessionID); err != nil {
		t.Fatal(err)
	}
	if out, err := f.flow.Complete(ctx, f.completeInput()); !errors.Is(err, ErrBrowserIntentConsumed) || out.Secret != "" {
		t.Fatal("completed exchange exported another secret")
	}
	var nonce, handoff, request *string
	if err = f.pool.QueryRow(ctx, `SELECT nonce_value,handoff_ref,request_ref FROM station.business_login_intents WHERE intent_id=$1`, f.start.IntentID).Scan(&nonce, &handoff, &request); err != nil || nonce != nil || handoff != nil || request != nil {
		t.Fatal("consumed intent retained recoverable challenge or locators")
	}
	for _, query := range []string{
		`UPDATE station.business_login_intents SET context_sha256=repeat('b',64) WHERE intent_id=$1`,
		`UPDATE station.business_login_intents SET state='pending' WHERE intent_id=$1`,
		`DELETE FROM station.business_login_intents WHERE intent_id=$1`,
	} {
		if _, err = f.pool.Exec(ctx, query, f.start.IntentID); err == nil {
			t.Fatal("database permitted binding rewrite or consumed intent revival")
		}
	}
	if _, err = f.pool.Exec(ctx, `UPDATE station.business_browser_sessions SET delivery_state='pending_delivery',activated_at=NULL WHERE session_id=$1`, delivery.SessionID); err == nil {
		t.Fatal("database permitted active delivery to revert")
	}
	if _, err = f.pool.Exec(ctx, `UPDATE station.business_browser_sessions SET delivery_expires_at=delivery_expires_at+interval '1 minute' WHERE session_id=$1`, delivery.SessionID); err == nil {
		t.Fatal("database permitted delivery deadline extension")
	}
}

func TestBrowserIntentLostExchangeResponseRecoversSameTransaction(t *testing.T) {
	f := newHandoffFixture(t)
	f.begin(t)
	f.provider.failExchangeOnce = true
	if _, err := f.flow.Complete(t.Context(), f.completeInput()); !errors.Is(err, ErrConnectionUnavailable) {
		t.Fatal("lost provider response reported success")
	}
	wrong := f.completeInput()
	wrong.HandoffRef = "other-handoff"
	if _, err := f.flow.Complete(t.Context(), wrong); !errors.Is(err, ErrGrantDenied) {
		t.Fatal("exchange accepted different handoff on retry")
	}
	out, err := f.flow.Complete(t.Context(), f.completeInput())
	if err != nil || out.Secret == "" || f.sessionCount(t) != 1 {
		t.Fatal("same-exchange recovery failed", err)
	}
	if len(f.provider.exchangeIDs) != 2 || f.provider.exchangeIDs[0] != f.provider.exchangeIDs[1] {
		t.Fatal("provider recovery changed exchange identity")
	}
}

func TestBrowserIntentRejectsProofForgeryAndLiveMemberRevocation(t *testing.T) {
	for _, scenario := range []string{"nonce", "organization", "expired", "unmapped-subject", "member-revoked"} {
		t.Run(scenario, func(t *testing.T) {
			f := newHandoffFixture(t)
			f.begin(t)
			if scenario == "member-revoked" {
				f.provider.afterExchange = func(ctx context.Context) error {
					_, err := f.pool.Exec(ctx, `UPDATE station.memberships SET active=false WHERE user_id=$1 AND organization_id=$2`, f.user, f.org)
					return err
				}
			} else {
				f.provider.mutate = func(p *browserHandoffProof) {
					switch scenario {
					case "nonce":
						p.Nonce = strings.Repeat("A", 43)
					case "organization":
						p.LocalOrganizationID = revocationID()
					case "expired":
						p.ExpiresAt = time.Now().Add(-time.Second)
					case "unmapped-subject":
						p.SubjectRef = "other"
					}
				}
			}
			if _, err := f.flow.Complete(t.Context(), f.completeInput()); !errors.Is(err, ErrGrantDenied) {
				t.Fatal("invalid proof or member accepted", err)
			}
			if f.sessionCount(t) != 0 {
				t.Fatal("denied handoff created browser identity")
			}
		})
	}
}

func TestBrowserIntentAuditFailureRollsBackAndEventReplayIsRejected(t *testing.T) {
	f := newHandoffFixture(t)
	f.begin(t)
	ctx := t.Context()
	if _, err := f.pool.Exec(ctx, `CREATE FUNCTION station.reject_browser_exchange_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture audit failure'; END; $$; CREATE TRIGGER reject_browser_exchange_audit BEFORE INSERT ON station.business_browser_events FOR EACH ROW EXECUTE FUNCTION station.reject_browser_exchange_audit()`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.flow.Complete(ctx, f.completeInput()); !errors.Is(err, ErrConnectionUnavailable) || f.sessionCount(t) != 0 {
		t.Fatal("audit failure left partial session")
	}
	if _, err := f.pool.Exec(ctx, `DROP TRIGGER reject_browser_exchange_audit ON station.business_browser_events; DROP FUNCTION station.reject_browser_exchange_audit()`); err != nil {
		t.Fatal(err)
	}
	out, err := f.flow.Complete(ctx, f.completeInput())
	if err != nil || out.Secret == "" {
		t.Fatal("same intent failed after rollback", err)
	}
	var event string
	if err = f.pool.QueryRow(ctx, `SELECT handoff_event_ref FROM station.business_browser_sessions WHERE session_id=$1`, out.SessionID).Scan(&event); err != nil {
		t.Fatal(err)
	}
	f.start.IntentID = revocationID()
	f.provider.forceEvent = event
	f.begin(t)
	if _, err = f.flow.Complete(ctx, f.completeInput()); !errors.Is(err, ErrGrantDenied) || f.sessionCount(t) != 1 {
		t.Fatal("provider event replay created second session", err)
	}
}

func TestBrowserIntentUndeliveredRecoveryNeverRevokesActiveSession(t *testing.T) {
	f := newHandoffFixture(t)
	ctx := t.Context()
	first := f.complete(t)
	for range 2 {
		out, err := f.flow.RevokeUndelivered(ctx, f.reference())
		if err != nil || out.Secret != "" || out.State != "restart_required" {
			t.Fatal("lost delivery was not cleaned up", err)
		}
	}
	if _, err := f.browser.ResolveBrowser(ctx, first.Secret); !errors.Is(err, ErrGrantDenied) {
		t.Fatal("undelivered secret resurrected revoked session")
	}
	f.start.IntentID = revocationID()
	second := f.complete(t)
	if _, err := f.browser.ResolveBrowser(ctx, second.Secret); err != nil {
		t.Fatal(err)
	}
	if out, err := f.flow.RevokeUndelivered(ctx, f.reference()); !errors.Is(err, ErrBrowserIntentConsumed) || out.State != "active" || out.Secret != "" {
		t.Fatal("active delivery recovery returned wrong status")
	}
	if _, err := f.browser.RecheckBrowser(ctx, second.SessionID); err != nil {
		t.Fatal("delivery recovery revoked active session", err)
	}
	if err := f.flow.Cancel(ctx, f.reference()); !errors.Is(err, ErrBrowserIntentConsumed) {
		t.Fatal("cancel changed consumed intent")
	}
}

func TestBrowserIntentCancellationWinsAgainstInFlightProof(t *testing.T) {
	f := newHandoffFixture(t)
	f.begin(t)
	ctx := t.Context()
	entered, release := make(chan struct{}), make(chan struct{})
	f.provider.afterExchange = func(ctx context.Context) error {
		close(entered)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	result := make(chan error, 1)
	go func() { _, err := f.flow.Complete(ctx, f.completeInput()); result <- err }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("exchange never started")
	}
	if err := f.flow.Cancel(ctx, f.reference()); err != nil {
		close(release)
		t.Fatal(err)
	}
	close(release)
	if err := <-result; !errors.Is(err, ErrGrantDenied) || f.sessionCount(t) != 0 {
		t.Fatal("cancelled intent consumed in-flight proof", err)
	}
	if err := f.flow.Cancel(ctx, f.reference()); err != nil {
		t.Fatal("cancel was not idempotent", err)
	}
	if _, err := f.flow.Begin(ctx, f.start); !errors.Is(err, ErrGrantDenied) {
		t.Fatal("cancelled intent revived")
	}
}

func TestBrowserIntentSinglePoolProviderReentryAndActivationRecoveryRace(t *testing.T) {
	f := newHandoffFixture(t)
	ctx := t.Context()
	config := f.pool.Config()
	config.MaxConns = 1
	one, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(one.Close)
	f.flow.pool = one
	f.browser.pool = one
	f.provider.pool = one
	delivery := f.complete(t)
	activation, recovery := make(chan error, 1), make(chan error, 1)
	go func() { _, err := f.browser.ResolveBrowser(ctx, delivery.Secret); activation <- err }()
	go func() { _, err := f.flow.RevokeUndelivered(ctx, f.reference()); recovery <- err }()
	a, r := <-activation, <-recovery
	if a == nil {
		if !errors.Is(r, ErrBrowserIntentConsumed) {
			t.Fatal("activation did not protect active session", r)
		}
		if _, err = f.browser.RecheckBrowser(ctx, delivery.SessionID); err != nil {
			t.Fatal(err)
		}
	} else {
		if !errors.Is(a, ErrGrantDenied) || r != nil {
			t.Fatal("recovery race had inconsistent outcome", a, r)
		}
		if _, err = f.browser.RecheckBrowser(ctx, delivery.SessionID); !errors.Is(err, ErrGrantDenied) {
			t.Fatal("recovered session stayed active")
		}
	}
}
