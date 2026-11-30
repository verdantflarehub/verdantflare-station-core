package desktopoauth

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/verdantflarehub/verdantflare-station-core/internal/strictjson"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
)

// A real mTLS protocol peer plus a real disposable database exercise the
// concrete adapter through the unchanged persistent intent/session services.
// This is not a real Login/Control deployment or WorkBuddy desktop acceptance.
func TestControlHandoffPersistentDomainLifecycle(t *testing.T) {
	original := testdb.New(t)
	station, user, org, mapping := revocationID(), revocationID(), revocationID(), revocationID()
	ctx := t.Context()
	if err := migrations.Apply(ctx, original, station); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO station.users(user_id,username,password_hash,identity_kind,provider_ref,provider_subject_ref)
 VALUES($1,'control-adapter-member',NULL,'federated','verdantflare-center','fixture-subject')`, []any{user}},
		{`INSERT INTO station.organizations(organization_id,name) VALUES($1,'control-adapter-fixture')`, []any{org}},
		{`INSERT INTO station.memberships(user_id,organization_id,role) VALUES($1,$2,'member')`, []any{user, org}},
		{`INSERT INTO station.external_identity_mappings(mapping_id,station_id,provider_ref,external_subject_ref,
 external_organization_ref,directory_revision,local_user_id,local_organization_id)
 VALUES($1,$2,'verdantflare-center','fixture-subject','fixture-external-org','1',$3,$4)`, []any{mapping, station, user, org}},
	} {
		if _, err := original.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	config := original.Config()
	config.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	in, initialProof := controlTestIntent(t)
	in.StationID, in.LocalOrganizationID = station, org
	pki := controlTestPKI(t)
	var mu sync.Mutex
	var registered controlIntentWire
	var proof controlProofWire
	var exchangeID string
	loseFirstExchangeReply := true
	var statusCode atomic.Int64
	var providerCalls atomic.Int64
	server := controlTestServer(t, pki, func(w http.ResponseWriter, r *http.Request) {
		// MaxConns=1 makes any outer identity transaction held during this
		// external call fail the operation instead of hiding pool starvation.
		var one int
		if err := pool.QueryRow(r.Context(), `SELECT 1`).Scan(&one); err != nil {
			t.Error("identity connection held during provider I/O")
			w.WriteHeader(503)
			return
		}
		providerCalls.Add(1)
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/internal/agent-handoff/v1/intents":
			if strictjson.Decode(r.Body, 16<<10, &registered) != nil || registered.StationID != station || registered.LocalOrganizationRef != org {
				t.Error("wrong durable intent")
				w.WriteHeader(400)
				return
			}
			controlWriteJSON(w, map[string]any{"protocol_version": 1, "request_ref": "fixture-request", "expires_at": registered.ExpiresAt,
				"browser_url": "https://hub.example.invalid/agent-handoff#request_ref=fixture-request"})
		case "/internal/agent-handoff/v1/exchanges":
			var request map[string]any
			if json.NewDecoder(r.Body).Decode(&request) != nil || request["nonce"] != registered.Nonce || request["intent_id"] != registered.IntentID || request["handoff_ref"] != "fixture-handoff" {
				t.Error("original registration lost")
				w.WriteHeader(403)
				return
			}
			receivedID, ok := request["exchange_id"].(string)
			if !ok || !connectionIDValid(receivedID) || (exchangeID != "" && receivedID != exchangeID) {
				t.Error("response loss replaced durable exchange ID")
				w.WriteHeader(409)
				return
			}
			exchangeID = receivedID
			if proof.EventID == "" {
				proof = controlProofReply(initialProof)
				now := time.Now().UTC()
				proof.StationID, proof.LocalOrganizationRef, proof.IntentID, proof.Nonce = station, org, registered.IntentID, registered.Nonce
				proof.IssuedAt, proof.ExpiresAt, proof.CheckedAt = now, now.Add(time.Minute), now
			}
			if loseFirstExchangeReply {
				loseFirstExchangeReply = false
				connection, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error("could not exercise accepted-response loss")
					return
				}
				_ = connection.Close()
				return
			}
			controlWriteJSON(w, proof)
		case "/internal/agent-handoff/v1/authentications/check":
			if code := statusCode.Load(); code != 0 {
				w.WriteHeader(int(code))
				return
			}
			controlWriteJSON(w, controlStatusReply(initialProof))
		default:
			w.WriteHeader(404)
		}
	})
	c := controlTestConfig(in, pki.material)
	c.Origin = server.URL
	provider, err := NewControlHandoffProvider(c)
	if err != nil {
		t.Fatal(err)
	}
	flows, err := NewBrowserHandoffService(pool, station, []HandoffRegistration{{ProviderRef: controlHandoffProviderRef,
		Issuer: in.Issuer, RecipientClientRef: in.RecipientClientRef, CallbackRef: in.CallbackRef,
		Organizations: map[string]string{org: in.ExternalOrganizationRef}, Client: provider}})
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := NewBrowserSessionService(pool, station, map[string]BrowserProviderRegistration{controlHandoffProviderRef: {
		Issuer: in.Issuer, RecipientClientRef: in.RecipientClientRef, Client: provider}})
	if err != nil {
		t.Fatal(err)
	}
	secret, _, err := grantSecret()
	if err != nil {
		t.Fatal(err)
	}
	start := BrowserIntentStart{revocationID(), controlHandoffProviderRef, org, strings.Repeat("a", 64), secret,
		time.Now().Add(4 * time.Minute).UTC().Truncate(time.Microsecond)}
	first, err := flows.Begin(ctx, start)
	if err != nil || first.RequestRef != "fixture-request" {
		t.Fatal("concrete provider registration failed", err)
	}
	if repeated, err := flows.Begin(ctx, start); err != nil || repeated != first || providerCalls.Load() != 1 {
		t.Fatal("registered intent repeated external issuance", err)
	}
	complete := BrowserIntentComplete{BrowserIntentReference{start.IntentID, start.ContextSHA256, start.BrowserBinding}, "fixture-handoff"}
	if _, err := flows.Complete(ctx, complete); !errors.Is(err, ErrConnectionUnavailable) {
		t.Fatal("lost accepted response did not remain recoverable", err)
	}
	var beforeRecovery int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM station.business_browser_sessions`).Scan(&beforeRecovery); err != nil || beforeRecovery != 0 {
		t.Fatal("lost response created local session", err)
	}
	delivery, err := flows.Complete(ctx, complete)
	if err != nil || !validBrowserSecret(delivery.Secret) || delivery.State != "pending_delivery" {
		t.Fatal("proof did not create single-use delivery", err)
	}
	if _, err := flows.Complete(ctx, complete); !errors.Is(err, ErrBrowserIntentConsumed) {
		t.Fatal("consumed intent issued again", err)
	}
	identity, err := sessions.ResolveBrowser(ctx, delivery.Secret)
	if err != nil || identity.SubjectID != user || identity.OrganizationID != org || identity.MappingID != mapping || identity.Kind != "business_browser" {
		t.Fatal("real ordinary member did not resolve", err)
	}
	statusCode.Store(403)
	if _, err := sessions.ResolveBrowser(ctx, delivery.Secret); !errors.Is(err, ErrGrantDenied) {
		t.Fatal("upstream revocation ignored", err)
	}
	statusCode.Store(503)
	if _, err := sessions.ResolveBrowser(ctx, delivery.Secret); !errors.Is(err, ErrConnectionUnavailable) {
		t.Fatal("dependency outage granted identity", err)
	}
	if err := sessions.RevokeBrowser(ctx, delivery.Secret); err != nil {
		t.Fatal("provider outage prevented local revocation", err)
	}
	statusCode.Store(0)
	if _, err := sessions.ResolveBrowser(ctx, delivery.Secret); !errors.Is(err, ErrGrantDenied) {
		t.Fatal("local revoked session resurrected", err)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM station.business_browser_sessions`).Scan(&count); err != nil || count != 1 {
		t.Fatal("session duplication", err, count)
	}
	var noncePresent bool
	if err := pool.QueryRow(ctx, `SELECT nonce_value IS NOT NULL FROM station.business_login_intents WHERE intent_id=$1`, start.IntentID).Scan(&noncePresent); err != nil || noncePresent {
		t.Fatal("consumed intent retained nonce", err)
	}
	// The accepted proof really used the persisted nonce, not our unrelated
	// protocol fixture's nonce or a callback-supplied replacement.
	mu.Lock()
	digest := sha256.Sum256([]byte(registered.Nonce))
	mu.Unlock()
	if digest == sha256.Sum256([]byte(in.Nonce)) {
		t.Fatal("service did not create its own durable nonce")
	}
}
