package desktopoauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrBrowserIntentConsumed = errors.New("business browser intent already consumed")

// These private models express the approved handoff domain, not a speculative
// Hub wire API. A concrete adapter must map the provider's actual delivered
// authenticated protocol, including idempotent registration/exchange recovery.
type browserProviderIntent struct {
	browserHandoffBinding
	CallbackRef string
	Nonce       string
}
type browserProviderRequest struct {
	RequestRef string
	ExpiresAt  time.Time
}
type browserProviderExchange struct {
	browserProviderIntent
	RequestRef string
	HandoffRef string
	ExchangeID string
}
type browserHandoffProvider interface {
	BrowserProvider
	RegisterIntent(context.Context, browserProviderIntent) (browserProviderRequest, error)
	ExchangeIntent(context.Context, browserProviderExchange) (browserHandoffProof, error)
}

type HandoffRegistration struct {
	ProviderRef, Issuer, RecipientClientRef, CallbackRef string
	// The controlled local-to-external organization relation is never supplied
	// by the browser. The copy in the service is immutable after construction.
	Organizations map[string]string
	Client        BrowserProvider
}

type BrowserHandoffService struct {
	pool      *pgxpool.Pool
	station   string
	providers map[string]HandoffRegistration
}

func NewBrowserHandoffService(pool *pgxpool.Pool, station string, registrations []HandoffRegistration) (*BrowserHandoffService, error) {
	if pool == nil || !connectionIDValid(station) {
		return nil, invalid()
	}
	s := &BrowserHandoffService{pool: pool, station: station, providers: make(map[string]HandoffRegistration, len(registrations))}
	for _, r := range registrations {
		if !contextIdentifier.MatchString(r.ProviderRef) || !opaqueValue(r.Issuer, 256) ||
			!contextIdentifier.MatchString(r.RecipientClientRef) || !contextIdentifier.MatchString(r.CallbackRef) || r.Client == nil {
			return nil, invalid()
		}
		if _, exists := s.providers[r.ProviderRef]; exists {
			return nil, invalid()
		}
		organizations := make(map[string]string, len(r.Organizations))
		for local, external := range r.Organizations {
			if !connectionIDValid(local) || !opaqueValue(external, 256) {
				return nil, invalid()
			}
			organizations[local] = external
		}
		r.Organizations = organizations
		s.providers[r.ProviderRef] = r
	}
	return s, nil
}

type BrowserIntentStart struct {
	IntentID, ProviderRef, OrganizationID, ContextSHA256 string
	BrowserBinding                                       string
	ExpiresAt                                            time.Time
}
type BrowserIntentInfo struct {
	IntentID, ProviderRef, RequestRef string
	ExpiresAt                         time.Time
}
type browserIntentFact struct {
	provider   browserProviderIntent
	context    string
	browser    []byte
	exchangeID string
	requestRef *string
	requestEnd *time.Time
	handoffRef *string
	handoff    []byte
	state      string
	session    *string
}

func intentDigest(value string) bool {
	raw, err := hex.DecodeString(value)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == value
}

func (s *BrowserHandoffService) intent(ctx context.Context, q credentialQuery, id string, locked bool) (browserIntentFact, error) {
	var f browserIntentFact
	b := &f.provider.browserHandoffBinding
	var nonce *string
	query := `SELECT intent_id::text,station_id::text,organization_id::text,provider_ref,issuer,recipient_client_ref,
 external_organization_ref,callback_ref,context_sha256,browser_binding_hash,nonce_value,nonce_hash,
 exchange_id::text,created_at,expires_at,request_ref,request_expires_at,handoff_ref,handoff_hash,state,session_id::text
 FROM station.business_login_intents WHERE station_id=$1 AND intent_id=$2`
	if locked {
		query += ` FOR UPDATE`
	}
	err := q.QueryRow(ctx, query, s.station, id).Scan(&b.IntentID, &b.StationID, &b.LocalOrganizationID, &b.ProviderRef,
		&b.Issuer, &b.RecipientClientRef, &b.ExternalOrganizationRef, &f.provider.CallbackRef, &f.context, &f.browser,
		&nonce, &b.NonceHash, &f.exchangeID, &b.CreatedAt, &b.ExpiresAt, &f.requestRef, &f.requestEnd,
		&f.handoffRef, &f.handoff, &f.state, &f.session)
	if errors.Is(err, pgx.ErrNoRows) {
		return f, ErrGrantDenied
	}
	if err != nil {
		return f, ErrConnectionUnavailable
	}
	if nonce != nil {
		f.provider.Nonce = *nonce
	}
	return f, nil
}

func (s *BrowserHandoffService) registered(f browserIntentFact) (browserHandoffProvider, error) {
	r, ok := s.providers[f.provider.ProviderRef]
	if !ok {
		return nil, ErrConnectionUnavailable
	}
	if r.Issuer != f.provider.Issuer || r.RecipientClientRef != f.provider.RecipientClientRef ||
		r.CallbackRef != f.provider.CallbackRef || r.Organizations[f.provider.LocalOrganizationID] != f.provider.ExternalOrganizationRef {
		return nil, ErrGrantDenied
	}
	client, ok := r.Client.(browserHandoffProvider)
	if !ok || client == nil {
		return nil, ErrConnectionUnavailable
	}
	return client, nil
}

func intentBrowserMatches(f browserIntentFact, binding string) bool {
	if !validBrowserSecret(binding) || len(f.browser) != 32 {
		return false
	}
	hash := sha256.Sum256([]byte(binding))
	return subtle.ConstantTimeCompare(hash[:], f.browser) == 1
}

// Begin consumes an INTERNAL Studio request after its original-browser and
// business-context checks. There is no public route or identity import here.
// Studio persists IntentID before calling, so loss never changes its identity.
func (s *BrowserHandoffService) Begin(ctx context.Context, in BrowserIntentStart) (BrowserIntentInfo, error) {
	var empty BrowserIntentInfo
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	in.ExpiresAt = in.ExpiresAt.UTC().Truncate(time.Microsecond)
	if !connectionIDValid(in.IntentID) || !connectionIDValid(in.OrganizationID) || !intentDigest(in.ContextSHA256) || !validBrowserSecret(in.BrowserBinding) {
		return empty, ErrGrantDenied
	}
	r, ok := s.providers[in.ProviderRef]
	if !ok || r.Organizations[in.OrganizationID] == "" {
		return empty, ErrConnectionUnavailable
	}
	// Missing actual handoff capabilities must not leave a fake ready intent.
	if _, ok := r.Client.(browserHandoffProvider); !ok {
		return empty, ErrConnectionUnavailable
	}
	nonce, nonceHash, err := grantSecret()
	if err != nil {
		return empty, ErrConnectionUnavailable
	}
	exchange, err := grantID()
	if err != nil {
		return empty, ErrConnectionUnavailable
	}
	bindHash := sha256.Sum256([]byte(in.BrowserBinding))
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return empty, ErrConnectionUnavailable
	}
	defer tx.Rollback(context.Background())
	var now time.Time
	if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil {
		return empty, ErrConnectionUnavailable
	}
	if !in.ExpiresAt.After(now) || in.ExpiresAt.After(now.Add(5*time.Minute)) {
		return empty, ErrGrantDenied
	}
	_, err = tx.Exec(ctx, `INSERT INTO station.business_login_intents(intent_id,station_id,organization_id,provider_ref,issuer,
 recipient_client_ref,external_organization_ref,callback_ref,context_sha256,browser_binding_hash,nonce_value,nonce_hash,
 exchange_id,created_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
 ON CONFLICT(intent_id) DO NOTHING`, in.IntentID, s.station, in.OrganizationID, r.ProviderRef, r.Issuer, r.RecipientClientRef,
		r.Organizations[in.OrganizationID], r.CallbackRef, in.ContextSHA256, bindHash[:], nonce, nonceHash, exchange, now, in.ExpiresAt)
	if err != nil {
		return empty, ErrConnectionUnavailable
	}
	f, err := s.intent(ctx, tx, in.IntentID, true)
	if err != nil {
		return empty, err
	}
	if !intentBrowserMatches(f, in.BrowserBinding) || f.context != in.ContextSHA256 || f.provider.ProviderRef != in.ProviderRef ||
		f.provider.LocalOrganizationID != in.OrganizationID || !f.provider.ExpiresAt.Equal(in.ExpiresAt) ||
		(f.state != "registering" && f.state != "pending") || !f.provider.ExpiresAt.After(now) {
		return empty, ErrGrantDenied
	}
	client, err := s.registered(f)
	if err != nil {
		return empty, err
	}
	if tx.Commit(ctx) != nil {
		return empty, ErrConnectionUnavailable
	}
	if f.state == "pending" {
		if f.requestRef == nil || f.requestEnd == nil || !f.requestEnd.After(time.Now()) {
			return empty, ErrGrantDenied
		}
		return BrowserIntentInfo{in.IntentID, in.ProviderRef, *f.requestRef, minTime(f.provider.ExpiresAt, *f.requestEnd).UTC()}, nil
	}
	// Idempotent provider registration uses this stored immutable intent/nonce.
	// The actual adapter must supply those semantics before it can be enabled.
	response, err := client.RegisterIntent(ctx, f.provider)
	if err != nil {
		return empty, ErrConnectionUnavailable
	}
	response.ExpiresAt = response.ExpiresAt.UTC().Truncate(time.Microsecond)
	if !opaqueValue(response.RequestRef, 256) || !response.ExpiresAt.After(time.Now()) || response.ExpiresAt.After(f.provider.ExpiresAt) {
		return empty, ErrGrantDenied
	}
	tx2, err := s.pool.Begin(ctx)
	if err != nil {
		return empty, ErrConnectionUnavailable
	}
	defer tx2.Rollback(context.Background())
	current, err := s.intent(ctx, tx2, in.IntentID, true)
	if err != nil {
		return empty, err
	}
	if !intentBrowserMatches(current, in.BrowserBinding) || current.exchangeID != f.exchangeID ||
		(current.state != "registering" && current.state != "pending") || !current.provider.ExpiresAt.After(time.Now()) {
		return empty, ErrGrantDenied
	}
	if current.state == "pending" {
		// Do not replace the first persisted request with a late concurrent reply.
		if current.requestRef == nil || current.requestEnd == nil || *current.requestRef != response.RequestRef || !current.requestEnd.Equal(response.ExpiresAt) {
			return empty, ErrGrantDenied
		}
	} else {
		requestHash := sha256.Sum256([]byte(response.RequestRef))
		if _, err = tx2.Exec(ctx, `UPDATE station.business_login_intents SET request_ref=$2,request_expires_at=$3,request_hash=$4,state='pending' WHERE intent_id=$1`, in.IntentID, response.RequestRef, response.ExpiresAt, requestHash[:]); err != nil {
			return empty, ErrConnectionUnavailable
		}
	}
	if tx2.Commit(ctx) != nil {
		return empty, ErrConnectionUnavailable
	}
	return BrowserIntentInfo{in.IntentID, in.ProviderRef, response.RequestRef, response.ExpiresAt}, nil
}
