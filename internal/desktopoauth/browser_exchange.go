package desktopoauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type BrowserIntentReference struct {
	IntentID, ContextSHA256, BrowserBinding string
}
type BrowserIntentComplete struct {
	BrowserIntentReference
	HandoffRef string
}
type BrowserSessionDelivery struct {
	SessionID string
	// This value is returned ONCE over the authenticated internal service
	// response, for an HttpOnly cookie. Never return it in a URL or diagnostic.
	Secret    string
	ExpiresAt time.Time
	State     string
}

func intentReferenceMatches(f browserIntentFact, in BrowserIntentReference) bool {
	return connectionIDValid(in.IntentID) && intentDigest(in.ContextSHA256) &&
		f.provider.IntentID == in.IntentID && f.context == in.ContextSHA256 && intentBrowserMatches(f, in.BrowserBinding)
}
func intentLive(f browserIntentFact, now time.Time) bool {
	return f.provider.ExpiresAt.After(now) && f.requestEnd != nil && f.requestEnd.After(now) &&
		f.requestRef != nil && opaqueValue(*f.requestRef, 256)
}

// Complete consumes the same durable exchange on retries. The returned secret
// cannot be reconstructed after a commit; a retry never issues a second one.
func (s *BrowserHandoffService) Complete(ctx context.Context, in BrowserIntentComplete) (BrowserSessionDelivery, error) {
	var empty BrowserSessionDelivery
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if !connectionIDValid(in.IntentID) || !intentDigest(in.ContextSHA256) || !validBrowserSecret(in.BrowserBinding) || !opaqueValue(in.HandoffRef, 256) {
		return empty, ErrGrantDenied
	}
	handoffHash := sha256.Sum256([]byte(in.HandoffRef))
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return empty, ErrConnectionUnavailable
	}
	defer tx.Rollback(context.Background())
	f, err := s.intent(ctx, tx, in.IntentID, true)
	if err != nil {
		return empty, err
	}
	if !intentReferenceMatches(f, in.BrowserIntentReference) {
		return empty, ErrGrantDenied
	}
	if f.state == "consumed" {
		return empty, ErrBrowserIntentConsumed
	}
	var now time.Time
	if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil {
		return empty, ErrConnectionUnavailable
	}
	if !intentLive(f, now) || (f.state != "pending" && f.state != "exchanging") {
		return empty, ErrGrantDenied
	}
	client, err := s.registered(f)
	if err != nil {
		return empty, err
	}
	if f.state == "exchanging" {
		if len(f.handoff) != 32 || subtle.ConstantTimeCompare(handoffHash[:], f.handoff) != 1 || f.handoffRef == nil || *f.handoffRef != in.HandoffRef {
			return empty, ErrGrantDenied
		}
	} else if _, err = tx.Exec(ctx, `UPDATE station.business_login_intents SET state='exchanging',handoff_ref=$2,handoff_hash=$3 WHERE intent_id=$1`, in.IntentID, in.HandoffRef, handoffHash[:]); err != nil {
		return empty, ErrConnectionUnavailable
	}
	if tx.Commit(ctx) != nil {
		return empty, ErrConnectionUnavailable
	}
	started := time.Now()
	proof, err := client.ExchangeIntent(ctx, browserProviderExchange{f.provider, *f.requestRef, in.HandoffRef, f.exchangeID})
	if err != nil {
		return empty, ErrConnectionUnavailable
	}
	binding := f.provider.browserHandoffBinding
	binding.ExpiresAt = minTime(binding.ExpiresAt, *f.requestEnd)
	if err = validateBrowserHandoffProof(binding, proof, started, time.Now()); err != nil {
		return empty, err
	}
	return s.consumeBrowserProof(ctx, in, f, proof, started, handoffHash[:])
}

func (s *BrowserHandoffService) consumeBrowserProof(ctx context.Context, in BrowserIntentComplete, before browserIntentFact, proof browserHandoffProof, started time.Time, handoffHash []byte) (BrowserSessionDelivery, error) {
	var empty BrowserSessionDelivery
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return empty, ErrConnectionUnavailable
	}
	defer tx.Rollback(context.Background())
	f, err := s.intent(ctx, tx, in.IntentID, true)
	if err != nil {
		return empty, err
	}
	if !intentReferenceMatches(f, in.BrowserIntentReference) {
		return empty, ErrGrantDenied
	}
	if f.state == "consumed" {
		return empty, ErrBrowserIntentConsumed
	}
	var now time.Time
	if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil {
		return empty, ErrConnectionUnavailable
	}
	if f.state != "exchanging" || !intentLive(f, now) || f.exchangeID != before.exchangeID ||
		f.provider.Nonce != before.provider.Nonce || f.requestRef == nil || before.requestRef == nil || *f.requestRef != *before.requestRef ||
		len(f.handoff) != 32 || subtle.ConstantTimeCompare(f.handoff, handoffHash) != 1 {
		return empty, ErrGrantDenied
	}
	binding := f.provider.browserHandoffBinding
	binding.ExpiresAt = minTime(binding.ExpiresAt, *f.requestEnd)
	if err = validateBrowserHandoffProof(binding, proof, started, now); err != nil {
		return empty, err
	}
	p, err := s.proofMember(ctx, tx, proof, now)
	if err != nil {
		return empty, err
	}
	secret, secretHash, err := grantSecret()
	if err != nil {
		return empty, ErrConnectionUnavailable
	}
	id, err := grantID()
	if err != nil {
		return empty, ErrConnectionUnavailable
	}
	expires := minTime(now.Add(8*time.Hour), proof.LoginExpiresAt).UTC().Truncate(time.Microsecond)
	if expires.Sub(now) < time.Second {
		return empty, ErrGrantDenied
	}
	_, err = tx.Exec(ctx, `INSERT INTO station.business_browser_sessions(session_id,secret_hash,station_id,organization_id,subject_id,
 mapping_id,mapping_epoch,user_revocation_version,subject_label,organization_label,provider_ref,issuer,recipient_client_ref,
 external_subject_ref,center_user_ref,external_organization_ref,authentication_ref,authentication_epoch,identity_revision,
 handoff_event_ref,login_intent_id,created_at,expires_at,last_seen_at,delivery_state,delivery_expires_at,activated_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$22,'pending_delivery',$24,NULL)`,
		id, secretHash, s.station, p.OrganizationID, p.SubjectID, p.MappingID, p.MappingEpoch, p.UserRevocationVersion,
		p.SubjectLabel, p.OrganizationLabel, proof.ProviderRef, proof.Issuer, proof.RecipientClientRef, proof.SubjectRef,
		proof.CenterUserRef, proof.ExternalOrganizationRef, proof.AuthenticationRef, proof.AuthenticationEpoch, proof.IdentityRevision,
		proof.EventRef, in.IntentID, now, expires, minTime(now.Add(time.Minute), expires))
	if err != nil {
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "23505" {
			return empty, ErrGrantDenied
		}
		return empty, ErrConnectionUnavailable
	}
	_, err = tx.Exec(ctx, `UPDATE station.business_login_intents SET state='consumed',session_id=$2,
 consumed_at=$3,nonce_value=NULL,handoff_ref=NULL,request_ref=NULL WHERE intent_id=$1`, in.IntentID, id, now)
	if err != nil || s.browserEvent(ctx, tx, id, "session_established") != nil || tx.Commit(ctx) != nil {
		return empty, ErrConnectionUnavailable
	}
	return BrowserSessionDelivery{id, secret, expires.UTC(), "pending_delivery"}, nil
}

func (s *BrowserHandoffService) proofMember(ctx context.Context, tx pgx.Tx, proof browserHandoffProof, now time.Time) (GrantIdentity, error) {
	p := GrantIdentity{StationID: s.station, SessionID: proof.IntentID, Kind: "business_browser", ExpiresAt: proof.LoginExpiresAt}
	err := tx.QueryRow(ctx, `SELECT x.local_user_id::text,x.local_organization_id::text,x.mapping_id::text,x.mapping_epoch,
 u.revocation_version,u.username,o.name FROM station.external_identity_mappings x
 JOIN station.users u ON u.user_id=x.local_user_id JOIN station.organizations o ON o.organization_id=x.local_organization_id
 JOIN station.memberships m ON m.user_id=x.local_user_id AND m.organization_id=x.local_organization_id
 WHERE x.station_id=$1 AND x.provider_ref=$2 AND x.external_subject_ref=$3 AND x.external_organization_ref=$4
 AND x.local_organization_id=$5 AND x.active FOR SHARE OF u,o,m,x`, s.station, proof.ProviderRef, proof.SubjectRef,
		proof.ExternalOrganizationRef, proof.LocalOrganizationID).Scan(&p.SubjectID, &p.OrganizationID, &p.MappingID, &p.MappingEpoch,
		&p.UserRevocationVersion, &p.SubjectLabel, &p.OrganizationLabel)
	if errors.Is(err, pgx.ErrNoRows) {
		return GrantIdentity{}, ErrGrantDenied
	}
	if err != nil {
		return GrantIdentity{}, ErrConnectionUnavailable
	}
	grants := GrantService{station: s.station}
	if err = grants.localIdentity(ctx, tx, p, now); err != nil {
		return GrantIdentity{}, err
	}
	return p, nil
}

func (s *BrowserHandoffService) browserEvent(ctx context.Context, tx pgx.Tx, session, action string) error {
	id, err := grantID()
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO station.business_browser_events(event_id,station_id,session_id,action) VALUES($1,$2,$3,$4)`, id, s.station, session, action)
	return err
}
