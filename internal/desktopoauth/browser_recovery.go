package desktopoauth

import (
	"context"
	"time"
)

// RevokeUndelivered is used only after the original Studio browser has lost
// the first delivery response AND does not possess its cookie. It never exports
// or regenerates a secret and cannot revoke an already activated session.
func (s *BrowserHandoffService) RevokeUndelivered(ctx context.Context, in BrowserIntentReference) (BrowserSessionDelivery, error) {
	var empty BrowserSessionDelivery
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if !connectionIDValid(in.IntentID) || !intentDigest(in.ContextSHA256) || !validBrowserSecret(in.BrowserBinding) {
		return empty, ErrGrantDenied
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return empty, ErrConnectionUnavailable
	}
	defer tx.Rollback(context.Background())
	f, err := s.intent(ctx, tx, in.IntentID, true)
	if err != nil {
		return empty, err
	}
	if !intentReferenceMatches(f, in) || f.state != "consumed" || f.session == nil {
		return empty, ErrGrantDenied
	}
	var delivery string
	var revoked *time.Time
	var expires time.Time
	err = tx.QueryRow(ctx, `SELECT delivery_state,revoked_at,expires_at FROM station.business_browser_sessions
 WHERE session_id=$1 AND station_id=$2 AND login_intent_id=$3 FOR UPDATE`, *f.session, s.station, in.IntentID).Scan(&delivery, &revoked, &expires)
	if err != nil {
		return empty, ErrConnectionUnavailable
	}
	if delivery == "active" {
		return BrowserSessionDelivery{SessionID: *f.session, ExpiresAt: expires.UTC(), State: "active"}, ErrBrowserIntentConsumed
	}
	if delivery != "pending_delivery" {
		return empty, ErrGrantDenied
	}
	if revoked == nil {
		if _, err = tx.Exec(ctx, `UPDATE station.business_browser_sessions SET revoked_at=clock_timestamp() WHERE session_id=$1 AND revoked_at IS NULL`, *f.session); err != nil || s.browserEvent(ctx, tx, *f.session, "session_revoked") != nil {
			return empty, ErrConnectionUnavailable
		}
	}
	if tx.Commit(ctx) != nil {
		return empty, ErrConnectionUnavailable
	}
	return BrowserSessionDelivery{SessionID: *f.session, ExpiresAt: expires.UTC(), State: "restart_required"}, nil
}

func (s *BrowserHandoffService) Cancel(ctx context.Context, in BrowserIntentReference) error {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if !connectionIDValid(in.IntentID) || !intentDigest(in.ContextSHA256) || !validBrowserSecret(in.BrowserBinding) {
		return ErrGrantDenied
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ErrConnectionUnavailable
	}
	defer tx.Rollback(context.Background())
	f, err := s.intent(ctx, tx, in.IntentID, true)
	if err != nil {
		return err
	}
	if !intentReferenceMatches(f, in) {
		return ErrGrantDenied
	}
	if f.state == "cancelled" || f.state == "expired" {
		return nil
	}
	if f.state == "consumed" {
		return ErrBrowserIntentConsumed
	}
	if _, err = tx.Exec(ctx, `UPDATE station.business_login_intents SET state=CASE WHEN expires_at<=clock_timestamp() THEN 'expired' ELSE 'cancelled' END,
 nonce_value=NULL,handoff_ref=NULL,request_ref=NULL WHERE intent_id=$1`, in.IntentID); err != nil {
		return ErrConnectionUnavailable
	}
	if tx.Commit(ctx) != nil {
		return ErrConnectionUnavailable
	}
	return nil
}
