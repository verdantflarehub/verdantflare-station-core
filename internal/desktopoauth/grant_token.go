package desktopoauth

import (
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
)

type GrantToken struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
	Scope       string `json:"scope"`
}

func (s *GrantService) Exchange(ctx context.Context, source string, in TokenRequest) (GrantToken, error) {
	var out GrantToken
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if !opaqueValue(in.ClientID, 256) {
		if err := s.rate(ctx, source); err != nil {
			return out, err
		}
		return out, invalid()
	}
	if err := s.rateClient(ctx, source, in.ClientID); err != nil {
		return out, err
	}
	if !opaqueValue(in.Code, 1024) || !LoopbackRedirect(in.RedirectURI) || !unreserved.MatchString(in.Verifier) || !s.surface.validResource(in.Resource) {
		return out, invalid()
	}
	// Resolve the bound session before renting a transaction connection. A real
	// browser authority reads this same database; nesting its lease inside the
	// exchange transaction can starve the entire pool under concurrent load.
	hash := sha256.Sum256([]byte(in.Code))
	var session, connectionID string
	err := s.pool.QueryRow(ctx, `SELECT browser_session_id::text,connection_id::text
 FROM station.desktop_oauth_authorizations WHERE station_id=$1 AND code_hash=$2
 AND client_id=$3 AND state='allowed' AND code_expires_at>clock_timestamp() AND expires_at>clock_timestamp()`, s.station, hash[:], in.ClientID).Scan(&session, &connectionID)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, grantInvalid()
	}
	if err != nil {
		return out, ErrConnectionUnavailable
	}
	p, err := s.resolve(ctx, session, true)
	if err != nil {
		return out, err
	}
	connection, err := s.currentConnection(ctx, connectionID, p)
	if err != nil {
		return out, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return out, ErrConnectionUnavailable
	}
	defer tx.Rollback(context.Background())
	r, err := s.record(ctx, tx, "", hash[:])
	if err != nil {
		return out, err
	}
	var now time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return out, ErrConnectionUnavailable
	}
	if r.state != "allowed" || r.codeExpires == nil || !r.codeExpires.After(now) || !r.expires.After(now) || r.client != in.ClientID || !TokenRedirect(r.protocol.RedirectURI, in.RedirectURI) || r.protocol.Resource != in.Resource || !VerifyPKCE(in.Verifier, r.protocol.Challenge) {
		return out, grantInvalid()
	}
	if r.session != session || !sameGrantIdentity(r.identity, p) {
		return out, grantInvalid()
	}
	if connection != r.connection {
		return out, grantInvalid()
	}
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return out, ErrConnectionUnavailable
	}
	if !r.codeExpires.After(now) || !r.expires.After(now) {
		return out, grantInvalid()
	}
	if err = s.localIdentity(ctx, tx, p, now); err != nil {
		return out, err
	}
	floor, err := LockCredentialConnection(ctx, tx, s.station, connection.ConnectionID)
	if err != nil {
		return out, ErrConnectionUnavailable
	}
	var generation int64
	if err = tx.QueryRow(ctx, `SELECT grant_generation FROM station.desktop_credential_epochs WHERE station_id=$1 AND connection_id=$2`, s.station, connection.ConnectionID).Scan(&generation); err != nil {
		return out, ErrConnectionUnavailable
	}
	if floor >= connection.AuthorizationEpoch || generation != r.generation || generation == math.MaxInt64 {
		return out, grantInvalid()
	}
	// Expired/unused replacements and grants from a superseded client are
	// revoked only after a fresh real-user authorization reaches this transaction.
	_, err = tx.Exec(ctx, `UPDATE station.desktop_credentials SET state='revoked',revoked_at=$3
 WHERE station_id=$1 AND connection_id=$2 AND state<>'revoked'
 AND (expires_at<=$3 OR client_id<>$4 OR state='replacement')`, s.station, connection.ConnectionID, now, in.ClientID)
	if err != nil {
		return out, ErrConnectionUnavailable
	}
	var hasCurrent bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM station.desktop_credentials WHERE station_id=$1 AND connection_id=$2 AND state='current')`, s.station, connection.ConnectionID).Scan(&hasCurrent); err != nil {
		return out, ErrConnectionUnavailable
	}
	state := "current"
	if hasCurrent {
		state = "replacement"
	}
	token, tokenHash, err := grantSecret()
	if err != nil {
		return out, ErrConnectionUnavailable
	}
	id, err := grantID()
	if err != nil {
		return out, ErrConnectionUnavailable
	}
	expires := minTime(minTime(now.Add(8*time.Hour), p.ExpiresAt), r.identity.ExpiresAt)
	seconds := int64(expires.Sub(now) / time.Second)
	if seconds < 1 {
		return out, grantInvalid()
	}
	_, err = tx.Exec(ctx, `INSERT INTO station.desktop_credentials(credential_id,token_hash,station_id,connection_id,organization_id,
 subject_id,mapping_id,mapping_epoch,client_id,device_id,host_product_id,scope_id,resource,connection_revision,
 authorization_epoch,user_revocation_version,issued_at,expires_at,state,browser_session_id)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)`,
		id, tokenHash, s.station, connection.ConnectionID, p.OrganizationID, p.SubjectID, p.MappingID, p.MappingEpoch, in.ClientID,
		connection.DeviceID, connection.HostProductID, connection.ScopeID, connection.Resource, connection.Revision, connection.AuthorizationEpoch, p.UserRevocationVersion, now, expires, state, p.SessionID)
	if err != nil {
		return out, ErrConnectionUnavailable
	}
	if _, err = tx.Exec(ctx, `UPDATE station.desktop_credential_epochs SET grant_generation=grant_generation+1 WHERE station_id=$1 AND connection_id=$2`, s.station, connection.ConnectionID); err != nil {
		return out, ErrConnectionUnavailable
	}
	if _, err = tx.Exec(ctx, `UPDATE station.desktop_oauth_authorizations SET state='consumed',consumed_at=$2 WHERE authorization_request_id=$1`, r.id, now); err != nil {
		return out, ErrConnectionUnavailable
	}
	if s.event(ctx, tx, &r.id, &id, "credential_issued") != nil || tx.Commit(ctx) != nil {
		return out, ErrConnectionUnavailable
	}
	return GrantToken{token, "Bearer", seconds, Scope}, nil
}

// RevokeToken implements the public client's own RFC 7009 grant cleanup. It
// never advances a connection epoch or touches another client/connection. There
// is no provider dependency: cleanup must remain possible during login failure.
func (s *GrantService) RevokeToken(ctx context.Context, source string, in RevocationRequest) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if !opaqueValue(in.ClientID, 256) {
		if err := s.rate(ctx, source); err != nil {
			return err
		}
		return invalid()
	}
	if err := s.rateClient(ctx, source, in.ClientID); err != nil {
		return err
	}
	if !opaqueValue(in.Token, 4096) || (in.Hint != "" && !opaqueValue(in.Hint, 128)) {
		return invalid()
	}
	hash := sha256.Sum256([]byte(in.Token))
	var id, connection string
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ErrConnectionUnavailable
	}
	defer tx.Rollback(context.Background())
	err = tx.QueryRow(ctx, `SELECT credential_id::text,connection_id::text FROM station.desktop_credentials
 WHERE station_id=$1 AND token_hash=$2 AND client_id=$3 AND state<>'revoked' AND expires_at>clock_timestamp()`, s.station, hash[:], in.ClientID).Scan(&id, &connection)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return ErrConnectionUnavailable
	}
	if _, err = LockCredentialConnection(ctx, tx, s.station, connection); err != nil {
		return ErrConnectionUnavailable
	}
	tag, err := tx.Exec(ctx, `UPDATE station.desktop_credentials SET state='revoked',revoked_at=clock_timestamp()
 WHERE credential_id=$1 AND station_id=$2 AND token_hash=$3 AND client_id=$4 AND state<>'revoked' AND expires_at>clock_timestamp()`, id, s.station, hash[:], in.ClientID)
	if err != nil {
		return ErrConnectionUnavailable
	}
	if tag.RowsAffected() > 0 && s.event(ctx, tx, nil, &id, "credential_revoked") != nil {
		return ErrConnectionUnavailable
	}
	if tx.Commit(ctx) != nil {
		return ErrConnectionUnavailable
	}
	return nil
}

// TokenForm provides the strict public form parser to the internal consumer;
// it does not add client claims or merge any URL query into the secret body.
func (s *GrantService) TokenForm(ctx context.Context, source, contentType string, raw []byte) (GrantToken, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	in, err := s.surface.Token(contentType, raw)
	if err != nil {
		// Still consume ingress allowance, without trusting a malformed client_id.
		if rateErr := s.rate(ctx, source); rateErr != nil {
			return GrantToken{}, rateErr
		}
		return GrantToken{}, err
	}
	return s.Exchange(ctx, source, in)
}

// RevocationForm applies the same strict single-value parser and ingress quota
// to malformed revocations, without interpreting token_type_hint as kind.
func (s *GrantService) RevocationForm(ctx context.Context, source, contentType string, raw []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	in, err := Revocation(contentType, raw)
	if err != nil {
		if rateErr := s.rate(ctx, source); rateErr != nil {
			return rateErr
		}
		return err
	}
	return s.RevokeToken(ctx, source, in)
}
