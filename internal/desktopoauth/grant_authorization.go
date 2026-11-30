package desktopoauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type ConfirmationModel struct {
	RequestID         string    `json:"authorization_request_id"`
	ExpiresAt         time.Time `json:"expires_at"`
	CSRFProof         string    `json:"csrf_proof"`
	SubjectLabel      string    `json:"verified_subject_label"`
	OrganizationLabel string    `json:"verified_organization_label"`
	TargetLabel       string    `json:"verified_target_label"`
	ClientName        string    `json:"unverified_client_name"`
	Scope             string    `json:"scope"`
}

// Authorize never redirects or consents. It creates a short-lived confirmation
// only after checking the exact resource and its current real business owner.
func (s *GrantService) Authorize(ctx context.Context, requestID, query, browserRef, source string) (ConfirmationModel, error) {
	var out ConfirmationModel
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if !connectionIDValid(requestID) || len(query) == 0 || len(query) > maxInput {
		if err := s.rate(ctx, source); err != nil {
			return out, err
		}
		return out, invalid()
	}
	q, parseErr := url.ParseQuery(query)
	p, identityErr := s.resolve(ctx, browserRef, false)
	resource := q.Get("resource")
	connectionID := strings.TrimPrefix(resource, s.surface.origin+"/mcp/desktop/")
	var connection ConnectionContext
	var connectionErr error
	if identityErr == nil && parseErr == nil && s.surface.validResource(resource) && connectionIDValid(connectionID) {
		connection, connectionErr = s.currentConnection(ctx, connectionID, p)
	} else {
		connectionErr = ErrGrantDenied
	}
	rateConnection := ""
	if identityErr == nil && connectionErr == nil {
		rateConnection = connectionID
	}
	if err := s.rateBrowser(ctx, source, browserRef, rateConnection); err != nil {
		return out, err
	}
	if identityErr != nil {
		return out, identityErr
	}
	if parseErr != nil || connectionErr != nil {
		if errors.Is(connectionErr, ErrConnectionUnavailable) {
			return out, ErrConnectionUnavailable
		}
		return out, ErrGrantDenied
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return out, ErrConnectionUnavailable
	}
	defer tx.Rollback(context.Background())
	var now, clientExpiry time.Time
	var clientName, registeredRedirect string
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return out, ErrConnectionUnavailable
	}
	err = tx.QueryRow(ctx, `SELECT client_name,redirect_uri,expires_at FROM station.desktop_oauth_clients WHERE station_id=$1 AND client_id=$2 FOR SHARE`, s.station, q.Get("client_id")).Scan(&clientName, &registeredRedirect, &clientExpiry)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, invalid()
	}
	if err != nil {
		return out, ErrConnectionUnavailable
	}
	if !clientExpiry.After(now) {
		return out, invalid()
	}
	protocol, err := s.surface.Authorization(query, q.Get("client_id"), registeredRedirect, connection.Resource)
	if err != nil {
		return out, err
	}
	if err = s.localIdentity(ctx, tx, p, now); err != nil {
		return out, err
	}
	floor, err := LockCredentialConnection(ctx, tx, s.station, connectionID)
	if err != nil {
		return out, ErrConnectionUnavailable
	}
	if floor >= connection.AuthorizationEpoch {
		return out, ErrGrantDenied
	}
	var generation int64
	if err = tx.QueryRow(ctx, `SELECT grant_generation FROM station.desktop_credential_epochs WHERE station_id=$1 AND connection_id=$2`, s.station, connectionID).Scan(&generation); err != nil {
		return out, ErrConnectionUnavailable
	}
	if count, e := s.grantCount(ctx, tx, connectionID, now); e != nil {
		return out, ErrConnectionUnavailable
	} else if count >= 20 {
		return out, ErrRateLimited
	}
	csrf, hash, err := grantSecret()
	if err != nil {
		return out, ErrConnectionUnavailable
	}
	expires := minTime(minTime(now.Add(5*time.Minute), p.ExpiresAt), clientExpiry)
	if !expires.After(now) {
		return out, ErrGrantDenied
	}
	identityRaw, _ := json.Marshal(p)
	connectionRaw, _ := json.Marshal(connection)
	protocolRaw, _ := json.Marshal(protocol)
	_, err = tx.Exec(ctx, `INSERT INTO station.desktop_oauth_authorizations(authorization_request_id,station_id,client_id,browser_session_id,
 identity_snapshot,connection_snapshot,protocol_snapshot,expected_generation,csrf_hash,created_at,expires_at,connection_id)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, requestID, s.station, protocol.ClientID, p.SessionID, identityRaw, connectionRaw, protocolRaw, generation, hash, now, expires, connectionID)
	if err != nil {
		return out, ErrConnectionUnavailable
	}
	if s.event(ctx, tx, &requestID, nil, "authorization_started") != nil || tx.Commit(ctx) != nil {
		return out, ErrConnectionUnavailable
	}
	return ConfirmationModel{requestID, expires, csrf, p.SubjectLabel, p.OrganizationLabel, "workbuddy / " + connection.ScopeID, clientName, Scope}, nil
}

// Decide consumes the CSRF-bound pending row once. A lost callback is resolved
// by a new authorization, never by storing/replaying the original code secret.
func (s *GrantService) Decide(ctx context.Context, requestID, browserRef, decision, csrfProof, source string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if !connectionIDValid(requestID) || (decision != "allow" && decision != "deny") || !opaqueValue(csrfProof, 256) {
		if err := s.rate(ctx, source); err != nil {
			return "", err
		}
		return "", invalid()
	}
	p, identityErr := s.resolve(ctx, browserRef, false)
	rateConnection := ""
	// Do not hold a domain transaction while acquiring a separate rate-limit
	// transaction: a small connection pool must not deadlock on nested leases.
	if identityErr == nil {
		var snapshot []byte
		var id string
		err := s.pool.QueryRow(ctx, `SELECT connection_id::text,identity_snapshot FROM station.desktop_oauth_authorizations
 WHERE station_id=$1 AND authorization_request_id=$2`, s.station, requestID).Scan(&id, &snapshot)
		var bound GrantIdentity
		if err == nil && json.Unmarshal(snapshot, &bound) == nil && sameGrantIdentity(bound, p) {
			rateConnection = id
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return "", ErrConnectionUnavailable
		}
	}
	if err := s.rateBrowser(ctx, source, browserRef, rateConnection); err != nil {
		return "", err
	}
	if identityErr != nil {
		return "", identityErr
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", ErrConnectionUnavailable
	}
	defer tx.Rollback(context.Background())
	r, err := s.record(ctx, tx, requestID, nil)
	if err != nil {
		return "", err
	}
	var now time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return "", ErrConnectionUnavailable
	}
	csrfHash := sha256.Sum256([]byte(csrfProof))
	if r.state != "pending" || !r.expires.After(now) || !sameGrantIdentity(r.identity, p) || subtle.ConstantTimeCompare(r.csrf, csrfHash[:]) != 1 {
		return "", ErrGrantDenied
	}
	current, err := s.currentConnection(ctx, r.connection.ConnectionID, p)
	if err != nil {
		return "", err
	}
	if current != r.connection {
		return "", ErrGrantDenied
	}
	if err = s.localIdentity(ctx, tx, p, now); err != nil {
		return "", err
	}
	floor, err := LockCredentialConnection(ctx, tx, s.station, r.connection.ConnectionID)
	if err != nil {
		return "", ErrConnectionUnavailable
	}
	if floor >= r.connection.AuthorizationEpoch {
		return "", ErrGrantDenied
	}
	var generation int64
	if err = tx.QueryRow(ctx, `SELECT grant_generation FROM station.desktop_credential_epochs WHERE station_id=$1 AND connection_id=$2`, s.station, r.connection.ConnectionID).Scan(&generation); err != nil {
		return "", ErrConnectionUnavailable
	}
	if generation != r.generation {
		return "", grantInvalid()
	}
	redirect, _ := url.Parse(r.protocol.RedirectURI)
	values := url.Values{"state": {r.protocol.State}}
	action := "authorization_denied"
	if decision == "deny" {
		values.Set("error", "access_denied")
		_, err = tx.Exec(ctx, `UPDATE station.desktop_oauth_authorizations SET state='denied' WHERE authorization_request_id=$1`, r.id)
	} else {
		if count, e := s.grantCount(ctx, tx, r.connection.ConnectionID, now); e != nil {
			return "", ErrConnectionUnavailable
		} else if count >= 20 {
			return "", ErrRateLimited
		}
		code, hash, e := grantSecret()
		if e != nil {
			return "", ErrConnectionUnavailable
		}
		values.Set("code", code)
		action = "authorization_allowed"
		_, err = tx.Exec(ctx, `UPDATE station.desktop_oauth_authorizations SET state='allowed',code_hash=$2,code_expires_at=$3 WHERE authorization_request_id=$1`, r.id, hash, minTime(now.Add(time.Minute), r.expires))
	}
	if err != nil || s.event(ctx, tx, &r.id, nil, action) != nil || tx.Commit(ctx) != nil {
		return "", ErrConnectionUnavailable
	}
	redirect.RawQuery = values.Encode()
	return redirect.String(), nil
}
