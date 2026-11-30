package desktopoauth

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// CredentialIntrospection is internal secret input, never a public principal
// claim. The caller supplies its separately registered service identity.
type CredentialIntrospection struct {
	Token        string `json:"token"`
	StationID    string `json:"station_id"`
	ConnectionID string `json:"connection_id"`
	Resource     string `json:"resource"`
	ScopeID      string `json:"scope_id"`
}

type CredentialPrincipal struct {
	CredentialID       string    `json:"credential_id"`
	Kind               string    `json:"kind"`
	StationID          string    `json:"station_id"`
	OrganizationID     string    `json:"organization_id"`
	SubjectID          string    `json:"subject_id"`
	ConnectionID       string    `json:"connection_id"`
	DeviceID           string    `json:"device_id"`
	HostProductID      string    `json:"host_product_id"`
	Resource           string    `json:"resource"`
	ScopeID            string    `json:"scope_id"`
	ConnectionRevision int64     `json:"connection_revision"`
	AuthorizationEpoch int64     `json:"authorization_epoch"`
	MappingID          string    `json:"mapping_id"`
	MappingEpoch       int64     `json:"mapping_epoch"`
	ExpiresAt          time.Time `json:"expires_at"`
}

type credentialFact struct {
	principal   CredentialPrincipal
	session     *string
	userVersion int64
	state       string
}

type credentialQuery interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (s *GrantService) credential(ctx context.Context, q credentialQuery, hash []byte, locked bool) (credentialFact, error) {
	var f credentialFact
	p := &f.principal
	query := `SELECT credential_id::text,credential_kind,station_id::text,organization_id::text,subject_id::text,
 connection_id::text,device_id,host_product_id,resource,scope_id,connection_revision,authorization_epoch,
 mapping_id::text,mapping_epoch,expires_at,browser_session_id::text,user_revocation_version,state
 FROM station.desktop_credentials WHERE station_id=$1 AND token_hash=$2`
	if locked {
		query += ` FOR SHARE`
	}
	err := q.QueryRow(ctx, query, s.station, hash).Scan(&p.CredentialID, &p.Kind, &p.StationID, &p.OrganizationID, &p.SubjectID,
		&p.ConnectionID, &p.DeviceID, &p.HostProductID, &p.Resource, &p.ScopeID, &p.ConnectionRevision, &p.AuthorizationEpoch,
		&p.MappingID, &p.MappingEpoch, &p.ExpiresAt, &f.session, &f.userVersion, &f.state)
	if errors.Is(err, pgx.ErrNoRows) {
		return credentialFact{}, ErrGrantDenied
	}
	if err != nil {
		return credentialFact{}, ErrConnectionUnavailable
	}
	return f, nil
}

func (s *GrantService) StationID() string { return s.station }

// Introspect never promotes a replacement or records host acceptance. It does
// not cache a positive identity and must run for each request/new MCP message.
// Provider and connection checks run before renting a domain connection; the
// local facts are then re-read under locks in the same order as issue/revoke.
func (s *GrantService) Introspect(ctx context.Context, in CredentialIntrospection) (CredentialPrincipal, error) {
	var empty CredentialPrincipal
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if !opaqueValue(in.Token, 4096) || in.StationID != s.station || !connectionIDValid(in.ConnectionID) ||
		in.Resource != s.surface.origin+"/mcp/desktop/"+in.ConnectionID || !supportedConnectionScope(in.ScopeID) {
		return empty, invalid()
	}
	hash := sha256.Sum256([]byte(in.Token))
	before, err := s.credential(ctx, s.pool, hash[:], false)
	if err != nil {
		return empty, err
	}
	bound := before.principal
	if before.session == nil || !connectionIDValid(*before.session) || bound.Kind != "business_mcp" ||
		(before.state != "current" && before.state != "replacement") || bound.ConnectionID != in.ConnectionID ||
		bound.Resource != in.Resource || bound.ScopeID != in.ScopeID || !bound.ExpiresAt.After(time.Now()) {
		return empty, ErrGrantDenied
	}
	p, err := s.resolve(ctx, *before.session, true)
	if err != nil {
		return empty, err
	}
	if p.SubjectID != bound.SubjectID || p.OrganizationID != bound.OrganizationID || p.MappingID != bound.MappingID ||
		p.MappingEpoch != bound.MappingEpoch || p.UserRevocationVersion != before.userVersion {
		return empty, ErrGrantDenied
	}
	c, err := s.currentConnection(ctx, in.ConnectionID, p)
	if err != nil {
		return empty, err
	}
	if c.Revision != bound.ConnectionRevision || c.AuthorizationEpoch != bound.AuthorizationEpoch || c.DeviceID != bound.DeviceID ||
		c.HostProductID != bound.HostProductID || c.ScopeID != bound.ScopeID || c.Resource != bound.Resource {
		return empty, ErrGrantDenied
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return empty, ErrConnectionUnavailable
	}
	defer tx.Rollback(context.Background())
	var now time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return empty, ErrConnectionUnavailable
	}
	if err = s.localIdentity(ctx, tx, p, now); err != nil {
		return empty, err
	}
	var floor int64
	err = tx.QueryRow(ctx, `SELECT revoked_through_epoch FROM station.desktop_credential_epochs WHERE station_id=$1 AND connection_id=$2 FOR SHARE`, s.station, in.ConnectionID).Scan(&floor)
	if errors.Is(err, pgx.ErrNoRows) {
		return empty, ErrGrantDenied
	}
	if err != nil {
		return empty, ErrConnectionUnavailable
	}
	after, err := s.credential(ctx, tx, hash[:], true)
	if err != nil {
		return empty, err
	}
	if after.principal != bound || after.session == nil || *after.session != *before.session || after.userVersion != before.userVersion ||
		(after.state != "current" && after.state != "replacement") || floor >= bound.AuthorizationEpoch {
		return empty, ErrGrantDenied
	}
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return empty, ErrConnectionUnavailable
	}
	if !bound.ExpiresAt.After(now) || !p.ExpiresAt.After(now) {
		return empty, ErrGrantDenied
	}
	if tx.Commit(ctx) != nil {
		return empty, ErrConnectionUnavailable
	}
	bound.ExpiresAt = minTime(bound.ExpiresAt, p.ExpiresAt).UTC()
	return bound, nil
}
