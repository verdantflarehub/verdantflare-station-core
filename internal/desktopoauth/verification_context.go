package desktopoauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
)

// VerificationContextResult contains only non-secret facts for one freshly
// authenticated browser and its existing connection. It cannot issue a grant.
type VerificationContextResult struct {
	ConnectionID          string    `json:"connection_id"`
	OrganizationID        string    `json:"organization_id"`
	SubjectID             string    `json:"subject_id"`
	MappingID             string    `json:"mapping_id"`
	MappingEpoch          int64     `json:"mapping_epoch"`
	UserRevocationVersion int64     `json:"user_revocation_version"`
	ConnectionRevision    int64     `json:"connection_revision"`
	AuthorizationEpoch    int64     `json:"authorization_epoch"`
	IdentitySHA256        string    `json:"identity_sha256"`
	CheckedAt             time.Time `json:"checked_at"`
	ValidUntil            time.Time `json:"valid_until"`
}

type verificationCredentialFact struct {
	CredentialPrincipal
	Session     *string
	State       string
	UserVersion int64
}
type verificationCredentialSet struct {
	Floor, Generation int64
	Credentials       []verificationCredentialFact
}

func verificationDigest(value any) string {
	b, _ := json.Marshal(value)
	digest := sha256.Sum256(b)
	return hex.EncodeToString(digest[:])
}

// verificationFacts does no I/O outside PostgreSQL. A shared version of the
// existing issuance/revocation advisory lock also covers an absent epoch row,
// so a read never creates an issuance index just to inspect a connection.
func (s *GrantService) verificationFacts(ctx context.Context, tx pgx.Tx, p GrantIdentity, c ConnectionContext) (verificationCredentialSet, error) {
	var set verificationCredentialSet
	set.Credentials = make([]verificationCredentialFact, 0, 2)
	var now time.Time
	if e := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); e != nil {
		return set, ErrConnectionUnavailable
	}
	if e := s.localIdentity(ctx, tx, p, now); e != nil {
		return set, e
	}
	if _, e := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(hashtextextended($1,28))", s.station+":"+c.ConnectionID); e != nil {
		return set, ErrConnectionUnavailable
	}
	e := tx.QueryRow(ctx, `SELECT revoked_through_epoch,grant_generation FROM station.desktop_credential_epochs WHERE station_id=$1 AND connection_id=$2 FOR SHARE`, s.station, c.ConnectionID).Scan(&set.Floor, &set.Generation)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return set, ErrConnectionUnavailable
	}
	rows, e := tx.Query(ctx, `SELECT credential_id::text,credential_kind,station_id::text,organization_id::text,subject_id::text,
 connection_id::text,device_id,host_product_id,resource,scope_id,connection_revision,authorization_epoch,
 mapping_id::text,mapping_epoch,expires_at,browser_session_id::text,state,user_revocation_version
 FROM station.desktop_credentials WHERE station_id=$1 AND connection_id=$2 AND state IN ('current','replacement') ORDER BY credential_id LIMIT 3 FOR SHARE`, s.station, c.ConnectionID)
	if e != nil {
		return set, ErrConnectionUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var f verificationCredentialFact
		v := &f.CredentialPrincipal
		if e = rows.Scan(&v.CredentialID, &v.Kind, &v.StationID, &v.OrganizationID, &v.SubjectID, &v.ConnectionID, &v.DeviceID, &v.HostProductID, &v.Resource, &v.ScopeID, &v.ConnectionRevision, &v.AuthorizationEpoch, &v.MappingID, &v.MappingEpoch, &v.ExpiresAt, &f.Session, &f.State, &f.UserVersion); e != nil {
			return set, ErrConnectionUnavailable
		}
		if v.OrganizationID != p.OrganizationID || v.SubjectID != p.SubjectID || v.Kind != "business_mcp" || !connectionIDValid(v.CredentialID) || !connectionIDValid(v.MappingID) || v.MappingEpoch < 1 {
			return set, ErrGrantDenied
		}
		v.ExpiresAt = v.ExpiresAt.UTC()
		set.Credentials = append(set.Credentials, f)
	}
	if rows.Err() != nil || len(set.Credentials) > 2 {
		return set, ErrConnectionUnavailable
	}
	return set, nil
}

func (s *GrantService) VerificationContext(ctx context.Context, secret, connectionID string) (VerificationContextResult, error) {
	var empty VerificationContextResult
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if !validBrowserSecret(secret) || !connectionIDValid(connectionID) {
		return empty, ErrGrantDenied
	}
	p, e := s.resolve(ctx, secret, false)
	if e != nil {
		return empty, e
	}
	c, e := s.currentConnection(ctx, connectionID, p)
	if e != nil {
		return empty, e
	}
	tx, e := s.pool.Begin(ctx)
	if e != nil {
		return empty, ErrConnectionUnavailable
	}
	before, e := s.verificationFacts(ctx, tx, p, c)
	// All shared locks and the pool lease end before any provider/Studio call.
	rollbackErr := tx.Rollback(context.Background())
	if e != nil {
		return empty, e
	}
	if rollbackErr != nil {
		return empty, ErrConnectionUnavailable
	}
	usable := make([]bool, len(before.Credentials))
	until := p.ExpiresAt
	for i, f := range before.Credentials {
		v := f.CredentialPrincipal
		if f.Session == nil || !connectionIDValid(*f.Session) || !v.ExpiresAt.After(time.Now()) || before.Floor >= v.AuthorizationEpoch ||
			v.ConnectionRevision != c.Revision || v.AuthorizationEpoch != c.AuthorizationEpoch || v.DeviceID != c.DeviceID || v.HostProductID != c.HostProductID || v.ScopeID != c.ScopeID || v.Resource != c.Resource ||
			v.MappingID != p.MappingID || v.MappingEpoch != p.MappingEpoch || f.UserVersion != p.UserRevocationVersion {
			continue
		}
		original, err := s.resolve(ctx, *f.Session, true)
		if err != nil {
			if errors.Is(err, ErrGrantDenied) {
				continue
			}
			return empty, ErrConnectionUnavailable
		}
		usable[i] = original.SubjectID == p.SubjectID && original.OrganizationID == p.OrganizationID && original.MappingID == p.MappingID && original.MappingEpoch == p.MappingEpoch && original.UserRevocationVersion == p.UserRevocationVersion
		if usable[i] {
			until = minTime(until, minTime(original.ExpiresAt, v.ExpiresAt))
		}
	}
	afterP, e := s.resolve(ctx, secret, false)
	if e != nil {
		return empty, e
	}
	if !sameGrantIdentity(p, afterP) {
		return empty, ErrGrantDenied
	}
	afterC, e := s.currentConnection(ctx, connectionID, afterP)
	if e != nil {
		return empty, e
	}
	if c != afterC {
		return empty, ErrGrantDenied
	}
	tx, e = s.pool.Begin(ctx)
	if e != nil {
		return empty, ErrConnectionUnavailable
	}
	defer tx.Rollback(context.Background())
	// Match the existing browser resolver's session-before-member lock order.
	// Current and usable original sessions are locked in stable UUID order;
	// provider I/O has already ended. A concurrent logout cannot be missed by
	// looking only at the credential rows, which remain immutable on logout.
	ids := map[string]bool{p.SessionID: true}
	for i, f := range before.Credentials {
		if usable[i] {
			ids[*f.Session] = true
		}
	}
	ordered := make([]string, 0, len(ids))
	for id := range ids {
		ordered = append(ordered, id)
	}
	sort.Strings(ordered)
	localSessions := make(map[string]browserSessionFact, len(ids))
	sessions := BrowserSessionService{station: s.station}
	for _, id := range ordered {
		f, err := sessions.browserFact(ctx, tx, nil, id, true)
		if err != nil {
			if errors.Is(err, ErrGrantDenied) && id != p.SessionID {
				continue
			}
			return empty, err
		}
		localSessions[id] = f
	}
	after, e := s.verificationFacts(ctx, tx, afterP, c)
	if e != nil {
		return empty, e
	}
	if verificationDigest(before) != verificationDigest(after) {
		return empty, ErrConnectionUnavailable
	}
	var now time.Time
	if e = tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); e != nil {
		return empty, ErrConnectionUnavailable
	}
	current := localSessions[p.SessionID]
	if !current.active(now) || current.delivery != "active" || !sameGrantIdentity(current.identity, afterP) {
		return empty, ErrGrantDenied
	}
	// A candidate expiring during provider I/O must not retain a usable flag.
	for i, f := range after.Credentials {
		if usable[i] && !f.ExpiresAt.After(now) {
			return empty, ErrConnectionUnavailable
		}
		if usable[i] {
			original := localSessions[*f.Session]
			usable[i] = original.active(now) && original.delivery == "active" && original.identity.SubjectID == p.SubjectID && original.identity.OrganizationID == p.OrganizationID && original.identity.MappingID == p.MappingID && original.identity.MappingEpoch == p.MappingEpoch && original.identity.UserRevocationVersion == p.UserRevocationVersion
		}
	}
	until = minTime(until, minTime(afterP.ExpiresAt, now.Add(2*time.Second))).UTC()
	if !until.After(now) {
		return empty, ErrGrantDenied
	}
	digest := verificationDigest(struct {
		Station, Session, Organization, Subject, Mapping string
		MappingEpoch, UserVersion                        int64
		Connection                                       ConnectionContext
		Credentials                                      verificationCredentialSet
		Usable                                           []bool
	}{s.station, p.SessionID, p.OrganizationID, p.SubjectID, p.MappingID, p.MappingEpoch, p.UserRevocationVersion, c, after, usable})
	if tx.Commit(ctx) != nil {
		return empty, ErrConnectionUnavailable
	}
	return VerificationContextResult{c.ConnectionID, p.OrganizationID, p.SubjectID, p.MappingID, p.MappingEpoch, p.UserRevocationVersion, c.Revision, c.AuthorizationEpoch, digest, now.UTC(), until}, nil
}
