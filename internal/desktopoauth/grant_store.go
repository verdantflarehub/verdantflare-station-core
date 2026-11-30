package desktopoauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrGrantDenied = errors.New("desktop grant denied")

// GrantIdentity comes only from a registered business_browser authority. Its
// expiry is the absolute identity/entitlement limit, not a sliding idle expiry.
// RecheckBrowser must validate the live provider, session and mapping each time;
// it accepts an INTERNAL ID only after lookup of a bound authorization record.
type GrantIdentity struct {
	SessionID             string    `json:"session_id"`
	StationID             string    `json:"station_id"`
	OrganizationID        string    `json:"organization_id"`
	SubjectID             string    `json:"subject_id"`
	MappingID             string    `json:"mapping_id"`
	MappingEpoch          int64     `json:"mapping_epoch"`
	UserRevocationVersion int64     `json:"user_revocation_version"`
	Kind                  string    `json:"kind"`
	ExpiresAt             time.Time `json:"expires_at"`
	SubjectLabel          string    `json:"subject_label"`
	OrganizationLabel     string    `json:"organization_label"`
}
type GrantBrowserAuthority interface {
	ResolveBrowser(context.Context, string) (GrantIdentity, error)
	RecheckBrowser(context.Context, string) (GrantIdentity, error)
}
type GrantConnectionAuthority interface {
	Current(context.Context, string) (ConnectionContext, error)
}

type GrantService struct {
	pool        *pgxpool.Pool
	station     string
	surface     Surface
	browser     GrantBrowserAuthority
	connections GrantConnectionAuthority
}

// Missing dependencies keep the domain service closed. No production identity,
// listener, provider adapter or public endpoint is implicitly installed here.
func NewGrantService(pool *pgxpool.Pool, station string, surface Surface, browser GrantBrowserAuthority, connections GrantConnectionAuthority) (*GrantService, error) {
	if pool == nil || !connectionIDValid(station) || surface.origin == "" {
		return nil, invalid()
	}
	return &GrantService{pool, station, surface, browser, connections}, nil
}

func grantSecret() (string, []byte, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, err
	}
	value := base64.RawURLEncoding.EncodeToString(raw)
	hash := sha256.Sum256([]byte(value))
	return value, hash[:], nil
}
func grantID() (string, error) { id, err := uuid.NewV7(); return id.String(), err }
func grantInvalid() error      { return &ProtocolError{"invalid_grant", "grant is not valid"} }
func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func grantLabel(value string) bool {
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) < 1 || utf8.RuneCountInString(value) > 128 {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func validGrantIdentity(p GrantIdentity, station string) bool {
	return p.StationID == station && p.Kind == "business_browser" && connectionIDValid(p.SessionID) && connectionIDValid(p.OrganizationID) && connectionIDValid(p.SubjectID) && connectionIDValid(p.MappingID) && p.MappingEpoch > 0 && p.UserRevocationVersion >= 0 && !p.ExpiresAt.IsZero() && grantLabel(p.SubjectLabel) && grantLabel(p.OrganizationLabel)
}
func sameGrantIdentity(a, b GrantIdentity) bool {
	return a.SessionID == b.SessionID && a.StationID == b.StationID && a.OrganizationID == b.OrganizationID && a.SubjectID == b.SubjectID && a.MappingID == b.MappingID && a.MappingEpoch == b.MappingEpoch && a.UserRevocationVersion == b.UserRevocationVersion && a.Kind == b.Kind
}
func (s *GrantService) resolve(ctx context.Context, ref string, internal bool) (GrantIdentity, error) {
	if s.browser == nil || s.connections == nil {
		return GrantIdentity{}, ErrConnectionUnavailable
	}
	if (internal && !connectionIDValid(ref)) || (!internal && !opaqueValue(ref, 4096)) {
		return GrantIdentity{}, ErrGrantDenied
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	var p GrantIdentity
	var err error
	if internal {
		p, err = s.browser.RecheckBrowser(ctx, ref)
	} else {
		p, err = s.browser.ResolveBrowser(ctx, ref)
	}
	if err != nil {
		if errors.Is(err, ErrGrantDenied) {
			return GrantIdentity{}, ErrGrantDenied
		}
		return GrantIdentity{}, ErrConnectionUnavailable
	}
	if !validGrantIdentity(p, s.station) || (internal && p.SessionID != ref) {
		return GrantIdentity{}, ErrGrantDenied
	}
	return p, nil
}

// These local shared locks prevent a concurrent membership/mapping revoke from
// committing before issuance while this transaction still uses its old state.
func (s *GrantService) localIdentity(ctx context.Context, tx pgx.Tx, p GrantIdentity, now time.Time) error {
	if !validGrantIdentity(p, s.station) || !p.ExpiresAt.After(now) {
		return ErrGrantDenied
	}
	var userKind, userStatus, orgStatus, role string
	var active, mappingActive bool
	var epoch, userVersion int64
	var lockedUntil *time.Time
	err := tx.QueryRow(ctx, `SELECT u.identity_kind,u.status,u.revocation_version,u.locked_until,o.status,m.role,m.active,x.active,x.mapping_epoch
 FROM station.external_identity_mappings x JOIN station.users u ON u.user_id=x.local_user_id
 JOIN station.organizations o ON o.organization_id=x.local_organization_id
 JOIN station.memberships m ON m.user_id=x.local_user_id AND m.organization_id=x.local_organization_id
 WHERE x.mapping_id=$1 AND x.station_id=$2 AND x.local_user_id=$3 AND x.local_organization_id=$4
 AND x.provider_ref=u.provider_ref AND x.external_subject_ref=u.provider_subject_ref FOR SHARE OF u,o,m,x`,
		p.MappingID, s.station, p.SubjectID, p.OrganizationID).Scan(&userKind, &userStatus, &userVersion, &lockedUntil, &orgStatus, &role, &active, &mappingActive, &epoch)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrGrantDenied
	}
	if err != nil {
		return ErrConnectionUnavailable
	}
	if userKind != "federated" || userStatus != "active" || orgStatus != "active" || role != "member" || !active || !mappingActive || epoch != p.MappingEpoch || userVersion != p.UserRevocationVersion || (lockedUntil != nil && lockedUntil.After(now)) {
		return ErrGrantDenied
	}
	return nil
}

func (s *GrantService) currentConnection(ctx context.Context, id string, p GrantIdentity) (ConnectionContext, error) {
	if s.connections == nil {
		return ConnectionContext{}, ErrConnectionUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	c, err := s.connections.Current(ctx, id)
	if err != nil {
		return c, err
	}
	if !connectionIDValid(id) || c.ConnectionID != id || c.StationID != s.station || c.OrganizationID != p.OrganizationID || c.OwnerUserID != p.SubjectID || c.Status != "active" || c.Revision < 1 || c.AuthorizationEpoch < 1 || c.Resource != s.surface.origin+"/mcp/desktop/"+id || !contextIdentifier.MatchString(c.DeviceID) || c.HostProductID != "workbuddy" || !supportedConnectionScope(c.ScopeID) {
		return ConnectionContext{}, ErrGrantDenied
	}
	return c, nil
}

func (s *GrantService) event(ctx context.Context, tx pgx.Tx, request, credential *string, action string) error {
	id, err := grantID()
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO station.desktop_oauth_events(event_id,station_id,authorization_request_id,credential_id,action)
 VALUES($1,$2,$3,$4,$5)`, id, s.station, request, credential, action)
	return err
}

type grantRecord struct {
	id, client, session, state string
	identity                   GrantIdentity
	connection                 ConnectionContext
	protocol                   AuthorizationRequest
	generation                 int64
	csrf                       []byte
	expires                    time.Time
	codeExpires                *time.Time
}

func (s *GrantService) record(ctx context.Context, tx pgx.Tx, id string, codeHash []byte) (grantRecord, error) {
	var r grantRecord
	var identityRaw, connectionRaw, protocolRaw []byte
	var connectionID string
	var row pgx.Row
	query := `SELECT authorization_request_id::text,client_id,browser_session_id::text,state,identity_snapshot,connection_snapshot,
 protocol_snapshot,expected_generation,csrf_hash,expires_at,code_expires_at,connection_id::text FROM station.desktop_oauth_authorizations WHERE station_id=$1 AND `
	if id != "" {
		row = tx.QueryRow(ctx, query+`authorization_request_id=$2 FOR UPDATE`, s.station, id)
	} else {
		row = tx.QueryRow(ctx, query+`code_hash=$2 FOR UPDATE`, s.station, codeHash)
	}
	err := row.Scan(&r.id, &r.client, &r.session, &r.state, &identityRaw, &connectionRaw, &protocolRaw, &r.generation, &r.csrf, &r.expires, &r.codeExpires, &connectionID)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, grantInvalid()
	}
	if err != nil {
		return r, ErrConnectionUnavailable
	}
	if json.Unmarshal(identityRaw, &r.identity) != nil || json.Unmarshal(connectionRaw, &r.connection) != nil || json.Unmarshal(protocolRaw, &r.protocol) != nil || r.session != r.identity.SessionID || r.client != r.protocol.ClientID || r.connection.ConnectionID != connectionID {
		return r, ErrConnectionUnavailable
	}
	return r, nil
}

func (s *GrantService) grantCount(ctx context.Context, tx pgx.Tx, connection string, now time.Time) (int, error) {
	var count int
	err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM station.desktop_credentials WHERE station_id=$1 AND connection_id=$2 AND state<>'revoked' AND expires_at>$3)
 + (SELECT count(*) FROM station.desktop_oauth_authorizations WHERE station_id=$1 AND connection_id=$2
 AND state='allowed' AND code_expires_at>$3)`, s.station, connection, now).Scan(&count)
	return count, err
}
