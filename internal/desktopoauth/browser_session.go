package desktopoauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// BrowserAuthentication identifies an already verified provider authentication.
// It is not a browser claim, Login cookie, service credential or bearer token.
// Concrete provider transport remains owned by the provider delivery contract.
type BrowserAuthentication struct {
	ProviderRef             string
	Issuer                  string
	RecipientClientRef      string
	StationID               string
	LocalOrganizationID     string
	SubjectRef              string
	CenterUserRef           string
	ExternalOrganizationRef string
	AuthenticationRef       string
	AuthenticationEpoch     int64
	IdentityRevision        string
}

type BrowserAuthenticationStatus struct {
	BrowserAuthentication
	Active         bool
	CheckedAt      time.Time
	LoginExpiresAt time.Time
}

// BrowserProvider must authenticate its registered service peer and check the
// real Login session AND account/organization membership on every call. There
// is no positive cache or offline permission. The request never chooses a URL.
type BrowserProvider interface {
	CheckAuthentication(context.Context, BrowserAuthentication) (BrowserAuthenticationStatus, error)
}

type BrowserProviderRegistration struct {
	Issuer             string
	RecipientClientRef string
	Client             BrowserProvider
}

type BrowserSessionService struct {
	pool      *pgxpool.Pool
	station   string
	providers map[string]BrowserProviderRegistration
}

var _ GrantBrowserAuthority = (*BrowserSessionService)(nil)

// NewBrowserSessionService only installs a resolver. It does not create or
// import sessions, accept caller-supplied identities, or mount a public route.
// Session creation requires the separate single-use provider exchange flow.
func NewBrowserSessionService(pool *pgxpool.Pool, station string, providers map[string]BrowserProviderRegistration) (*BrowserSessionService, error) {
	if pool == nil || !connectionIDValid(station) {
		return nil, invalid()
	}
	s := &BrowserSessionService{pool: pool, station: station, providers: make(map[string]BrowserProviderRegistration, len(providers))}
	for ref, registration := range providers {
		if !contextIdentifier.MatchString(ref) || !opaqueValue(registration.Issuer, 256) ||
			!contextIdentifier.MatchString(registration.RecipientClientRef) || registration.Client == nil {
			return nil, invalid()
		}
		s.providers[ref] = registration
	}
	return s, nil
}

type browserSessionFact struct {
	identity       GrantIdentity
	authentication BrowserAuthentication
	created        time.Time
	expires        time.Time
	lastSeen       time.Time
	revoked        *time.Time
	delivery       string
	deliveryEnd    *time.Time
	activated      *time.Time
}

func (s *BrowserSessionService) browserFact(ctx context.Context, q credentialQuery, secretHash []byte, id string, locked bool) (browserSessionFact, error) {
	var f browserSessionFact
	p, a := &f.identity, &f.authentication
	query := `SELECT session_id::text,station_id::text,organization_id::text,subject_id::text,mapping_id::text,
 mapping_epoch,user_revocation_version,credential_kind,subject_label,organization_label,
 provider_ref,issuer,recipient_client_ref,external_subject_ref,center_user_ref,external_organization_ref,
 authentication_ref,authentication_epoch,identity_revision,created_at,expires_at,last_seen_at,revoked_at,
 delivery_state,delivery_expires_at,activated_at
 FROM station.business_browser_sessions WHERE station_id=$1 AND `
	var key any = secretHash
	if id != "" {
		query += `session_id=$2`
		key = id
	} else {
		query += `secret_hash=$2`
	}
	if locked {
		query += ` FOR UPDATE`
	}
	err := q.QueryRow(ctx, query, s.station, key).Scan(&p.SessionID, &p.StationID, &p.OrganizationID, &p.SubjectID, &p.MappingID,
		&p.MappingEpoch, &p.UserRevocationVersion, &p.Kind, &p.SubjectLabel, &p.OrganizationLabel,
		&a.ProviderRef, &a.Issuer, &a.RecipientClientRef, &a.SubjectRef, &a.CenterUserRef, &a.ExternalOrganizationRef,
		&a.AuthenticationRef, &a.AuthenticationEpoch, &a.IdentityRevision, &f.created, &f.expires, &f.lastSeen, &f.revoked,
		&f.delivery, &f.deliveryEnd, &f.activated)
	if errors.Is(err, pgx.ErrNoRows) {
		return f, ErrGrantDenied
	}
	if err != nil {
		return f, ErrConnectionUnavailable
	}
	a.StationID, a.LocalOrganizationID = p.StationID, p.OrganizationID
	p.ExpiresAt = f.expires
	return f, nil
}

func (f browserSessionFact) active(now time.Time) bool {
	deliverable := (f.delivery == "active" && f.activated != nil && !f.activated.After(now) && !f.activated.Before(f.created)) ||
		(f.delivery == "pending_delivery" && f.activated == nil && f.deliveryEnd != nil && f.deliveryEnd.After(now))
	return f.revoked == nil && !f.created.After(now) && f.expires.After(now) &&
		!f.expires.After(f.created.Add(8*time.Hour)) && !f.lastSeen.Before(f.created) &&
		!f.lastSeen.After(now) && f.lastSeen.Add(30*time.Minute).After(now) && deliverable
}

func (s *BrowserSessionService) ResolveBrowser(ctx context.Context, secret string) (GrantIdentity, error) {
	if !validBrowserSecret(secret) {
		return GrantIdentity{}, ErrGrantDenied
	}
	hash := sha256.Sum256([]byte(secret))
	return s.resolveSession(ctx, hash[:], "", true)
}

func validBrowserSecret(secret string) bool {
	if len(secret) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(secret)
	return err == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == secret
}

// RevokeBrowser is local cleanup by the original browser secret. The same
// result is returned for unknown or already revoked secrets. It deliberately
// has no provider dependency, no privileged fallback and no cross-session ID.
func (s *BrowserSessionService) RevokeBrowser(ctx context.Context, secret string) error {
	if !validBrowserSecret(secret) {
		return ErrGrantDenied
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	hash := sha256.Sum256([]byte(secret))
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ErrConnectionUnavailable
	}
	defer tx.Rollback(context.Background())
	var session string
	err = tx.QueryRow(ctx, `UPDATE station.business_browser_sessions SET revoked_at=clock_timestamp()
 WHERE station_id=$1 AND secret_hash=$2 AND revoked_at IS NULL RETURNING session_id::text`, s.station, hash[:]).Scan(&session)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return ErrConnectionUnavailable
	}
	event, err := grantID()
	if err != nil {
		return ErrConnectionUnavailable
	}
	if _, err = tx.Exec(ctx, `INSERT INTO station.business_browser_events(event_id,station_id,session_id,action)
 VALUES($1,$2,$3,'session_revoked')`, event, s.station, session); err != nil {
		return ErrConnectionUnavailable
	}
	if tx.Commit(ctx) != nil {
		return ErrConnectionUnavailable
	}
	return nil
}

// RecheckBrowser accepts an internal ID looked up from a persisted grant. It
// cannot authenticate a browser and never extends browser idle lifetime. MCP
// traffic must not silently count as activity in the user's browser session.
func (s *BrowserSessionService) RecheckBrowser(ctx context.Context, id string) (GrantIdentity, error) {
	if !connectionIDValid(id) {
		return GrantIdentity{}, ErrGrantDenied
	}
	return s.resolveSession(ctx, nil, id, false)
}

func (s *BrowserSessionService) resolveSession(ctx context.Context, hash []byte, id string, touch bool) (GrantIdentity, error) {
	var empty GrantIdentity
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	before, err := s.browserFact(ctx, s.pool, hash, id, false)
	if err != nil {
		return empty, err
	}
	if !validGrantIdentity(before.identity, s.station) || !before.active(time.Now()) || (!touch && before.delivery != "active") {
		return empty, ErrGrantDenied
	}
	registration, ok := s.providers[before.authentication.ProviderRef]
	if !ok || registration.Client == nil {
		return empty, ErrConnectionUnavailable
	}
	if registration.Issuer != before.authentication.Issuer || registration.RecipientClientRef != before.authentication.RecipientClientRef {
		return empty, ErrGrantDenied
	}
	// Never retain a domain connection across provider I/O; MaxConns=1 is a
	// supported case, including a provider adapter reading the same local pool.
	started := time.Now()
	status, err := registration.Client.CheckAuthentication(ctx, before.authentication)
	if err != nil {
		if errors.Is(err, ErrGrantDenied) {
			return empty, ErrGrantDenied
		}
		return empty, ErrConnectionUnavailable
	}
	checked := time.Now()
	if !status.Active || status.BrowserAuthentication != before.authentication ||
		status.CheckedAt.Before(started.Add(-5*time.Second)) || status.CheckedAt.After(checked.Add(5*time.Second)) ||
		!status.LoginExpiresAt.After(checked) {
		return empty, ErrGrantDenied
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return empty, ErrConnectionUnavailable
	}
	defer tx.Rollback(context.Background())
	after, err := s.browserFact(ctx, tx, hash, id, true)
	if err != nil {
		return empty, err
	}
	var now time.Time
	if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil {
		return empty, ErrConnectionUnavailable
	}
	if after.identity != before.identity || after.authentication != before.authentication ||
		!after.active(now) || !status.LoginExpiresAt.After(now) {
		return empty, ErrGrantDenied
	}
	// Reuse the grant domain's exact member/mapping/version locks. Additionally
	// compare the provider's external organization to the immutable mapping.
	grants := GrantService{station: s.station}
	if err = grants.localIdentity(ctx, tx, after.identity, now); err != nil {
		return empty, err
	}
	var matches bool
	err = tx.QueryRow(ctx, `SELECT provider_ref=$2 AND external_subject_ref=$3 AND external_organization_ref=$4
 FROM station.external_identity_mappings WHERE mapping_id=$1`, after.identity.MappingID,
		after.authentication.ProviderRef, after.authentication.SubjectRef, after.authentication.ExternalOrganizationRef).Scan(&matches)
	if err != nil {
		return empty, ErrConnectionUnavailable
	}
	if !matches {
		return empty, ErrGrantDenied
	}
	if touch {
		if _, err = tx.Exec(ctx, `UPDATE station.business_browser_sessions SET last_seen_at=$2,
 activated_at=CASE WHEN delivery_state='pending_delivery' THEN $2 ELSE activated_at END,
 delivery_state='active' WHERE session_id=$1`, after.identity.SessionID, now); err != nil {
			return empty, ErrConnectionUnavailable
		}
	}
	if tx.Commit(ctx) != nil {
		return empty, ErrConnectionUnavailable
	}
	after.identity.ExpiresAt = minTime(after.expires, status.LoginExpiresAt).UTC()
	return after.identity, nil
}
