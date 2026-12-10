package identity

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
)

// PasswordChangeRequest values are never trimmed, truncated or logged.
type PasswordChangeRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

type PasswordChange struct {
	Changed bool `json:"changed"`
}

// StationSettings is the Station-wide singleton settings view. effective_name
// uses the same derivation as IdentityContext.station_name.
type StationSettings struct {
	StationID     string    `json:"station_id"`
	DisplayName   string    `json:"display_name"`
	EffectiveName string    `json:"effective_name"`
	CoreVersion   string    `json:"core_version"`
	Revision      int64     `json:"revision"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// StationSettingsUpdate requires display_name to be present; empty clears it.
type StationSettingsUpdate struct {
	DisplayName *string `json:"display_name"`
}

const passwordFailureLimit = 5
const passwordLockDuration = 15 * time.Minute

// ValidPasswordChange applies the byte/rune limits without trimming.
func ValidPasswordChange(in PasswordChangeRequest) bool {
	if !utf8.ValidString(in.CurrentPassword) || len(in.CurrentPassword) < 1 || len(in.CurrentPassword) > 72 {
		return false
	}
	return validMemberPassword(in.NewPassword) && in.NewPassword != in.CurrentPassword
}

// NormalizeStationDisplayName trims surrounding whitespace and accepts 0..64
// runes without Unicode control characters.
func NormalizeStationDisplayName(value string) (string, bool) {
	if !utf8.ValidString(value) {
		return "", false
	}
	value = strings.TrimSpace(value)
	if utf8.RuneCountInString(value) > 64 {
		return "", false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	return value, true
}

// ChangePassword changes the caller's own local password from a native browser
// session. Lock order: owner user FOR UPDATE, then the caller session row, then
// organization/membership FOR SHARE, then the other session rows in session_id
// order. Failed-attempt counters, lock and denied audits are committed before
// the business error is returned.
func (s *Service) ChangePassword(ctx context.Context, requestID, token string, in PasswordChangeRequest) (PasswordChange, error) {
	var out PasswordChange
	if !ValidPasswordChange(in) {
		return out, Invalid
	}
	if !validBearerToken(token) {
		return out, Unauthenticated
	}
	sum := sha256.Sum256([]byte(token))
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(context.Background())
	owner, err := lockTokenUsers(ctx, tx, sum[:], true)
	if err != nil {
		return out, err
	}
	var sessionID, org, kind, userState, identityKind, orgState, role string
	var hash *string
	var revoked, until *time.Time
	var expires time.Time
	var sessionVersion, userVersion int64
	var failed int
	var active bool
	err = tx.QueryRow(ctx, `SELECT se.session_id::text,se.organization_id::text,se.expires_at,se.revocation_version,se.revoked_at,se.credential_kind,
 u.revocation_version,u.status,u.identity_kind,u.password_hash,u.failed_logins,u.locked_until,o.status,m.role,m.active
 FROM station.sessions se JOIN station.users u USING(user_id) JOIN station.organizations o USING(organization_id)
 JOIN station.memberships m ON m.user_id=se.user_id AND m.organization_id=se.organization_id
 WHERE se.token_hash=$1 AND se.user_id=$2 FOR UPDATE OF se FOR SHARE OF o,m`, sum[:], owner).Scan(&sessionID, &org, &expires, &sessionVersion, &revoked, &kind,
		&userVersion, &userState, &identityKind, &hash, &failed, &until, &orgState, &role, &active)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, Unauthenticated
	}
	if err != nil {
		return out, err
	}
	now := time.Now().UTC()
	if revoked != nil || sessionVersion != userVersion {
		return out, Revoked
	}
	if !expires.After(now) {
		return out, Unauthenticated
	}
	if kind != "session" || userState != "active" || orgState != "active" || !active || (role != "admin" && role != "member") || !passwordIdentity(identityKind, hash) {
		return out, Denied
	}
	deny := func(code Fault) (PasswordChange, error) {
		if e := audit(ctx, tx, requestID, "identity.password.change", "denied", &owner, &org, &sessionID); e != nil {
			return out, e
		}
		if e := tx.Commit(ctx); e != nil {
			return out, e
		}
		return out, code
	}
	if until != nil && until.After(now) {
		// Locked period: even a correct password is refused; neither the lock
		// period nor the failure counter changes.
		return deny(Locked)
	}
	if until != nil {
		failed = 0
		if err = audit(ctx, tx, requestID, "identity.unlock", "succeeded", &owner, nil, nil); err != nil {
			return out, err
		}
		if _, err = tx.Exec(ctx, "UPDATE station.users SET failed_logins=0,locked_until=NULL WHERE user_id=$1", owner); err != nil {
			return out, err
		}
	}
	if bcrypt.CompareHashAndPassword([]byte(*hash), []byte(in.CurrentPassword)) != nil {
		failed++
		var lock *time.Time
		code := Unauthenticated
		if failed >= passwordFailureLimit {
			t := now.Add(passwordLockDuration)
			lock = &t
			code = Locked
			if err = audit(ctx, tx, requestID, "identity.lock", "succeeded", &owner, nil, nil); err != nil {
				return out, err
			}
		}
		if _, err = tx.Exec(ctx, "UPDATE station.users SET failed_logins=$2,locked_until=$3 WHERE user_id=$1", owner, failed, lock); err != nil {
			return out, err
		}
		return deny(code)
	}
	next, err := bcrypt.GenerateFromPassword([]byte(in.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		return out, err
	}
	if _, err = tx.Exec(ctx, "UPDATE station.users SET password_hash=$2,failed_logins=0,locked_until=NULL WHERE user_id=$1", owner, string(next)); err != nil {
		return out, err
	}
	// Other native browser sessions of this user in every organization, locked
	// in session_id order. revocation_version and MCP credentials are untouched.
	if _, err = tx.Exec(ctx, `UPDATE station.sessions SET revoked_at=now() WHERE session_id IN (
 SELECT session_id FROM station.sessions WHERE user_id=$1 AND credential_kind='session' AND revoked_at IS NULL AND session_id<>$2
 ORDER BY session_id FOR UPDATE)`, owner, sessionID); err != nil {
		return out, err
	}
	if err = audit(ctx, tx, requestID, "identity.password.change", "succeeded", &owner, &org, &sessionID); err != nil {
		return out, err
	}
	if err = tx.Commit(ctx); err != nil {
		return out, err
	}
	return PasswordChange{Changed: true}, nil
}

func (s *Service) readStationSettings(ctx context.Context, tx pgx.Tx, actor IdentityContext, lock bool) (StationSettings, error) {
	out := StationSettings{StationID: s.StationID, CoreVersion: s.CoreVersion}
	query := `SELECT station_id::text,display_name,revision,updated_at FROM station.configuration WHERE singleton`
	if lock {
		query += ` FOR UPDATE`
	}
	if err := tx.QueryRow(ctx, query).Scan(&out.StationID, &out.DisplayName, &out.Revision, &out.UpdatedAt); err != nil {
		return out, err
	}
	out.UpdatedAt = out.UpdatedAt.UTC()
	out.EffectiveName = s.EffectiveStationName(out.DisplayName, actor.OrganizationName)
	return out, nil
}

// StationSettings returns the global singleton to any valid native admin or
// member session. MCP credentials are refused by credentialActor.
func (s *Service) StationSettings(ctx context.Context, token string) (StationSettings, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return StationSettings{}, err
	}
	defer tx.Rollback(context.Background())
	actor, err := s.credentialActor(ctx, tx, token)
	if err != nil {
		return StationSettings{}, err
	}
	out, err := s.readStationSettings(ctx, tx, actor, false)
	if err != nil {
		return out, err
	}
	return out, tx.Commit(ctx)
}

// UpdateStationSettings renames the Station. Only a native local_password
// organization admin may write; the configuration row is locked, the revision
// compared, updated, incremented and audited atomically.
func (s *Service) UpdateStationSettings(ctx context.Context, requestID, token string, revision int64, in StationSettingsUpdate) (StationSettings, error) {
	if revision < 1 || in.DisplayName == nil {
		return StationSettings{}, Invalid
	}
	name, ok := NormalizeStationDisplayName(*in.DisplayName)
	if !ok {
		return StationSettings{}, Invalid
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return StationSettings{}, err
	}
	defer tx.Rollback(context.Background())
	actor, err := s.credentialActor(ctx, tx, token)
	if err != nil {
		return StationSettings{}, err
	}
	if len(actor.Roles) != 1 || actor.Roles[0] != "admin" || actor.IdentityKind != "local_password" {
		return StationSettings{}, Denied
	}
	current, err := s.readStationSettings(ctx, tx, actor, true)
	if err != nil {
		return current, err
	}
	if current.Revision != revision {
		return StationSettings{}, Precondition
	}
	out := StationSettings{StationID: s.StationID, CoreVersion: s.CoreVersion}
	if err = tx.QueryRow(ctx, `UPDATE station.configuration SET display_name=$1,revision=revision+1,updated_at=now() WHERE singleton
 RETURNING station_id::text,display_name,revision,updated_at`, name).Scan(&out.StationID, &out.DisplayName, &out.Revision, &out.UpdatedAt); err != nil {
		return StationSettings{}, err
	}
	out.UpdatedAt = out.UpdatedAt.UTC()
	out.EffectiveName = s.EffectiveStationName(out.DisplayName, actor.OrganizationName)
	if err = audit(ctx, tx, requestID, "station.settings.update", "succeeded", &actor.UserID, &actor.OrganizationID, &actor.SessionID); err != nil {
		return StationSettings{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return StationSettings{}, err
	}
	return out, nil
}
