package identity

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
)

const ActivationInvalid Fault = "ACTIVATION_INVALID"

type LocalMemberRequest struct {
	Username string `json:"username"`
}
type MemberActivationRequest struct {
	Username       string `json:"username"`
	ActivationCode string `json:"activation_code"`
	Password       string `json:"password"`
}
type LocalMember struct {
	UserID              string    `json:"user_id"`
	Username            string    `json:"username"`
	Status              string    `json:"status"`
	ActivationExpiresAt time.Time `json:"activation_expires_at"`
	Revision            int64     `json:"revision"`
}
type LocalMemberCreation struct {
	Member         LocalMember `json:"member"`
	ActivationCode string      `json:"activation_code,omitempty"`
	Created        bool        `json:"created"`
}
type LocalMemberPage struct {
	Items []LocalMember `json:"items"`
	Next  string        `json:"next,omitempty"`
}
type MemberActivation struct {
	Activated bool   `json:"activated"`
	Username  string `json:"username"`
}

func validLocalUsername(username string) bool { return usernamePattern.MatchString(username) }
func validMemberPassword(password string) bool {
	return utf8.ValidString(password) && utf8.RuneCountInString(password) >= 12 && len(password) <= 72
}
func localMemberKey(key string) bool {
	id, e := uuid.Parse(key)
	return e == nil && id.String() == key && (id.Version() == 4 || id.Version() == 7)
}

// Only native local administrator sessions can manage members. In particular,
// an administrator's self_mcp credential is not a management session. Target
// member users are locked FOR UPDATE together with the actor (sorted by
// user_id) before any session row, per the station-wide lock order.
func (s *Service) localMemberManager(ctx context.Context, tx pgx.Tx, token string, targets ...string) (IdentityContext, error) {
	actor, err := s.lockedCredentialActor(ctx, tx, token, targets...)
	if err != nil {
		return actor, err
	}
	var role, kind string
	if err = tx.QueryRow(ctx, `SELECT m.role,u.identity_kind FROM station.memberships m JOIN station.users u USING(user_id) WHERE m.user_id=$1 AND m.organization_id=$2 FOR SHARE OF m,u`, actor.UserID, actor.OrganizationID).Scan(&role, &kind); err != nil {
		return actor, err
	}
	if role != "admin" || kind != "local_password" {
		return actor, Denied
	}
	return actor, nil
}

const localMemberColumns = `u.user_id::text,u.username,
 CASE WHEN a.revoked_at IS NOT NULL OR (a.activated_at IS NOT NULL AND (NOT m.active OR u.status<>'active')) THEN 'disabled'
 WHEN a.activated_at IS NOT NULL AND m.active AND u.status='active' THEN 'active'
 WHEN a.expires_at<=now() THEN 'expired' ELSE 'pending' END,
 a.expires_at,a.revision`
const localMemberJoin = ` FROM station.local_member_activations a JOIN station.users u USING(user_id)
 JOIN station.memberships m ON m.user_id=a.user_id AND m.organization_id=a.organization_id
 WHERE a.organization_id=$1 AND u.identity_kind='local_password' AND m.role='member'`

func scanLocalMember(row pgx.Row) (LocalMember, error) {
	var out LocalMember
	err := row.Scan(&out.UserID, &out.Username, &out.Status, &out.ActivationExpiresAt, &out.Revision)
	return out, err
}

func (s *Service) ListLocalMembers(ctx context.Context, token, after string, limit int) (LocalMemberPage, error) {
	out := LocalMemberPage{Items: []LocalMember{}}
	if limit < 1 || limit > 50 || (after != "" && !validUUIDv7(after)) {
		return out, Invalid
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(context.Background())
	actor, err := s.localMemberManager(ctx, tx, token)
	if err != nil {
		return out, err
	}
	rows, err := tx.Query(ctx, `SELECT `+localMemberColumns+localMemberJoin+` AND ($2='' OR u.user_id::text>$2) ORDER BY u.user_id LIMIT $3`, actor.OrganizationID, after, limit+1)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		m, e := scanLocalMember(rows)
		if e != nil {
			rows.Close()
			return out, e
		}
		out.Items = append(out.Items, m)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return out, err
	}
	if len(out.Items) > limit {
		out.Items = out.Items[:limit]
		out.Next = out.Items[limit-1].UserID
	}
	return out, tx.Commit(ctx)
}

func (s *Service) CreateLocalMember(ctx context.Context, requestID, token, key string, in LocalMemberRequest) (LocalMemberCreation, error) {
	var out LocalMemberCreation
	if !validLocalUsername(in.Username) || !localMemberKey(key) {
		return out, Invalid
	}
	username := strings.ToLower(in.Username)
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(context.Background())
	actor, err := s.localMemberManager(ctx, tx, token)
	if err != nil {
		return out, err
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,20261203))`, actor.OrganizationID+":"+key); err != nil {
		return out, err
	}
	existing, err := scanLocalMember(tx.QueryRow(ctx, `SELECT `+localMemberColumns+localMemberJoin+` AND a.creation_key=$2`, actor.OrganizationID, key))
	if err == nil {
		if existing.Username != username {
			return out, Conflict
		}
		out.Member = existing
		return out, tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return out, err
	}
	user, err := newID()
	if err != nil {
		return out, err
	}
	unused, _, err := newToken()
	if err != nil {
		return out, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(unused), bcrypt.DefaultCost)
	if err != nil {
		return out, err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO station.users(user_id,username,password_hash,status) VALUES($1,$2,$3,'disabled') ON CONFLICT(username) DO NOTHING`, user, username, string(hash))
	if err != nil {
		return out, err
	}
	if tag.RowsAffected() != 1 {
		return out, Conflict
	}
	if _, err = tx.Exec(ctx, `INSERT INTO station.memberships(user_id,organization_id,role,active) VALUES($1,$2,'member',false)`, user, actor.OrganizationID); err != nil {
		return out, err
	}
	code, digest, err := newToken()
	if err != nil {
		return out, err
	}
	expires := time.Now().UTC().Add(24 * time.Hour)
	if _, err = tx.Exec(ctx, `INSERT INTO station.local_member_activations(user_id,organization_id,created_by,creation_key,activation_hash,expires_at) VALUES($1,$2,$3,$4,$5,$6)`, user, actor.OrganizationID, actor.UserID, key, digest, expires); err != nil {
		return out, err
	}
	if err = audit(ctx, tx, requestID, "identity.local-member.create", "succeeded", &actor.UserID, &actor.OrganizationID, &actor.SessionID); err != nil {
		return out, err
	}
	out.Member, err = scanLocalMember(tx.QueryRow(ctx, `SELECT `+localMemberColumns+localMemberJoin+` AND u.user_id=$2`, actor.OrganizationID, user))
	if err != nil {
		return out, err
	}
	if err = tx.Commit(ctx); err != nil {
		return LocalMemberCreation{}, err
	}
	out.ActivationCode = code
	out.Created = true
	return out, nil
}

func (s *Service) UpdateLocalMember(ctx context.Context, requestID, token, userID string, revision int64, reissue bool) (LocalMemberCreation, error) {
	var out LocalMemberCreation
	if !validUUIDv7(userID) || revision < 1 {
		return out, Invalid
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(context.Background())
	actor, err := s.localMemberManager(ctx, tx, token, userID)
	if err != nil {
		return out, err
	}
	if userID == actor.UserID {
		return out, Denied
	}
	var activated, revoked *time.Time
	var current int64
	var userState string
	var active bool
	err = tx.QueryRow(ctx, `SELECT a.activated_at,a.revoked_at,a.revision,u.status,m.active`+localMemberJoin+` AND u.user_id=$2 FOR UPDATE OF a,u,m`, actor.OrganizationID, userID).Scan(&activated, &revoked, &current, &userState, &active)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, Denied
	}
	if err != nil {
		return out, err
	}
	if revision != current {
		return out, Conflict
	}
	action := "identity.local-member.disable"
	if reissue {
		if activated != nil || revoked != nil || userState != "disabled" || active {
			return out, Conflict
		}
		code, digest, e := newToken()
		if e != nil {
			return out, e
		}
		if _, err = tx.Exec(ctx, `UPDATE station.local_member_activations SET activation_hash=$2,expires_at=$3,revision=revision+1 WHERE user_id=$1`, userID, digest, time.Now().UTC().Add(24*time.Hour)); err != nil {
			return out, err
		}
		out.ActivationCode = code
		action = "identity.local-member.reissue"
	} else {
		if revoked != nil {
			return out, Conflict
		}
		if _, err = tx.Exec(ctx, `UPDATE station.memberships SET active=false WHERE user_id=$1 AND organization_id=$2 AND role='member'`, userID, actor.OrganizationID); err != nil {
			return out, err
		}
		if _, err = tx.Exec(ctx, `UPDATE station.local_member_activations SET revoked_at=now(),revision=revision+1 WHERE user_id=$1 AND organization_id=$2`, userID, actor.OrganizationID); err != nil {
			return out, err
		}
		if _, err = tx.Exec(ctx, `WITH revoked AS (UPDATE station.sessions SET revoked_at=now() WHERE user_id=$1 AND organization_id=$2 AND revoked_at IS NULL RETURNING session_id)
 UPDATE station.self_mcp_credentials
 SET secret_ciphertext=NULL,
     secret_key_id='',
     revision=CASE WHEN credential_id IN (SELECT session_id FROM revoked) THEN revision+1 ELSE revision END
 WHERE user_id=$1 AND organization_id=$2 AND (credential_id IN (SELECT session_id FROM revoked) OR secret_ciphertext IS NOT NULL OR secret_key_id<>'')`, userID, actor.OrganizationID); err != nil {
			return out, err
		}
	}
	if err = audit(ctx, tx, requestID, action, "succeeded", &actor.UserID, &actor.OrganizationID, &actor.SessionID); err != nil {
		return out, err
	}
	out.Member, err = scanLocalMember(tx.QueryRow(ctx, `SELECT `+localMemberColumns+localMemberJoin+` AND u.user_id=$2`, actor.OrganizationID, userID))
	if err != nil {
		return out, err
	}
	if err = tx.Commit(ctx); err != nil {
		return LocalMemberCreation{}, err
	}
	return out, nil
}

// Activation does not return a session. The member then signs in through the
// existing password login route; no admin credential is handed to the member.
func (s *Service) ActivateLocalMember(ctx context.Context, requestID string, in MemberActivationRequest) (MemberActivation, error) {
	var out MemberActivation
	if !validLocalUsername(in.Username) || !validBearerToken(in.ActivationCode) {
		return out, ActivationInvalid
	}
	if !validMemberPassword(in.Password) {
		return out, Invalid
	}
	sum := sha256.Sum256([]byte(in.ActivationCode))
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(context.Background())
	// User row first (station-wide order), then activation/membership rows.
	var lockedUser string
	err = tx.QueryRow(ctx, `SELECT user_id::text FROM station.users WHERE username=$1 FOR UPDATE`, strings.ToLower(in.Username)).Scan(&lockedUser)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ActivationInvalid
	}
	if err != nil {
		return out, err
	}
	var user, org, username, userState, role, kind, orgState string
	var active bool
	var expiry time.Time
	var activated, revoked *time.Time
	err = tx.QueryRow(ctx, `SELECT u.user_id::text,a.organization_id::text,u.username,u.status,m.role,u.identity_kind,o.status,m.active,a.expires_at,a.activated_at,a.revoked_at
 FROM station.local_member_activations a JOIN station.users u USING(user_id)
 JOIN station.memberships m ON m.user_id=a.user_id AND m.organization_id=a.organization_id
 JOIN station.organizations o ON o.organization_id=a.organization_id
 WHERE u.username=$1 AND a.activation_hash=$2 FOR UPDATE OF a,u,m FOR SHARE OF o`, strings.ToLower(in.Username), sum[:]).Scan(&user, &org, &username, &userState, &role, &kind, &orgState, &active, &expiry, &activated, &revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ActivationInvalid
	}
	if err != nil {
		return out, err
	}
	if activated != nil || revoked != nil || !expiry.After(time.Now()) || userState != "disabled" || active || role != "member" || kind != "local_password" || orgState != "active" {
		return out, ActivationInvalid
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
	if err != nil {
		return out, err
	}
	if _, err = tx.Exec(ctx, `UPDATE station.users SET password_hash=$2,status='active',failed_logins=0,locked_until=NULL WHERE user_id=$1`, user, string(hash)); err != nil {
		return out, err
	}
	if _, err = tx.Exec(ctx, `UPDATE station.memberships SET active=true WHERE user_id=$1 AND organization_id=$2 AND role='member'`, user, org); err != nil {
		return out, err
	}
	if _, err = tx.Exec(ctx, `UPDATE station.local_member_activations SET activated_at=now(),revision=revision+1 WHERE user_id=$1`, user); err != nil {
		return out, err
	}
	if err = audit(ctx, tx, requestID, "identity.local-member.activate", "succeeded", &user, &org, nil); err != nil {
		return out, err
	}
	out = MemberActivation{true, username}
	return out, tx.Commit(ctx)
}
