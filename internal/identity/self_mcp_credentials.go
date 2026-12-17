package identity

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// MCPCredentialRequest distinguishes an omitted client_id (nil, normalized to
// "mcp") from an explicit value; an explicit empty string is invalid.
type MCPCredentialRequest struct {
	Label    string  `json:"label"`
	ClientID *string `json:"client_id,omitempty"`
	TTLDays  int     `json:"ttl_days"`
}

// MCPCredential is the fixed eleven-key metadata wire shape. last_used_at,
// revoked_at and deleted_at are always present (null when unset); list
// responses return only active credentials, and can_copy reports whether the
// row holds recoverable AES-256-GCM ciphertext.
type MCPCredential struct {
	ID          string     `json:"credential_id"`
	Label       string     `json:"label"`
	ClientID    string     `json:"client_id"`
	TokenPrefix string     `json:"token_prefix"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	LastUsedAt  *time.Time `json:"last_used_at"`
	RevokedAt   *time.Time `json:"revoked_at"`
	DeletedAt   *time.Time `json:"deleted_at"`
	Revision    int64      `json:"revision"`
	CanCopy     bool       `json:"can_copy"`
}

type MCPCredentialCreation struct {
	Credential MCPCredential `json:"credential"`
	Secret     string        `json:"secret,omitempty"`
	Created    bool          `json:"created"`
}

type MCPCredentialPage struct {
	Items []MCPCredential `json:"items"`
	Next  string          `json:"next,omitempty"`
}

// MCPCredentialProbe reports server-side credential validity only. It never
// authenticates with the target secret and never touches last_used_at/revision.
type MCPCredentialProbe struct {
	OK           bool      `json:"ok"`
	Status       string    `json:"status"`
	CredentialID string    `json:"credential_id"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type MCPCredentialDeletion struct {
	Deleted      bool   `json:"deleted"`
	CredentialID string `json:"credential_id"`
}

// MCPCredentialSecret is returned only by on-demand same-owner reveal.
type MCPCredentialSecret struct {
	CredentialID string `json:"credential_id"`
	Secret       string `json:"secret"`
}

var (
	ErrCredentialLimit                = Fault("CREDENTIAL_LIMIT")
	ErrMCPCredentialCipherUnavailable = errors.New("mcp credential encryption unavailable")
)

const mcpCredentialKeyID = "v1"

func (s *Service) mcpCredentialAAD(organizationID, userID, credentialID string) []byte {
	return []byte("vf.self_mcp.v1:" + s.StationID + ":" + organizationID + ":" + userID + ":" + credentialID)
}

func (s *Service) encryptMCPCredentialSecret(organizationID, userID, credentialID, secret string) ([]byte, error) {
	if s.mcpCipher == nil {
		return nil, ErrMCPCredentialCipherUnavailable
	}
	nonce := make([]byte, s.mcpCipher.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.mcpCipher.Seal(nonce, nonce, []byte(secret), s.mcpCredentialAAD(organizationID, userID, credentialID)), nil
}

func (s *Service) decryptMCPCredentialSecret(organizationID, userID, credentialID string, ciphertext []byte) (string, error) {
	if s.mcpCipher == nil {
		return "", ErrMCPCredentialCipherUnavailable
	}
	ns := s.mcpCipher.NonceSize()
	if len(ciphertext) < ns+s.mcpCipher.Overhead() {
		return "", ErrMCPCredentialCipherUnavailable
	}
	plain, err := s.mcpCipher.Open(nil, ciphertext[:ns], ciphertext[ns:], s.mcpCredentialAAD(organizationID, userID, credentialID))
	if err != nil {
		return "", ErrMCPCredentialCipherUnavailable
	}
	secret := string(plain)
	if !validBearerToken(secret) {
		return "", ErrMCPCredentialCipherUnavailable
	}
	return secret, nil
}

// DefaultMCPClientID is the generic client identifier used when client_id is omitted.
const DefaultMCPClientID = "mcp"

const (
	maxActiveMCPCredentials = 20
	maxDailyMCPCredentials  = 50
)

func validMCPClientID(v string) bool {
	return v == DefaultMCPClientID || v == "workbuddy" || v == "codex" || v == "antigravity"
}

func validMCPTTL(days int) bool {
	return days == 7 || days == 30 || days == 90 || days == 180 || days == 365
}

// normalizeCredentialRequest validates the request and returns the normalized
// client id. Omitted client_id becomes "mcp" before request hashing.
func normalizeCredentialRequest(in MCPCredentialRequest) (string, bool) {
	if in.Label == "" || strings.TrimSpace(in.Label) != in.Label || !utf8.ValidString(in.Label) || utf8.RuneCountInString(in.Label) > 80 {
		return "", false
	}
	for _, r := range in.Label {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	client := DefaultMCPClientID
	if in.ClientID != nil {
		client = *in.ClientID
	}
	if !validMCPClientID(client) || !validMCPTTL(in.TTLDays) {
		return "", false
	}
	return client, true
}

// credentialRequestDigest hashes the normalized request. The canonical JSON is
// byte-identical to the pre-0038 encoding for explicit legacy client ids, so
// existing idempotency ledgers keep replaying.
func credentialRequestDigest(label, client string, ttlDays int) [32]byte {
	body, _ := json.Marshal(struct {
		Label    string `json:"label"`
		ClientID string `json:"client_id"`
		TTLDays  int    `json:"ttl_days"`
	}{label, client, ttlDays})
	return sha256.Sum256(body)
}

// TokenDisplayPrefix is the non-secret display mask stored for new credentials.
func TokenDisplayPrefix(secret string) string {
	if len(secret) < 4 {
		return ""
	}
	return "vfs_••••" + secret[len(secret)-4:]
}

// A native browser session is required to manage credentials. MCP credentials,
// including old administrator tokens, cannot mint or enumerate other tokens.
func (s *Service) credentialActor(ctx context.Context, tx pgx.Tx, token string) (IdentityContext, error) {
	return s.lockedCredentialActor(ctx, tx, token)
}

// lockedCredentialActor validates a native session while following the
// station-wide lock order: the owner user row (FOR SHARE) and any target users
// (FOR UPDATE, sorted by user_id) before the caller's session row.
func (s *Service) lockedCredentialActor(ctx context.Context, tx pgx.Tx, token string, targets ...string) (IdentityContext, error) {
	var out IdentityContext
	if !validBearerToken(token) {
		return out, Unauthenticated
	}
	sum := sha256.Sum256([]byte(token))
	owner, err := lockTokenUsers(ctx, tx, sum[:], false, targets...)
	if err != nil {
		return out, err
	}
	var revoked, locked *time.Time
	var userVersion int64
	var userState, orgState, role, kind, displayName string
	var active bool
	err = tx.QueryRow(ctx, `SELECT se.session_id::text,se.user_id::text,se.organization_id::text,se.revocation_version,se.issued_at,se.expires_at,se.revoked_at,se.credential_kind,
 u.username,u.identity_kind,u.revocation_version,u.status,u.locked_until,o.name,o.status,o.policy_version,m.role,m.active,`+stationDisplayName+`
 FROM station.sessions se JOIN station.users u USING(user_id) JOIN station.organizations o USING(organization_id)
 JOIN station.memberships m ON m.user_id=se.user_id AND m.organization_id=se.organization_id
 WHERE se.token_hash=$1 AND se.user_id=$2 FOR UPDATE OF se FOR SHARE OF u,o,m`, sum[:], owner).Scan(&out.SessionID, &out.UserID, &out.OrganizationID, &out.RevocationVersion, &out.IssuedAt, &out.ExpiresAt, &revoked, &kind,
		&out.Username, &out.IdentityKind, &userVersion, &userState, &locked, &out.OrganizationName, &orgState, &out.PolicyVersion, &role, &active, &displayName)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, Unauthenticated
	}
	if err != nil {
		return out, err
	}
	now := time.Now().UTC()
	if revoked != nil || out.RevocationVersion != userVersion || !out.ExpiresAt.After(now) {
		return out, Revoked
	}
	if kind != "session" || userState != "active" || orgState != "active" || !active || (role != "admin" && role != "member") {
		return out, Denied
	}
	if locked != nil && locked.After(now) {
		return out, Locked
	}
	out.Roles = []string{role}
	out.StationName = s.EffectiveStationName(displayName, out.OrganizationName)
	return out, nil
}

const credentialColumns = `c.credential_id::text,c.label,c.client_id,c.token_prefix,c.created_at,se.expires_at,c.last_used_at,se.revoked_at,c.deleted_at,c.revision,(c.secret_ciphertext IS NOT NULL AND se.revoked_at IS NULL AND c.deleted_at IS NULL AND se.expires_at>now())`

func scanCredential(row pgx.Row) (MCPCredential, error) {
	var out MCPCredential
	err := row.Scan(&out.ID, &out.Label, &out.ClientID, &out.TokenPrefix, &out.CreatedAt, &out.ExpiresAt, &out.LastUsedAt, &out.RevokedAt, &out.DeletedAt, &out.Revision, &out.CanCopy)
	return out, err
}

func ownerLock(ctx context.Context, tx pgx.Tx, actor IdentityContext) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,20261202))`, actor.UserID+":"+actor.OrganizationID)
	return err
}

// lockOwnedCredential locks the target session row and then its metadata row
// (se -> c), scoped to the caller's own user and organization. A credential that
// does not exist or belongs to someone else is indistinguishable (Denied).
func lockOwnedCredential(ctx context.Context, tx pgx.Tx, actor IdentityContext, id string) (MCPCredential, error) {
	var found string
	err := tx.QueryRow(ctx, `SELECT se.session_id::text FROM station.sessions se JOIN station.self_mcp_credentials c ON c.credential_id=se.session_id
 WHERE se.session_id=$1 AND c.user_id=$2 AND c.organization_id=$3 FOR UPDATE OF se`, id, actor.UserID, actor.OrganizationID).Scan(&found)
	if errors.Is(err, pgx.ErrNoRows) {
		return MCPCredential{}, Denied
	}
	if err != nil {
		return MCPCredential{}, err
	}
	out, err := scanCredential(tx.QueryRow(ctx, `SELECT `+credentialColumns+` FROM station.self_mcp_credentials c JOIN station.sessions se ON se.session_id=c.credential_id
 WHERE c.credential_id=$1 AND c.user_id=$2 AND c.organization_id=$3 FOR UPDATE OF c`, id, actor.UserID, actor.OrganizationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return out, Denied
	}
	return out, err
}

func (s *Service) CreateMCPCredential(ctx context.Context, requestID, token, key string, in MCPCredentialRequest) (MCPCredentialCreation, error) {
	var out MCPCredentialCreation
	id, err := uuid.Parse(key)
	if err != nil || id.String() != key || (id.Version() != 4 && id.Version() != 7) {
		return out, Invalid
	}
	client, ok := normalizeCredentialRequest(in)
	if !ok {
		return out, Invalid
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(context.Background())
	actor, err := s.credentialActor(ctx, tx, token)
	if err != nil {
		return out, err
	}
	// Serialize issuance, retry lookup, quota, revoke and delete for this exact owner.
	if err = ownerLock(ctx, tx, actor); err != nil {
		return out, err
	}
	digest := credentialRequestDigest(in.Label, client, in.TTLDays)
	var previous []byte
	// Tombstones still participate in replay: never re-issue or resurrect.
	err = tx.QueryRow(ctx, `SELECT request_sha256 FROM station.self_mcp_credentials WHERE user_id=$1 AND organization_id=$2 AND creation_key=$3`, actor.UserID, actor.OrganizationID, key).Scan(&previous)
	if err == nil {
		if !bytes.Equal(previous, digest[:]) {
			return out, Conflict
		}
		out.Credential, err = scanCredential(tx.QueryRow(ctx, `SELECT `+credentialColumns+` FROM station.self_mcp_credentials c JOIN station.sessions se ON se.session_id=c.credential_id WHERE c.user_id=$1 AND c.organization_id=$2 AND c.creation_key=$3`, actor.UserID, actor.OrganizationID, key))
		if err != nil {
			return out, err
		}
		return out, tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return out, err
	}
	if s.mcpCipher == nil {
		return out, ErrMCPCredentialCipherUnavailable
	}
	if err = checkCredentialCapacity(ctx, tx, actor); err != nil {
		return out, err
	}
	credentialID, err := newID()
	if err != nil {
		return out, err
	}
	secret, hash, err := newToken()
	if err != nil {
		return out, err
	}
	prefix := TokenDisplayPrefix(secret)
	ciphertext, err := s.encryptMCPCredentialSecret(actor.OrganizationID, actor.UserID, credentialID, secret)
	if err != nil {
		return out, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	expires := now.Add(time.Duration(in.TTLDays) * 24 * time.Hour)
	_, err = tx.Exec(ctx, `INSERT INTO station.sessions(session_id,user_id,organization_id,token_hash,issued_at,expires_at,revocation_version,credential_kind) VALUES($1,$2,$3,$4,$5,$6,$7,'self_mcp')`, credentialID, actor.UserID, actor.OrganizationID, hash, now, expires, actor.RevocationVersion)
	if err != nil {
		return out, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO station.self_mcp_credentials(credential_id,user_id,organization_id,label,client_id,creation_key,request_sha256,created_at,token_prefix,secret_ciphertext,secret_key_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, credentialID, actor.UserID, actor.OrganizationID, in.Label, client, key, digest[:], now, prefix, ciphertext, mcpCredentialKeyID)
	if err != nil {
		return out, err
	}
	if err = audit(ctx, tx, requestID, "identity.self_mcp.create", "succeeded", &actor.UserID, &actor.OrganizationID, &credentialID); err != nil {
		return out, err
	}
	if err = tx.Commit(ctx); err != nil {
		return out, err
	}
	return MCPCredentialCreation{MCPCredential{ID: credentialID, Label: in.Label, ClientID: client, TokenPrefix: prefix, CreatedAt: now, ExpiresAt: expires, Revision: 1, CanCopy: true}, secret, true}, nil
}

func (s *Service) ListMCPCredentials(ctx context.Context, token, after string, limit int) (MCPCredentialPage, error) {
	out := MCPCredentialPage{Items: []MCPCredential{}}
	if limit < 1 || limit > 50 || (after != "" && !validUUIDv7(after)) {
		return out, Invalid
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(context.Background())
	actor, err := s.credentialActor(ctx, tx, token)
	if err != nil {
		return out, err
	}
	rows, err := tx.Query(ctx, `SELECT `+credentialColumns+` FROM station.self_mcp_credentials c JOIN station.sessions se ON se.session_id=c.credential_id WHERE c.user_id=$1 AND c.organization_id=$2 AND c.deleted_at IS NULL AND se.revoked_at IS NULL AND se.expires_at>now() AND ($3='' OR c.credential_id::text<$3) ORDER BY c.credential_id DESC LIMIT $4`, actor.UserID, actor.OrganizationID, after, limit+1)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		v, e := scanCredential(rows)
		if e != nil {
			rows.Close()
			return out, e
		}
		out.Items = append(out.Items, v)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return out, err
	}
	if len(out.Items) > limit {
		out.Items = out.Items[:limit]
		out.Next = out.Items[limit-1].ID
	}
	return out, tx.Commit(ctx)
}

func (s *Service) RevokeMCPCredential(ctx context.Context, requestID, token, id string, revision int64) (MCPCredential, error) {
	var out MCPCredential
	if !validUUIDv7(id) || revision < 1 {
		return out, Invalid
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(context.Background())
	actor, err := s.credentialActor(ctx, tx, token)
	if err != nil {
		return out, err
	}
	if err = ownerLock(ctx, tx, actor); err != nil {
		return out, err
	}
	out, err = lockOwnedCredential(ctx, tx, actor, id)
	if err != nil {
		return out, err
	}
	if out.DeletedAt != nil {
		return MCPCredential{}, Conflict
	}
	if out.RevokedAt != nil {
		return out, tx.Commit(ctx)
	}
	if out.Revision != revision {
		return out, Conflict
	}
	now := time.Now().UTC()
	if _, err = tx.Exec(ctx, `UPDATE station.sessions SET revoked_at=$2 WHERE session_id=$1`, id, now); err != nil {
		return out, err
	}
	if _, err = tx.Exec(ctx, `UPDATE station.self_mcp_credentials SET secret_ciphertext=NULL,secret_key_id='',revision=revision+1 WHERE credential_id=$1`, id); err != nil {
		return out, err
	}
	if err = audit(ctx, tx, requestID, "identity.self_mcp.revoke", "succeeded", &actor.UserID, &actor.OrganizationID, &id); err != nil {
		return out, err
	}
	out.Revision++
	out.RevokedAt = &now
	out.CanCopy = false
	return out, tx.Commit(ctx)
}

// RevealMCPCredentialSecret decrypts and returns the plaintext secret of an
// active, same-owner MCP credential. It follows user -> caller session ->
// owner advisory lock -> target se -> target c, writes identity.self_mcp.reveal
// without touching last_used_at or revision, and rolls back if audit fails.
func (s *Service) RevealMCPCredentialSecret(ctx context.Context, requestID, token, id string) (MCPCredentialSecret, error) {
	var out MCPCredentialSecret
	if !validUUIDv7(id) {
		return out, Invalid
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(context.Background())
	actor, err := s.credentialActor(ctx, tx, token)
	if err != nil {
		return out, err
	}
	if err = ownerLock(ctx, tx, actor); err != nil {
		return out, err
	}
	var kind string
	var revoked *time.Time
	var expires time.Time
	var sessionVersion int64
	err = tx.QueryRow(ctx, `SELECT se.credential_kind,se.revoked_at,se.expires_at,se.revocation_version
 FROM station.sessions se JOIN station.self_mcp_credentials c ON c.credential_id=se.session_id
 WHERE se.session_id=$1 AND c.user_id=$2 AND c.organization_id=$3 FOR UPDATE OF se`, id, actor.UserID, actor.OrganizationID).Scan(&kind, &revoked, &expires, &sessionVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, Denied
	}
	if err != nil {
		return out, err
	}
	if kind != "self_mcp" {
		return out, Denied
	}
	var deleted *time.Time
	var ciphertext []byte
	var keyID string
	err = tx.QueryRow(ctx, `SELECT c.deleted_at,c.secret_ciphertext,c.secret_key_id
 FROM station.self_mcp_credentials c
 WHERE c.credential_id=$1 AND c.user_id=$2 AND c.organization_id=$3 FOR UPDATE OF c`, id, actor.UserID, actor.OrganizationID).Scan(&deleted, &ciphertext, &keyID)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, Denied
	}
	if err != nil {
		return out, err
	}
	now := time.Now().UTC()
	if revoked != nil || deleted != nil || !expires.After(now) || sessionVersion != actor.RevocationVersion || len(ciphertext) == 0 || keyID == "" {
		return out, Conflict
	}
	if keyID != mcpCredentialKeyID {
		return out, ErrMCPCredentialCipherUnavailable
	}
	secret, err := s.decryptMCPCredentialSecret(actor.OrganizationID, actor.UserID, id, ciphertext)
	if err != nil {
		return out, err
	}
	if err = audit(ctx, tx, requestID, "identity.self_mcp.reveal", "succeeded", &actor.UserID, &actor.OrganizationID, &id); err != nil {
		return out, err
	}
	if err = tx.Commit(ctx); err != nil {
		return out, err
	}
	return MCPCredentialSecret{CredentialID: id, Secret: secret}, nil
}

// DeleteMCPCredential logically deletes the caller's own credential. Ownership
// is checked before idempotency: unknown or foreign ids are Denied, an existing
// tombstone of the same owner returns the same success without new revision or
// audit, and a live row requires the current revision.
func (s *Service) DeleteMCPCredential(ctx context.Context, requestID, token, id string, revision int64) (MCPCredentialDeletion, error) {
	var out MCPCredentialDeletion
	if !validUUIDv7(id) || revision < 1 {
		return out, Invalid
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(context.Background())
	actor, err := s.credentialActor(ctx, tx, token)
	if err != nil {
		return out, err
	}
	if err = ownerLock(ctx, tx, actor); err != nil {
		return out, err
	}
	current, err := lockOwnedCredential(ctx, tx, actor, id)
	if err != nil {
		return out, err
	}
	if current.DeletedAt != nil {
		return MCPCredentialDeletion{true, id}, tx.Commit(ctx)
	}
	if current.Revision != revision {
		return out, Conflict
	}
	if _, err = tx.Exec(ctx, `UPDATE station.sessions SET revoked_at=COALESCE(revoked_at,now()) WHERE session_id=$1`, id); err != nil {
		return out, err
	}
	if _, err = tx.Exec(ctx, `UPDATE station.self_mcp_credentials SET deleted_at=now(),secret_ciphertext=NULL,secret_key_id='',revision=revision+1 WHERE credential_id=$1`, id); err != nil {
		return out, err
	}
	if err = audit(ctx, tx, requestID, "identity.self_mcp.delete", "succeeded", &actor.UserID, &actor.OrganizationID, &id); err != nil {
		return out, err
	}
	if err = tx.Commit(ctx); err != nil {
		return out, err
	}
	return MCPCredentialDeletion{true, id}, nil
}

// ProbeMCPCredential checks the server-side state of the caller's own
// credential. It never uses the target secret, never calls BusinessMe and never
// writes last_used_at or revision.
func (s *Service) ProbeMCPCredential(ctx context.Context, token, id string) (MCPCredentialProbe, error) {
	var out MCPCredentialProbe
	if !validUUIDv7(id) {
		return out, Invalid
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(context.Background())
	actor, err := s.credentialActor(ctx, tx, token)
	if err != nil {
		return out, err
	}
	var kind, userState, orgState, role string
	var revoked, deleted, locked *time.Time
	var expires time.Time
	var sessionVersion, userVersion int64
	var active bool
	err = tx.QueryRow(ctx, `SELECT se.credential_kind,se.revoked_at,se.expires_at,se.revocation_version,u.revocation_version,u.status,u.locked_until,o.status,m.role,m.active,c.deleted_at
 FROM station.self_mcp_credentials c JOIN station.sessions se ON se.session_id=c.credential_id
 JOIN station.users u ON u.user_id=c.user_id JOIN station.organizations o ON o.organization_id=c.organization_id
 JOIN station.memberships m ON m.user_id=c.user_id AND m.organization_id=c.organization_id
 WHERE c.credential_id=$1 AND c.user_id=$2 AND c.organization_id=$3`, id, actor.UserID, actor.OrganizationID).Scan(&kind, &revoked, &expires, &sessionVersion, &userVersion, &userState, &locked, &orgState, &role, &active, &deleted)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, Denied
	}
	if err != nil {
		return out, err
	}
	now := time.Now().UTC()
	if kind != "self_mcp" {
		return out, Denied
	}
	if locked != nil && locked.After(now) {
		return out, Locked
	}
	if revoked != nil || deleted != nil || !expires.After(now) || sessionVersion != userVersion ||
		userState != "active" || orgState != "active" || !active || (role != "admin" && role != "member") {
		return out, Conflict
	}
	out = MCPCredentialProbe{OK: true, Status: "active", CredentialID: id, ExpiresAt: expires.UTC()}
	return out, tx.Commit(ctx)
}

// Call while holding ownerLock to serialize both credential kinds.
func checkCredentialCapacity(ctx context.Context, tx pgx.Tx, actor IdentityContext) error {
	var active, recent int
	err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM station.mcp_oauth_grants WHERE user_id=$1 AND organization_id=$2 AND revoked_at IS NULL AND valid_until>now()) + count(*) FILTER (WHERE c.deleted_at IS NULL AND se.revoked_at IS NULL AND se.expires_at>now()), count(*) FILTER (WHERE c.created_at>now()-interval '24 hours')
 FROM station.self_mcp_credentials c JOIN station.sessions se ON se.session_id=c.credential_id WHERE c.user_id=$1 AND c.organization_id=$2`, actor.UserID, actor.OrganizationID).Scan(&active, &recent)
	if err != nil {
		return err
	}
	if active >= maxActiveMCPCredentials || recent >= maxDailyMCPCredentials {
		return ErrCredentialLimit
	}
	return nil
}
