package identity

import (
	"bytes"
	"context"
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

type MCPCredentialRequest struct {
	Label    string `json:"label"`
	ClientID string `json:"client_id"`
	TTLDays  int    `json:"ttl_days"`
}

type MCPCredential struct {
	ID        string     `json:"credential_id"`
	Label     string     `json:"label"`
	ClientID  string     `json:"client_id"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at"`
	Revision  int64      `json:"revision"`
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

var ErrCredentialLimit = Fault("CREDENTIAL_LIMIT")

func validCredentialRequest(in MCPCredentialRequest) bool {
	if in.Label == "" || strings.TrimSpace(in.Label) != in.Label || !utf8.ValidString(in.Label) || utf8.RuneCountInString(in.Label) > 80 {
		return false
	}
	for _, r := range in.Label {
		if unicode.IsControl(r) {
			return false
		}
	}
	return (in.ClientID == "workbuddy" || in.ClientID == "codex" || in.ClientID == "antigravity") && (in.TTLDays == 7 || in.TTLDays == 30 || in.TTLDays == 90)
}

// A native browser session is required to manage credentials. MCP credentials,
// including old administrator tokens, cannot mint or enumerate other tokens.
func (s *Service) credentialActor(ctx context.Context, tx pgx.Tx, token string) (IdentityContext, error) {
	var out IdentityContext
	if !validBearerToken(token) {
		return out, Unauthenticated
	}
	sum := sha256.Sum256([]byte(token))
	var revoked, locked *time.Time
	var userVersion int64
	var userState, orgState, role, kind string
	var active bool
	err := tx.QueryRow(ctx, `SELECT se.session_id::text,se.user_id::text,se.organization_id::text,se.revocation_version,se.expires_at,se.revoked_at,se.credential_kind,
 u.revocation_version,u.status,u.locked_until,o.status,m.role,m.active
 FROM station.sessions se JOIN station.users u USING(user_id) JOIN station.organizations o USING(organization_id)
 JOIN station.memberships m ON m.user_id=se.user_id AND m.organization_id=se.organization_id
 WHERE se.token_hash=$1 FOR UPDATE OF se FOR SHARE OF u,o,m`, sum[:]).Scan(&out.SessionID, &out.UserID, &out.OrganizationID, &out.RevocationVersion, &out.ExpiresAt, &revoked, &kind, &userVersion, &userState, &locked, &orgState, &role, &active)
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
	return out, nil
}

const credentialColumns = `c.credential_id::text,c.label,c.client_id,c.created_at,se.expires_at,se.revoked_at,c.revision`

func scanCredential(row pgx.Row) (MCPCredential, error) {
	var out MCPCredential
	err := row.Scan(&out.ID, &out.Label, &out.ClientID, &out.CreatedAt, &out.ExpiresAt, &out.RevokedAt, &out.Revision)
	return out, err
}

func (s *Service) CreateMCPCredential(ctx context.Context, requestID, token, key string, in MCPCredentialRequest) (MCPCredentialCreation, error) {
	var out MCPCredentialCreation
	id, err := uuid.Parse(key)
	if err != nil || id.String() != key || (id.Version() != 4 && id.Version() != 7) || !validCredentialRequest(in) {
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
	// Serialize issuance, retry lookup, quota and revoke for this exact owner.
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,20261202))`, actor.UserID+":"+actor.OrganizationID); err != nil {
		return out, err
	}
	body, _ := json.Marshal(in)
	digest := sha256.Sum256(body)
	var previous []byte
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
	var active, recent int
	err = tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE se.revoked_at IS NULL AND se.expires_at>now()), count(*) FILTER (WHERE c.created_at>now()-interval '24 hours')
 FROM station.self_mcp_credentials c JOIN station.sessions se ON se.session_id=c.credential_id WHERE c.user_id=$1 AND c.organization_id=$2`, actor.UserID, actor.OrganizationID).Scan(&active, &recent)
	if err != nil {
		return out, err
	}
	if active >= 20 || recent >= 50 {
		return out, ErrCredentialLimit
	}
	credentialID, err := newID()
	if err != nil {
		return out, err
	}
	secret, hash, err := newToken()
	if err != nil {
		return out, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	expires := now.Add(time.Duration(in.TTLDays) * 24 * time.Hour)
	_, err = tx.Exec(ctx, `INSERT INTO station.sessions(session_id,user_id,organization_id,token_hash,issued_at,expires_at,revocation_version,credential_kind) VALUES($1,$2,$3,$4,$5,$6,$7,'self_mcp')`, credentialID, actor.UserID, actor.OrganizationID, hash, now, expires, actor.RevocationVersion)
	if err != nil {
		return out, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO station.self_mcp_credentials(credential_id,user_id,organization_id,label,client_id,creation_key,request_sha256,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, credentialID, actor.UserID, actor.OrganizationID, in.Label, in.ClientID, key, digest[:], now)
	if err != nil {
		return out, err
	}
	if err = audit(ctx, tx, requestID, "identity.self_mcp.create", "succeeded", &actor.UserID, &actor.OrganizationID, &credentialID); err != nil {
		return out, err
	}
	if err = tx.Commit(ctx); err != nil {
		return out, err
	}
	return MCPCredentialCreation{MCPCredential{credentialID, in.Label, in.ClientID, now, expires, nil, 1}, secret, true}, nil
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
	rows, err := tx.Query(ctx, `SELECT `+credentialColumns+` FROM station.self_mcp_credentials c JOIN station.sessions se ON se.session_id=c.credential_id WHERE c.user_id=$1 AND c.organization_id=$2 AND ($3='' OR c.credential_id::text<$3) ORDER BY c.credential_id DESC LIMIT $4`, actor.UserID, actor.OrganizationID, after, limit+1)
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
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,20261202))`, actor.UserID+":"+actor.OrganizationID); err != nil {
		return out, err
	}
	out, err = scanCredential(tx.QueryRow(ctx, `SELECT `+credentialColumns+` FROM station.self_mcp_credentials c JOIN station.sessions se ON se.session_id=c.credential_id WHERE c.credential_id=$1 AND c.user_id=$2 AND c.organization_id=$3 FOR UPDATE OF c,se`, id, actor.UserID, actor.OrganizationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return out, Denied
	}
	if err != nil {
		return out, err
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
	if _, err = tx.Exec(ctx, `UPDATE station.self_mcp_credentials SET revision=revision+1 WHERE credential_id=$1`, id); err != nil {
		return out, err
	}
	if err = audit(ctx, tx, requestID, "identity.self_mcp.revoke", "succeeded", &actor.UserID, &actor.OrganizationID, &id); err != nil {
		return out, err
	}
	out.Revision++
	out.RevokedAt = &now
	return out, tx.Commit(ctx)
}
