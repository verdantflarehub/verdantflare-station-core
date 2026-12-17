package identity

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

const (
	OAuthInvalidGrant  Fault = "invalid_grant"
	OAuthInvalidTarget Fault = "invalid_target"
	OAuthInvalidScope  Fault = "invalid_scope"
	OAuthRefreshGrace        = 30 * time.Second
	oauthAccessLife          = time.Hour
	oauthIdleLife            = 30 * 24 * time.Hour
	oauthGrantLife           = 90 * 24 * time.Hour
)

var oauthVerifier = regexp.MustCompile(`^[a-zA-Z0-9._~-]{43,128}$`)

// SiteOAuth receives a controlled origin and an explicit subset of the station's
// public resource paths. Never build this object from a request.
type SiteOAuth struct {
	service     *Service
	issuer      string
	resources   map[string]bool
	workBuddy   bool
	antigravity bool
	localhost   bool
}

func (s *Service) NewSiteOAuth(origin string, paths []string, workBuddy bool) (*SiteOAuth, error) {
	return s.NewSiteOAuthWithCallbacks(origin, paths, workBuddy, false)
}

func (s *Service) NewSiteOAuthWithCallbacks(origin string, paths []string, workBuddy, antigravity bool) (*SiteOAuth, error) {
	return s.NewSiteOAuthWithLoopback(origin, paths, workBuddy, antigravity, false)
}
func (s *Service) NewSiteOAuthWithLoopback(origin string, paths []string, workBuddy, antigravity, localhost bool) (*SiteOAuth, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || origin != "https://"+u.Host || strings.ToLower(origin) != origin || len(paths) == 0 {
		return nil, Invalid
	}
	o := &SiteOAuth{s, origin + "/identity/mcp/oauth", map[string]bool{}, workBuddy, antigravity, localhost}
	for _, p := range paths {
		if (p != "/mcp" && p != "/studio/mcp/portable-v1") || o.resources[origin+p] {
			return nil, Invalid
		}
		o.resources[origin+p] = true
	}
	if antigravity && !o.resources[origin+portableResource] {
		return nil, Invalid
	}
	return o, nil
}

const portableResource = "/studio/mcp/portable-v1"
const antigravityLocalCallback = "https://antigravity.google/oauth-callback"

func (o *SiteOAuth) Capabilities() map[string]any {
	origin := strings.TrimSuffix(o.issuer, "/identity/mcp/oauth")
	return map[string]any{"issuer": o.issuer, "standard": o.resources[origin+"/mcp"], "portable": o.resources[origin+portableResource], "workbuddy_loopback": o.workBuddy, "antigravity_local": o.antigravity}
}

// Only loopback callbacks may vary their port between registration and authorization.
func (o *SiteOAuth) callbackClass(raw string) string {
	if o.antigravity && raw == antigravityLocalCallback {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Path != "/callback" && !(o.workBuddy && u.Path == "/oauth/callback")) {
		return ""
	}
	n, err := strconv.ParseUint(u.Port(), 10, 16)
	if err == nil && n > 0 && o.localhost && raw == "http://localhost:"+strconv.Itoa(int(n))+"/callback" {
		return "localhost/callback"
	}
	if err != nil || n == 0 || raw != "http://127.0.0.1:"+strconv.Itoa(int(n))+u.Path {
		return ""
	}
	return u.Path
}

func (o *SiteOAuth) registerNative(ctx context.Context, name, redirect string, persistent bool) (string, time.Time, error) {
	var issued time.Time
	if len(name) > 128 || !utf8.ValidString(name) || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return "", issued, OAuthInvalidMetadata
	}
	id, err := newID()
	if err != nil {
		return "", issued, err
	}
	err = o.service.Pool.QueryRow(ctx, `INSERT INTO station.mcp_oauth_clients(client_id,issuer,redirect_uri,client_name,persistent) VALUES($1,$2,$3,$4,$5) RETURNING registered_at`, id, o.issuer, redirect, name, persistent).Scan(&issued)
	return id, issued, err
}

// ConfirmedOAuthRequest is produced by the trusted browser coordinator after
// explicit consent and CSRF checks. User and organization IDs never come from DCR.
type ConfirmedOAuthRequest struct {
	RequestID, ClientID, RedirectURI, Resource, Scope, Challenge, Method string
	SessionID, UserID, OrganizationID                                    string
	PolicyVersion                                                        int64
	Persistent                                                           bool
}

func (o *SiteOAuth) validateRequest(r ConfirmedOAuthRequest) error {
	if !o.resources[r.Resource] {
		return OAuthInvalidTarget
	}
	if r.Scope != "" && r.Scope != "vf:mcp" {
		return OAuthInvalidScope
	}
	path := o.callbackClass(r.RedirectURI)
	if path == antigravityLocalCallback && !strings.HasSuffix(r.Resource, portableResource) {
		return OAuthInvalidTarget
	}
	ch, err := base64.RawURLEncoding.Strict().DecodeString(r.Challenge)
	if err != nil || len(ch) != 32 || len(r.Challenge) != 43 || r.Method != "S256" || path == "" || !validUUIDv7(r.ClientID) || !validUUIDv7(r.RequestID) {
		return Invalid
	}
	return nil
}
func (o *SiteOAuth) issueCode(ctx context.Context, tx pgx.Tx, actor IdentityContext, r ConfirmedOAuthRequest) (string, error) {
	if actor.SessionID != r.SessionID || actor.UserID != r.UserID || actor.OrganizationID != r.OrganizationID || actor.PolicyVersion != r.PolicyVersion {
		return "", Denied
	}
	var registered string
	var persistent bool
	err := tx.QueryRow(ctx, `SELECT redirect_uri,persistent FROM station.mcp_oauth_clients WHERE client_id=$1 AND issuer=$2 FOR SHARE`, r.ClientID, o.issuer).Scan(&registered, &persistent)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", Invalid
	}
	if err != nil {
		return "", err
	}
	if o.callbackClass(r.RedirectURI) != o.callbackClass(registered) || (r.Persistent && !persistent) {
		return "", Invalid
	}
	id, err := newID()
	if err != nil {
		return "", err
	}
	code, hash, err := newToken()
	if err != nil {
		return "", err
	}
	result, err := tx.Exec(ctx, `INSERT INTO station.mcp_oauth_grants
 (grant_id,request_id,client_id,user_id,organization_id,revocation_version,resource,redirect_uri,code_hash,challenge,persistent,code_until)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,clock_timestamp()+interval '60 seconds')
 ON CONFLICT(request_id) DO NOTHING`, id, r.RequestID, r.ClientID, actor.UserID, actor.OrganizationID, actor.RevocationVersion, r.Resource, r.RedirectURI, hash, r.Challenge, r.Persistent)
	if err != nil {
		return "", err
	}
	if result.RowsAffected() != 1 {
		return "", Conflict
	}
	if err = audit(ctx, tx, r.RequestID, "identity.mcp_oauth.consent", "succeeded", &actor.UserID, &actor.OrganizationID, &actor.SessionID); err != nil {
		return "", err
	}
	return code, nil
}

type OAuthTokens struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token,omitempty"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope"`
}

func digestOAuth(raw string) []byte { d := sha256.Sum256([]byte(raw)); return d[:] }

// The prior refresh secret plus a fresh DB salt reproduces only the immediate
// successor during grace, across replicas. Neither secret is written to disk.
func deriveOAuth(secret string, salt []byte, prefix string) string {
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte("studio.mcp.oauth.v1/" + prefix))
	h.Write(salt)
	return prefix + base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

type oauthGrant struct {
	id, user, org, resource, redirect, challenge string
	version, generation                          int64
	codeUntil                                    time.Time
	validUntil, absoluteUntil                    *time.Time
	persistent                                   bool
}

// Status changes revoke under the same grant lock via database triggers.
// Avoid taking identity locks in reverse order while holding that lock.
func (g oauthGrant) liveMember(ctx context.Context, tx pgx.Tx) (string, error) {
	var role string
	err := tx.QueryRow(ctx, `SELECT m.role FROM station.users u
 JOIN station.memberships m ON u.user_id=m.user_id
 JOIN station.organizations o ON o.organization_id=m.organization_id
 WHERE u.user_id=$1 AND o.organization_id=$2 AND u.revocation_version=$3
 AND u.status='active' AND o.status='active' AND m.active AND m.role IN ('member','admin')
 AND (u.locked_until IS NULL OR u.locked_until<=clock_timestamp())`, g.user, g.org, g.version).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", OAuthInvalidGrant
	}
	return role, err
}

func (g oauthGrant) revoke(ctx context.Context, tx pgx.Tx, reason string) error {
	_, err := tx.Exec(ctx, `UPDATE station.mcp_oauth_grants SET revoked_at=clock_timestamp(),revision=revision+1 WHERE grant_id=$1 AND revoked_at IS NULL`, g.id)
	if err != nil {
		return err
	}
	return audit(ctx, tx, g.id, "identity.mcp_oauth."+reason, "succeeded", &g.user, &g.org, nil)
}

func (o *SiteOAuth) Exchange(ctx context.Context, form url.Values) (OAuthTokens, error) {
	var empty OAuthTokens
	client := form.Get("client_id")
	refresh := form.Get("grant_type") == "refresh_token"
	if !refresh && form.Get("grant_type") != "authorization_code" {
		return empty, Invalid
	}
	for k, v := range form {
		if len(v) != 1 || len(v[0]) > 4096 {
			return empty, Invalid
		}
		switch k {
		case "grant_type", "client_id", "resource":
		case "scope":
			if v[0] != "" && v[0] != "vf:mcp" {
				return empty, OAuthInvalidScope
			}
		case "refresh_token":
			if !refresh {
				return empty, Invalid
			}
		case "code", "redirect_uri", "code_verifier":
			if refresh {
				return empty, Invalid
			}
		default:
			return empty, Invalid
		}
	}
	resource := form.Get("resource")
	if (!refresh || form.Has("resource")) && !o.resources[resource] {
		return empty, OAuthInvalidTarget
	}
	secret := form.Get("code")
	predicate := "g.code_hash=$3"
	if refresh {
		secret = form.Get("refresh_token")
		predicate = "g.grant_id=(SELECT grant_id FROM station.mcp_oauth_tokens WHERE refresh_hash=$3)"
	}
	if !validUUIDv7(client) || secret == "" {
		return empty, OAuthInvalidGrant
	}
	tx, err := o.service.Pool.Begin(ctx)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback(context.Background())
	var g oauthGrant
	err = tx.QueryRow(ctx, `SELECT g.grant_id::text,g.user_id::text,g.organization_id::text,g.resource,g.redirect_uri,g.challenge,
 g.revocation_version,g.generation,g.code_until,g.valid_until,g.absolute_until,g.persistent
 FROM station.mcp_oauth_grants g JOIN station.mcp_oauth_clients c USING(client_id)
 WHERE g.client_id=$1 AND c.issuer=$2 AND g.revoked_at IS NULL AND `+predicate+` FOR UPDATE OF g`, client, o.issuer, digestOAuth(secret)).Scan(&g.id, &g.user, &g.org, &g.resource, &g.redirect, &g.challenge, &g.version, &g.generation, &g.codeUntil, &g.validUntil, &g.absoluteUntil, &g.persistent)
	if errors.Is(err, pgx.ErrNoRows) {
		return empty, OAuthInvalidGrant
	}
	if err != nil {
		return empty, err
	}
	if !o.resources[g.resource] || (form.Has("resource") && resource != g.resource) {
		return empty, OAuthInvalidTarget
	}
	if _, err = g.liveMember(ctx, tx); err != nil {
		return empty, err
	}
	if !refresh {
		verifier := form.Get("code_verifier")
		if !oauthVerifier.MatchString(verifier) || !hmac.Equal([]byte(g.challenge), []byte(base64.RawURLEncoding.EncodeToString(digestOAuth(verifier)))) || g.redirect != form.Get("redirect_uri") {
			return empty, OAuthInvalidGrant
		}
		if g.generation == 0 {
			actor := IdentityContext{UserID: g.user, OrganizationID: g.org}
			if err = ownerLock(ctx, tx, actor); err != nil {
				return empty, err
			}
			if err = checkCredentialCapacity(ctx, tx, actor); err != nil {
				return empty, err
			}
		}
	}
	var now time.Time
	if err = tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return empty, err
	}
	replay := func() (OAuthTokens, error) {
		if err := g.revoke(ctx, tx, "replay"); err != nil {
			return empty, err
		}
		if err := tx.Commit(ctx); err != nil {
			return empty, err
		}
		return empty, OAuthInvalidGrant
	}
	if !refresh {
		if g.generation != 0 {
			return replay()
		}
		if !now.Before(g.codeUntil) {
			return empty, OAuthInvalidGrant
		}
		// Only a refresh retry needs deterministic reconstruction. Never use
		// a browser-visible code as the secret for the initial token pair.
		secret, _, err = newToken()
		if err != nil {
			return empty, err
		}
		until := now.Add(oauthGrantLife)
		g.absoluteUntil = &until
	} else {
		if !g.persistent || g.validUntil == nil || !now.Before(*g.validUntil) {
			return empty, OAuthInvalidGrant
		}
		var presented int64
		var issued, expires time.Time
		var salt []byte
		err = tx.QueryRow(ctx, `SELECT old.generation,cur.issued_at,cur.access_until,cur.salt
 FROM station.mcp_oauth_tokens old JOIN station.mcp_oauth_tokens cur USING(grant_id)
 WHERE old.grant_id=$1 AND old.refresh_hash=$2 AND cur.generation=$3`, g.id, digestOAuth(secret), g.generation).Scan(&presented, &issued, &expires, &salt)
		if err != nil {
			return empty, err
		}
		if presented != g.generation {
			if presented != g.generation-1 || !now.Before(issued.Add(OAuthRefreshGrace)) {
				return replay()
			}
			return oauthPair(secret, salt, true, expires.Sub(now)), nil
		}
	}
	salt := make([]byte, 32)
	if _, err = rand.Read(salt); err != nil {
		return empty, err
	}
	until := now.Add(oauthAccessLife)
	if until.After(*g.absoluteUntil) {
		until = *g.absoluteUntil
	}
	if until.Sub(now) < time.Second {
		return empty, OAuthInvalidGrant
	}
	validity := until
	var refreshHash []byte
	result := oauthPair(secret, salt, g.persistent, until.Sub(now))
	if g.persistent {
		validity = now.Add(oauthIdleLife)
		if validity.After(*g.absoluteUntil) {
			validity = *g.absoluteUntil
		}
		refreshHash = digestOAuth(result.RefreshToken)
	}
	_, err = tx.Exec(ctx, `INSERT INTO station.mcp_oauth_tokens(grant_id,generation,access_hash,refresh_hash,salt,issued_at,access_until)
 VALUES($1,$2,$3,$4,$5,$6,$7)`, g.id, g.generation+1, digestOAuth(result.AccessToken), refreshHash, salt, now, until)
	if err != nil {
		return empty, err
	}
	_, err = tx.Exec(ctx, `UPDATE station.mcp_oauth_grants SET generation=generation+1,issued_at=coalesce(issued_at,$2),valid_until=$3,absolute_until=$4 WHERE grant_id=$1`, g.id, now, validity, g.absoluteUntil)
	if err != nil {
		return empty, err
	}
	if err = audit(ctx, tx, g.id, "identity.mcp_oauth.token", "succeeded", &g.user, &g.org, nil); err != nil {
		return empty, err
	}
	if err = tx.Commit(ctx); err != nil {
		return empty, err
	}
	return result, nil
}

func oauthPair(secret string, salt []byte, persistent bool, ttl time.Duration) OAuthTokens {
	pair := OAuthTokens{AccessToken: deriveOAuth(secret, salt, "vfma_"), ExpiresIn: int64(ttl / time.Second), Scope: "vf:mcp", TokenType: "Bearer"}
	if persistent {
		pair.RefreshToken = deriveOAuth(secret, salt, "vfmr_")
	}
	return pair
}

// MCPActor is intentionally not a browser session or management credential.
// The gateway must still apply current business and object ACLs.
type MCPActor struct {
	GrantID           string    `json:"grant_id"`
	UserID            string    `json:"user_id"`
	OrganizationID    string    `json:"organization_id"`
	Role              string    `json:"role"`
	StationID         string    `json:"station_id"`
	Resource          string    `json:"resource"`
	Scope             string    `json:"scope"`
	ExpiresAt         time.Time `json:"expires_at"`
	RevocationVersion int64     `json:"revocation_version"`
}

func (o *SiteOAuth) Introspect(ctx context.Context, token, resource string) (MCPActor, error) {
	var empty MCPActor
	if !strings.HasPrefix(token, "vfma_") || !o.resources[resource] {
		return empty, OAuthInvalidGrant
	}
	tx, err := o.service.Pool.Begin(ctx)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback(context.Background())
	var g oauthGrant
	var expires time.Time
	err = tx.QueryRow(ctx, `SELECT g.grant_id::text,g.user_id::text,g.organization_id::text,g.revocation_version,t.access_until
 FROM station.mcp_oauth_tokens t JOIN station.mcp_oauth_grants g USING(grant_id)
 JOIN station.mcp_oauth_clients c USING(client_id)
 WHERE t.access_hash=$1 AND c.issuer=$2 AND g.resource=$3 AND g.revoked_at IS NULL
 AND t.access_until>clock_timestamp() AND g.valid_until>clock_timestamp() FOR SHARE OF g`, digestOAuth(token), o.issuer, resource).Scan(&g.id, &g.user, &g.org, &g.version, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return empty, OAuthInvalidGrant
	}
	if err != nil {
		return empty, err
	}
	role, err := g.liveMember(ctx, tx)
	if err != nil {
		return empty, err
	}
	return MCPActor{GrantID: g.id, UserID: g.user, OrganizationID: g.org, Role: role, StationID: o.service.StationID, Resource: resource, Scope: "vf:mcp", ExpiresAt: expires, RevocationVersion: g.version}, nil
}

// Revoke deliberately returns the same result for unknown and foreign tokens.
func (o *SiteOAuth) Revoke(ctx context.Context, client, token string) error {
	if !validUUIDv7(client) || token == "" {
		return nil
	}
	tx, err := o.service.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	var g oauthGrant
	err = tx.QueryRow(ctx, `SELECT g.grant_id::text,g.user_id::text,g.organization_id::text
 FROM station.mcp_oauth_grants g JOIN station.mcp_oauth_clients c USING(client_id)
 JOIN station.mcp_oauth_tokens t USING(grant_id)
 WHERE c.issuer=$1 AND g.client_id=$2 AND g.revoked_at IS NULL AND g.valid_until>clock_timestamp()
 AND (t.access_hash=$3 OR t.refresh_hash=$3)
 FOR UPDATE OF g`, o.issuer, client, digestOAuth(token)).Scan(&g.id, &g.user, &g.org)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	// A concurrent refresh may have committed while we waited for the lock.
	// Read the new generation in a fresh statement snapshot before deciding.
	var valid bool
	err = tx.QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM station.mcp_oauth_grants g
 JOIN station.mcp_oauth_tokens t USING(grant_id)
 JOIN station.mcp_oauth_tokens cur ON cur.grant_id=g.grant_id AND cur.generation=g.generation
 WHERE g.grant_id=$1 AND g.valid_until>clock_timestamp() AND
 ((t.access_hash=$2 AND t.access_until>clock_timestamp()) OR
 (t.refresh_hash=$2 AND (t.generation=g.generation OR
 (t.generation=g.generation-1 AND cur.issued_at>clock_timestamp()-$3::interval)))))`, g.id, digestOAuth(token), OAuthRefreshGrace).Scan(&valid)
	if err != nil || !valid {
		return err
	}
	if err = g.revoke(ctx, tx, "revoke"); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
