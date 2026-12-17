package identity

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// Only the browser holds the random binding. It is independent of the login
// session so an anonymous request can survive a local Studio sign-in.
type SiteRequest struct {
	ID      string `json:"request_id"`
	Binding string `json:"binding"`
}
type pendingConsent struct {
	Request ConfirmedOAuthRequest
	State   string
}
type SiteConsent struct {
	ID           string    `json:"request_id"`
	Client       string    `json:"client_name"`
	User         string    `json:"user"`
	Organization string    `json:"organization"`
	Resource     string    `json:"resource"`
	Persistent   bool      `json:"persistent"`
	Proof        string    `json:"csrf_proof"`
	Expires      time.Time `json:"expires_at"`
	Full         bool      `json:"full"`
}

func (o *SiteOAuth) binding(b SiteRequest) (cipher.AEAD, []byte, error) {
	key, err := base64.RawURLEncoding.Strict().DecodeString(b.Binding)
	if err != nil || len(key) != 32 || len(b.Binding) != 43 || !validUUIDv7(b.ID) {
		return nil, nil, Denied
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	a, err := cipher.NewGCMWithRandomNonce(block)
	return a, []byte(o.issuer + "|" + o.service.StationID + "|" + b.ID), err
}

func (o *SiteOAuth) BeginConsent(ctx context.Context, q url.Values) (SiteRequest, error) {
	var empty SiteRequest
	for k, v := range q {
		if len(v) != 1 || len(v[0]) > 2048 || !utf8.ValidString(v[0]) {
			return empty, Invalid
		}
		switch k {
		case "client_id", "redirect_uri", "response_type", "state", "scope", "resource", "code_challenge", "code_challenge_method":
		default:
			return empty, Invalid
		}
	}
	state := q.Get("state")
	if q.Get("response_type") != "code" || state == "" {
		return empty, Invalid
	}
	for _, r := range state {
		if unicode.IsControl(r) {
			return empty, Invalid
		}
	}
	id, err := newID()
	if err != nil {
		return empty, err
	}
	r := ConfirmedOAuthRequest{RequestID: id, ClientID: q.Get("client_id"), RedirectURI: q.Get("redirect_uri"), Resource: q.Get("resource"), Scope: q.Get("scope"), Challenge: q.Get("code_challenge"), Method: q.Get("code_challenge_method")}
	if err = o.validateRequest(r); err != nil {
		return empty, err
	}
	var registered string
	err = o.service.Pool.QueryRow(ctx, `SELECT redirect_uri,persistent FROM station.mcp_oauth_clients WHERE client_id=$1 AND issuer=$2`, r.ClientID, o.issuer).Scan(&registered, &r.Persistent)
	if errors.Is(err, pgx.ErrNoRows) {
		return empty, Invalid
	}
	if err != nil {
		return empty, err
	}
	if o.callbackClass(registered) != o.callbackClass(r.RedirectURI) {
		return empty, Invalid
	}
	key, _, err := newToken()
	if err != nil {
		return empty, err
	}
	b := SiteRequest{id, key}
	a, aad, err := o.binding(b)
	if err != nil {
		return empty, err
	}
	raw, err := json.Marshal(pendingConsent{r, state})
	if err != nil {
		return empty, err
	}
	_, err = o.service.Pool.Exec(ctx, `INSERT INTO station.mcp_oauth_requests(request_id,client_id,ciphertext,expires_at) VALUES($1,$2,$3,clock_timestamp()+interval '5 minutes')`, id, r.ClientID, a.Seal(nil, nil, raw, aad))
	if err != nil {
		return empty, err
	}
	return b, nil
}

type lockedConsent struct {
	pendingConsent
	name    string
	expires time.Time
	proof   []byte
	session string
	version int64
}

func (o *SiteOAuth) loadConsent(ctx context.Context, tx pgx.Tx, b SiteRequest) (lockedConsent, error) {
	var c lockedConsent
	a, aad, err := o.binding(b)
	if err != nil {
		return c, err
	}
	var data []byte
	err = tx.QueryRow(ctx, `SELECT p.ciphertext,c.client_name,p.expires_at,p.proof_hash,coalesce(p.session_id::text,''),coalesce(p.policy_version,0)
 FROM station.mcp_oauth_requests p JOIN station.mcp_oauth_clients c USING(client_id)
 WHERE p.request_id=$1 AND c.issuer=$2 AND p.expires_at>clock_timestamp() FOR UPDATE OF p`, b.ID, o.issuer).Scan(&data, &c.name, &c.expires, &c.proof, &c.session, &c.version)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, Denied
	}
	if err != nil {
		return c, err
	}
	if len(data) < a.Overhead() {
		return c, Denied
	}
	raw, err := a.Open(nil, nil, data, aad)
	if err != nil || json.Unmarshal(raw, &c.pendingConsent) != nil || o.validateRequest(c.Request) != nil {
		return c, Denied
	}
	return c, nil
}
func (o *SiteOAuth) Confirm(ctx context.Context, b SiteRequest, session string) (SiteConsent, error) {
	var empty SiteConsent
	tx, err := o.service.Pool.Begin(ctx)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback(context.Background())
	c, err := o.loadConsent(ctx, tx, b)
	if err != nil {
		return empty, err
	}
	actor, err := o.service.credentialActor(ctx, tx, session)
	if err != nil {
		return empty, err
	}
	proof, hash, err := newToken()
	if err != nil {
		return empty, err
	}
	// Refreshing confirmation invalidates all prior forms, including on account change.
	tag, err := tx.Exec(ctx, `UPDATE station.mcp_oauth_requests SET session_id=$2,proof_hash=$3,policy_version=$4 WHERE request_id=$1 AND expires_at>clock_timestamp()`, b.ID, actor.SessionID, hash, actor.PolicyVersion)
	if err != nil {
		return empty, err
	}
	if tag.RowsAffected() != 1 {
		return empty, Denied
	}
	err = checkCredentialCapacity(ctx, tx, actor)
	full := errors.Is(err, ErrCredentialLimit)
	if err != nil && !full {
		return empty, err
	}
	if err = tx.Commit(ctx); err != nil {
		return empty, err
	}
	return SiteConsent{b.ID, c.name, actor.Username, actor.OrganizationName, c.Request.Resource, c.Request.Persistent, proof, c.expires, full}, nil
}
func (o *SiteOAuth) Decide(ctx context.Context, b SiteRequest, session, proof, decision string) (string, error) {
	if decision != "allow" && decision != "deny" {
		return "", Invalid
	}
	tx, err := o.service.Pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(context.Background())
	c, err := o.loadConsent(ctx, tx, b)
	if err != nil {
		return "", err
	}
	if !hmac.Equal(c.proof, digestOAuth(proof)) {
		return "", Denied
	}
	actor, err := o.service.credentialActor(ctx, tx, session)
	if err != nil {
		return "", err
	}
	if c.session != actor.SessionID || c.version != actor.PolicyVersion {
		return "", Denied
	}
	r := c.Request
	tag, err := tx.Exec(ctx, `DELETE FROM station.mcp_oauth_requests WHERE request_id=$1 AND expires_at>clock_timestamp()`, b.ID)
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() != 1 {
		return "", Denied
	}
	reply := url.Values{"state": {c.State}, "iss": {o.issuer}}
	if decision == "allow" {
		if err = checkCredentialCapacity(ctx, tx, actor); err != nil {
			return "", err
		}
		r.SessionID, r.UserID, r.OrganizationID, r.PolicyVersion = actor.SessionID, actor.UserID, actor.OrganizationID, actor.PolicyVersion
		code, err := o.issueCode(ctx, tx, actor, r)
		if err != nil {
			return "", err
		}
		reply.Set("code", code)
	} else {
		if err = audit(ctx, tx, b.ID, "identity.mcp_oauth.consent", "denied", &actor.UserID, &actor.OrganizationID, &actor.SessionID); err != nil {
			return "", err
		}
		reply.Set("error", "access_denied")
	}
	if err = tx.Commit(ctx); err != nil {
		return "", err
	}
	return r.RedirectURI + "?" + reply.Encode(), nil
}

// Run periodically on each replica. Foreign keys protect grants and pending requests.
func (o *SiteOAuth) Cleanup(ctx context.Context) error {
	tx, err := o.service.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, `DELETE FROM station.mcp_oauth_requests WHERE expires_at<=clock_timestamp()`); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `DELETE FROM station.mcp_oauth_grants WHERE generation=0 AND code_until<=clock_timestamp()`); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `DELETE FROM station.mcp_oauth_clients c WHERE issuer=$1 AND registered_at<=clock_timestamp()-interval '24 hours'
 AND NOT EXISTS(SELECT FROM station.mcp_oauth_grants g WHERE g.client_id=c.client_id)
 AND NOT EXISTS(SELECT FROM station.mcp_oauth_requests p WHERE p.client_id=c.client_id)`, o.issuer)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}
