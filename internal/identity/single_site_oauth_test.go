package identity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
)

func TestSiteOAuth(t *testing.T) {
	ctx := t.Context()
	pool := testdb.New(t)
	id := func() string { return uuid.Must(uuid.NewV7()).String() }
	station := id()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(migrations.Apply(ctx, pool, station))
	svc, err := New(pool, station, time.Hour)
	must(err)
	pw := uuid.NewString() + uuid.NewString()
	owner, err := svc.Bootstrap(ctx, "bootstrap", BootstrapRequest{"owner", pw, "Test org"})
	must(err)
	member := id()
	_, err = pool.Exec(ctx, `INSERT INTO station.users(user_id,username,password_hash) SELECT $1,'member-test',password_hash FROM station.users WHERE user_id=$2`, member, owner.UserID)
	must(err)
	_, err = pool.Exec(ctx, `INSERT INTO station.memberships(user_id,organization_id,role) VALUES($1,$2,'member')`, member, owner.OrganizationID)
	must(err)
	session, err := svc.Login(ctx, id(), LoginRequest{"member-test", pw, owner.OrganizationID})
	must(err)
	const origin = "https://studio.example.com"
	const r = origin + "/mcp"
	const p = origin + "/studio/mcp/portable-v1"
	const redirect = "http://127.0.0.1:45678/callback"
	paths := []string{"/mcp", "/studio/mcp/portable-v1"}
	o, err := svc.NewSiteOAuth(origin, paths, true)
	must(err)
	replica, err := svc.NewSiteOAuth(origin, paths, true)
	must(err)
	register := func(name, redirect, scope string, persistent bool) (string, error) {
		grants := []string{"authorization_code"}
		if persistent {
			grants = append(grants, "refresh_token")
		}
		m := NativeMetadata{Name: &name, Redirects: []string{redirect}, Grants: grants, Responses: []string{"code"}, AuthMethod: "none", Scope: &scope}
		if name == "Codex" {
			native := "native"
			m.Application = &native
		}
		raw, e := json.Marshal(m)
		must(e)
		reg, e := o.Register(ctx, strings.Repeat("a", 64), raw)
		if e == nil && (reg.IssuedAt <= 0 || *reg.Scope != "vf:mcp") {
			t.Fatal("registration response")
		}
		return reg.ClientID, e
	}
	client, err := register("Codex", redirect, "", true)
	must(err)
	wb, err := register("WorkBuddy", "http://127.0.0.1:23999/oauth/callback", "vf:mcp", false)
	must(err)
	for i := 0; i < 11; i++ {
		_, e := replica.Register(ctx, strings.Repeat("b", 64), []byte(`{"scope":null}`))
		if i < 10 && e != OAuthInvalidMetadata || i == 10 && e != OAuthRateLimited {
			t.Fatal("DCR limits", i, e)
		}
	}
	verifier := strings.Repeat("a", 43)
	request := ConfirmedOAuthRequest{Persistent: true, ClientID: client, RedirectURI: redirect, Resource: r, Challenge: base64.RawURLEncoding.EncodeToString(digestOAuth(verifier)), Method: "S256", SessionID: session.SessionID, UserID: member, OrganizationID: owner.OrganizationID, PolicyVersion: session.PolicyVersion}
	issue := func() url.Values {
		request.RequestID = id()
		code, err := o.issueTestCode(ctx, session.AccessToken, request)
		must(err)
		if _, err = o.issueTestCode(ctx, session.AccessToken, request); err != Conflict {
			t.Fatal("duplicate confirmation", err)
		}
		return url.Values{"grant_type": {"authorization_code"}, "client_id": {client}, "code": {code}, "redirect_uri": {redirect}, "resource": {r}, "code_verifier": {verifier}}
	}
	exchange := func(v url.Values) OAuthTokens { t.Helper(); pair, e := o.Exchange(ctx, v); must(e); return pair }
	refused := func(v url.Values, expected error) {
		t.Helper()
		if _, e := o.Exchange(ctx, v); !errors.Is(e, expected) {
			t.Fatal("expected", expected, "got", e)
		}
	}
	refresh := func(pair OAuthTokens) url.Values {
		return url.Values{"grant_type": {"refresh_token"}, "client_id": {client}, "refresh_token": {pair.RefreshToken}}
	}
	denied := func(pair OAuthTokens) {
		t.Helper()
		if _, e := o.Introspect(ctx, pair.AccessToken, r); e != OAuthInvalidGrant {
			t.Fatal("expected access refusal", e)
		}
	}
	q := url.Values{"client_id": {client}, "state": {"opaque-state"}, "response_type": {"code"}, "redirect_uri": {redirect}, "resource": {r}, "code_challenge": {request.Challenge}, "code_challenge_method": {"S256"}}
	t.Run("separate exact HTTPS callback and audience", func(t *testing.T) {
		if o.callbackClass(antigravityLocalCallback) != "" {
			t.Fatal("cloud callback enabled by default")
		}
		if _, e := svc.NewSiteOAuthWithCallbacks(origin, []string{"/mcp"}, true, true); e != Invalid {
			t.Fatal("callback without portable endpoint", e)
		}
		local, e := svc.NewSiteOAuthWithCallbacks(origin, paths, false, true)
		must(e)
		for _, bad := range []string{antigravityLocalCallback + "/", antigravityLocalCallback + "?x", antigravityLocalCallback + "#", "https://antigravity.google:443/oauth-callback", "https://antigravity.google.com/oauth/callback", "https://antigravity.google.invalid/oauth-callback", "http://127.0.0.1:1234/oauth/callback"} {
			if local.callbackClass(bad) != "" {
				t.Fatal("unapproved callback class")
			}
		}
		metadata := NativeMetadata{Redirects: []string{antigravityLocalCallback}, Responses: []string{"code"}, Grants: []string{"authorization_code"}, AuthMethod: "none"}
		data, e := json.Marshal(metadata)
		must(e)
		reg, e := local.Register(ctx, strings.Repeat("c", 64), data)
		must(e)
		query, e := url.ParseQuery(q.Encode())
		must(e)
		query.Set("client_id", reg.ClientID)
		query.Set("redirect_uri", antigravityLocalCallback)
		if _, e = local.BeginConsent(ctx, query); e != OAuthInvalidTarget {
			t.Fatal("standard audience allowed", e)
		}
		query.Set("resource", p)
		req, e := local.BeginConsent(ctx, query)
		must(e)
		if _, e = o.Confirm(ctx, req, session.AccessToken); e == nil {
			t.Fatal("disabled callback confirmed")
		}
		details, e := local.Confirm(ctx, req, session.AccessToken)
		must(e)
		loc, e := local.Decide(ctx, req, session.AccessToken, details.Proof, "allow")
		must(e)
		dest, e := url.Parse(loc)
		must(e)
		if dest.Query().Get("code") == "" || strings.Split(loc, "?")[0] != antigravityLocalCallback {
			t.Fatal("callback changed")
		}
		values := url.Values{"grant_type": {"authorization_code"}, "client_id": {reg.ClientID}, "code": {dest.Query().Get("code")}, "resource": {p}, "redirect_uri": {redirect}, "code_verifier": {verifier}}
		if _, e = local.Exchange(ctx, values); e != OAuthInvalidGrant {
			t.Fatal("callback drift", e)
		}
		values.Set("redirect_uri", antigravityLocalCallback)
		pair, e := local.Exchange(ctx, values)
		must(e)
		if _, e = local.Introspect(ctx, pair.AccessToken, r); e != OAuthInvalidGrant {
			t.Fatal("portable token crossed audience", e)
		}
		must(local.Revoke(ctx, reg.ClientID, pair.AccessToken))
	})
	t.Run("shared capacity and independent revocation", func(t *testing.T) {
		must(svc.SetMCPCredentialEncryptionKey(digestOAuth(uuid.NewString())))
		create := func() (MCPCredentialCreation, error) {
			return svc.CreateMCPCredential(ctx, id(), session.AccessToken, uuid.NewString(), MCPCredentialRequest{"Manual", nil, 30})
		}
		legacy, e := create()
		must(e)
		var devices []OAuthTokens
		for i := 0; i < maxActiveMCPCredentials-2; i++ {
			devices = append(devices, exchange(issue()))
		}
		last := issue()
		start := make(chan struct{})
		manualDone := make(chan error, 1)
		var extra MCPCredentialCreation
		go func() { <-start; var err error; extra, err = create(); manualDone <- err }()
		close(start)
		grant, oauthErr := replica.Exchange(ctx, last)
		manualErr := <-manualDone
		switch {
		case oauthErr == nil && errors.Is(manualErr, ErrCredentialLimit):
			devices = append(devices, grant)
		case manualErr == nil && errors.Is(oauthErr, ErrCredentialLimit):
		default:
			t.Fatal("last slot must have exactly one winner", manualErr, oauthErr)
		}
		bound, e := o.BeginConsent(ctx, q)
		must(e)
		details, e := o.Confirm(ctx, bound, session.AccessToken)
		must(e)
		if !details.Full {
			t.Fatal("full capacity not visible before consent")
		}
		if _, e = o.Decide(ctx, bound, session.AccessToken, details.Proof, "allow"); !errors.Is(e, ErrCredentialLimit) {
			t.Fatal("full capacity allowed authorization", e)
		}
		refused(issue(), ErrCredentialLimit)
		if _, e = create(); !errors.Is(e, ErrCredentialLimit) {
			t.Fatal("manual issue passed full capacity", e)
		}
		devices[0] = exchange(refresh(devices[0]))
		must(o.Revoke(ctx, client, devices[1].RefreshToken))
		denied(devices[1])
		if _, e = svc.BusinessMe(ctx, id(), legacy.Secret); e != nil {
			t.Fatal("revoking OAuth revoked manual authentication", e)
		}
		if _, e = o.Introspect(ctx, devices[0].AccessToken, r); e != nil {
			t.Fatal("revoking one device affected another", e)
		}
		replacement, e := create()
		must(e)
		for _, v := range []MCPCredentialCreation{legacy, extra, replacement} {
			if v.Created {
				_, e = svc.RevokeMCPCredential(ctx, id(), session.AccessToken, v.Credential.ID, 1)
				must(e)
			}
		}
		if _, e = o.Introspect(ctx, devices[0].AccessToken, r); e != nil {
			t.Fatal("manual revocation affected OAuth", e)
		}
		for _, device := range devices {
			must(o.Revoke(ctx, client, device.RefreshToken))
		}
	})
	q.Add("state", "duplicate")
	if _, e := o.BeginConsent(ctx, q); e != Invalid {
		t.Fatal("duplicate state", e)
	}
	q.Set("state", "opaque-state")
	b1, e := o.BeginConsent(ctx, q)
	must(e)
	b2, e := replica.BeginConsent(ctx, q)
	must(e)
	if _, e = o.Confirm(ctx, SiteRequest{b1.ID, b2.Binding}, session.AccessToken); e != Denied {
		t.Fatal("shared cookie", e)
	}
	var clean bool
	must(pool.QueryRow(ctx, `SELECT position(convert_to('opaque-state','UTF8') in ciphertext)=0 FROM station.mcp_oauth_requests WHERE request_id=$1`, b1.ID).Scan(&clean))
	if !clean {
		t.Fatal("state leaked")
	}
	oldForm, e := o.Confirm(ctx, b1, session.AccessToken)
	must(e)
	form, e := replica.Confirm(ctx, b1, session.AccessToken)
	must(e)
	if form.User != "member-test" || form.Client != "Codex" || form.Full || !form.Persistent {
		t.Fatal("invalid consent context")
	}
	if _, e = o.Decide(ctx, b1, session.AccessToken, oldForm.Proof, "allow"); e != Denied {
		t.Fatal("stale proof", e)
	}
	if _, e = o.Decide(ctx, b1, owner.AccessToken, form.Proof, "allow"); e != Denied {
		t.Fatal("switched login", e)
	}
	callback, e := o.Decide(ctx, b1, session.AccessToken, form.Proof, "allow")
	must(e)
	u, e := url.Parse(callback)
	must(e)
	if u.Query().Get("iss") != origin+"/identity/mcp/oauth" || u.Query().Get("state") != "opaque-state" || u.Query().Get("code") == "" {
		t.Fatal("bad redirect")
	}
	if _, e = o.Decide(ctx, b1, session.AccessToken, form.Proof, "allow"); e != Denied {
		t.Fatal("double consent", e)
	}
	pair := exchange(url.Values{"grant_type": {"authorization_code"}, "client_id": {client}, "redirect_uri": {redirect}, "resource": {r}, "code_verifier": {verifier}, "code": {u.Query().Get("code")}})
	page, e := o.Grants(ctx, session.AccessToken, "")
	must(e)
	if len(page.Items) != 1 || page.Items[0].Status != "pending" {
		t.Fatal("unexpected initial grant")
	}
	gid := page.Items[0].ID
	must(o.RecordCall(ctx, gid, r))
	page, e = o.Grants(ctx, session.AccessToken, "")
	must(e)
	if page.Items[0].Status != "used" || page.Items[0].LastCall == nil {
		t.Fatal("last call missing")
	}
	if _, e = o.Disconnect(ctx, owner.AccessToken, gid, id(), 1); e != Denied {
		t.Fatal("other user revoked", e)
	}
	if _, e = o.Disconnect(ctx, session.AccessToken, gid, id(), 2); e != Conflict {
		t.Fatal("wrong revision", e)
	}
	op := id()
	receipt, e := o.Disconnect(ctx, session.AccessToken, gid, op, 1)
	must(e)
	retry, e := replica.Disconnect(ctx, session.AccessToken, gid, op, 1)
	must(e)
	if retry != receipt || receipt.Revision != 2 {
		t.Fatal("non-idempotent revoke")
	}
	denied(pair)
	form, e = o.Confirm(ctx, b2, session.AccessToken)
	must(e)
	callback, e = o.Decide(ctx, b2, session.AccessToken, form.Proof, "deny")
	must(e)
	u, e = url.Parse(callback)
	must(e)
	if u.Query().Get("error") != "access_denied" || u.Query().Has("code") || u.Query().Get("iss") != o.issuer {
		t.Fatal("bad denial")
	}
	b3, e := o.BeginConsent(ctx, q)
	must(e)
	_, e = pool.Exec(ctx, `UPDATE station.mcp_oauth_requests SET expires_at=now() WHERE request_id=$1`, b3.ID)
	must(e)
	if _, e = o.Confirm(ctx, b3, session.AccessToken); e != Denied {
		t.Fatal("expired accepted")
	}
	must(o.Cleanup(ctx))
	for _, bad := range []string{redirect + "/", redirect + "?x=1", "https://other.example/callback", "http://localhost:3000/callback"} {
		if _, e := register("other", bad, "", true); e == nil {
			t.Fatal("invalid redirect")
		}
	}
	if _, e := register("other", redirect, "admin", true); e != OAuthInvalidScope {
		t.Fatal("invalid scope")
	}
	request.RequestID = id()
	if _, e := o.issueTestCode(ctx, owner.AccessToken, request); e != Denied {
		t.Fatal("session switched", e)
	}
	unapproved := request
	unapproved.ClientID = wb
	unapproved.RedirectURI = "http://127.0.0.1:23999/oauth/callback"
	if _, e := o.issueTestCode(ctx, session.AccessToken, unapproved); e != Invalid {
		t.Fatal("unregistered refresh", e)
	}
	code := issue()
	code.Del("resource")
	refused(code, OAuthInvalidTarget)
	code.Set("resource", p)
	refused(code, OAuthInvalidTarget)
	code.Set("resource", r)
	code.Set("code_verifier", strings.Repeat("x", 43))
	refused(code, OAuthInvalidGrant)
	code.Set("code_verifier", verifier)
	first := exchange(code)
	if first.ExpiresIn != 3600 || first.RefreshToken == "" {
		t.Fatal("lifetimes")
	}
	actor, err := o.Introspect(ctx, first.AccessToken, r)
	must(err)
	if actor.Role != "member" || actor.UserID != member || actor.Resource != r || actor.StationID != station || actor.Scope != "vf:mcp" || actor.ExpiresAt.IsZero() {
		t.Fatal("wrong actor")
	}
	if _, e := svc.Me(ctx, id(), first.AccessToken); e == nil {
		t.Fatal("OAuth accepted by admin API")
	}
	wrong := refresh(first)
	wrong.Set("resource", p)
	refused(wrong, OAuthInvalidTarget)
	wrong.Set("resource", "")
	refused(wrong, OAuthInvalidTarget)
	wrong["resource"] = []string{r, r}
	refused(wrong, Invalid)
	type result struct {
		tok OAuthTokens
		err error
	}
	results := make(chan result, 2)
	start := make(chan struct{})
	for _, server := range []*SiteOAuth{o, replica} {
		go func() { <-start; tok, e := server.Exchange(ctx, refresh(first)); results <- result{tok, e} }()
	}
	close(start)
	a, b := <-results, <-results
	must(a.err)
	must(b.err)
	next := a.tok
	if next.AccessToken != b.tok.AccessToken || next.RefreshToken != b.tok.RefreshToken || next.RefreshToken == first.RefreshToken {
		t.Fatal("did not coalesce")
	}
	if _, e := o.Introspect(ctx, next.AccessToken, p); e != OAuthInvalidGrant {
		t.Fatal("audience changed")
	}
	_, err = o.Introspect(ctx, next.AccessToken, r)
	must(err)
	latest := exchange(refresh(next))
	refused(refresh(first), OAuthInvalidGrant)
	denied(latest)
	denied(next)
	denied(first)
	refused(refresh(latest), OAuthInvalidGrant)
	old := exchange(issue())
	current := exchange(refresh(old))
	_, err = pool.Exec(ctx, `UPDATE station.mcp_oauth_tokens SET issued_at=clock_timestamp()-interval '60 seconds' WHERE refresh_hash=$1`, digestOAuth(current.RefreshToken))
	must(err)
	refused(refresh(old), OAuthInvalidGrant)
	denied(current)
	code = issue()
	replayed := exchange(code)
	refused(code, OAuthInvalidGrant)
	denied(replayed)
	token := exchange(issue())
	must(o.Revoke(ctx, id(), token.RefreshToken))
	_, err = o.Introspect(ctx, token.AccessToken, r)
	must(err)
	must(o.Revoke(ctx, client, token.AccessToken))
	must(o.Revoke(ctx, client, token.AccessToken))
	denied(token)
	refused(refresh(token), OAuthInvalidGrant)

	request.Persistent = false
	once := exchange(issue())
	if once.RefreshToken != "" {
		t.Fatal("refresh without consent")
	}
	request.Persistent = true
	_, err = pool.Exec(ctx, `UPDATE station.mcp_oauth_tokens SET access_until=clock_timestamp() WHERE access_hash=$1`, digestOAuth(once.AccessToken))
	must(err)
	denied(once)
	expired := issue()
	_, err = pool.Exec(ctx, `UPDATE station.mcp_oauth_grants SET code_until=clock_timestamp() WHERE code_hash=$1`, digestOAuth(expired.Get("code")))
	must(err)
	refused(expired, OAuthInvalidGrant)
	idle := exchange(issue())
	_, err = pool.Exec(ctx, `UPDATE station.mcp_oauth_grants SET valid_until=clock_timestamp() WHERE grant_id=(SELECT grant_id FROM station.mcp_oauth_tokens WHERE refresh_hash=$1)`, digestOAuth(idle.RefreshToken))
	must(err)
	refused(refresh(idle), OAuthInvalidGrant)
	denied(idle)
	near := exchange(issue())
	_, err = pool.Exec(ctx, `UPDATE station.mcp_oauth_grants SET valid_until=now()+interval '90 seconds',absolute_until=now()+interval '90 seconds' WHERE grant_id=(SELECT grant_id FROM station.mcp_oauth_tokens WHERE refresh_hash=$1)`, digestOAuth(near.RefreshToken))
	must(err)
	short := exchange(refresh(near))
	if short.ExpiresIn > 90 || short.ExpiresIn <= 0 {
		t.Fatal("absolute expiry")
	}
	must(o.Revoke(ctx, client, near.RefreshToken))
	denied(short)
	for i := 0; i < 4; i++ {
		pair := exchange(issue())
		done := make(chan error, 1)
		go func() { done <- replica.Revoke(ctx, client, pair.RefreshToken) }()
		rotated, e := o.Exchange(ctx, refresh(pair))
		must(<-done)
		denied(pair)
		if e == nil {
			denied(rotated)
			refused(refresh(rotated), OAuthInvalidGrant)
		} else if e != OAuthInvalidGrant {
			t.Fatal(e)
		}
	}
	token = exchange(issue())
	_, err = pool.Exec(ctx, `UPDATE station.memberships SET active=false WHERE user_id=$1`, member)
	must(err)
	denied(token)
	refused(refresh(token), OAuthInvalidGrant)

	_, err = pool.Exec(ctx, `UPDATE station.memberships SET active=true WHERE user_id=$1`, member)
	must(err)
	denied(token)
	refused(refresh(token), OAuthInvalidGrant)
	for _, table := range []string{"users", "organizations"} {
		token = exchange(issue())
		pending := issue()
		_, err = pool.Exec(ctx, "UPDATE station."+table+" SET status='disabled'")
		must(err)
		_, err = pool.Exec(ctx, "UPDATE station."+table+" SET status='active'")
		must(err)
		denied(token)
		refused(refresh(token), OAuthInvalidGrant)
		refused(pending, OAuthInvalidGrant)
	}
}

func (o *SiteOAuth) issueTestCode(ctx context.Context, session string, r ConfirmedOAuthRequest) (string, error) {
	if err := o.validateRequest(r); err != nil {
		return "", err
	}
	tx, err := o.service.Pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(context.Background())
	actor, err := o.service.credentialActor(ctx, tx, session)
	if err != nil {
		return "", err
	}
	code, err := o.issueCode(ctx, tx, actor, r)
	if err != nil {
		return "", err
	}
	if err = tx.Commit(ctx); err != nil {
		return "", err
	}
	return code, nil
}
