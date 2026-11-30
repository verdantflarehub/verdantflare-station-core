package desktopoauth

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestContentCredentialBoundary(t *testing.T) {
	s := &GrantService{station: revocationID()}
	for _, in := range []CredentialLocation{{}, {"token", revocationID()}, {" ", s.station}, {"a\nb", s.station}, {strings.Repeat("x", 4097), s.station}} {
		if out, err := s.ResolveContentCredential(t.Context(), in); err == nil || out.Kind != "" {
			t.Fatal("invalid type request returned kind")
		}
	}
}

// An opaque management credential is deliberately indistinguishable by prefix
// from a business credential. Password login is not part of this fixture.
func contentAdmin(t *testing.T, f grantFixture, token, kind string) (string, string) {
	t.Helper()
	user, session := revocationID(), revocationID()
	hash := sha256.Sum256([]byte(token))
	for _, row := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO station.users(user_id,username,password_hash) VALUES($1,$2,'unused-fixture-password-hash')`, []any{user, "content-" + user}},
		{`INSERT INTO station.memberships(user_id,organization_id,role) VALUES($1,$2,'admin')`, []any{user, f.org}},
		{`INSERT INTO station.sessions(session_id,user_id,organization_id,token_hash,issued_at,expires_at,revocation_version,credential_kind) VALUES($1,$2,$3,$4,clock_timestamp(),clock_timestamp()+interval '1 hour',0,$5)`, []any{session, user, f.org, hash[:], kind}},
	} {
		if _, err := f.pool.Exec(t.Context(), row.sql, row.args...); err != nil {
			t.Fatal(err)
		}
	}
	return user, session
}

func TestContentCredentialLiveNamespacesAndNoAcceptance(t *testing.T) {
	f := newGrantFixture(t)
	first, replacement := f.issue(t), f.issue(t)
	for _, kind := range []string{"session", "mcp"} {
		token := strings.Repeat(string(kind[0]), 43)
		contentAdmin(t, f, token, kind)
		for range 2 {
			out, err := f.flow.ResolveContentCredential(t.Context(), CredentialLocation{token, f.station})
			if err != nil || out.Kind != "management" || out.StationID != f.station {
				t.Fatal("management compatibility", err)
			}
		}
	}
	var before, after int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM station.desktop_oauth_events`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{first.AccessToken, replacement.AccessToken} {
		for range 2 {
			out, err := f.flow.ResolveContentCredential(t.Context(), CredentialLocation{token, f.station})
			if err != nil || out.Kind != "business_mcp" || out.StationID != f.station {
				t.Fatal("business identity", err)
			}
			raw, _ := json.Marshal(out)
			var fields map[string]json.RawMessage
			if json.Unmarshal(raw, &fields) != nil || len(fields) != 2 || strings.Contains(string(raw), token) {
				t.Fatal("identity or secret leaked")
			}
		}
	}
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM station.desktop_oauth_events`).Scan(&after); err != nil || after != before || f.tokenState(t, replacement.AccessToken) != "replacement" {
		t.Fatal("classification accepted or promoted credential", err)
	}
	if err := f.flow.RevokeToken(t.Context(), grantSource(), RevocationRequest{f.client, first.AccessToken, ""}); err != nil {
		t.Fatal(err)
	}
	if out, err := f.flow.ResolveContentCredential(t.Context(), CredentialLocation{first.AccessToken, f.station}); err == nil || out.Kind != "" {
		t.Fatal("revocation cached")
	}
}

func TestContentCredentialRejectsAmbiguityAndManagementChanges(t *testing.T) {
	for _, change := range []string{"unknown", "ambiguous", "ambiguous-revoked", "member", "inactive", "locked", "user-revoked", "session-revoked", "expired", "org-disabled", "provider", "mapping", "connection"} {
		t.Run(change, func(t *testing.T) {
			f := newGrantFixture(t)
			token := strings.Repeat("x", 43)
			if change == "provider" || change == "mapping" || change == "connection" || strings.HasPrefix(change, "ambiguous") {
				token = f.issue(t).AccessToken
			}
			user, session := "", ""
			if change != "unknown" && change != "provider" && change != "mapping" && change != "connection" {
				user, session = contentAdmin(t, f, token, "mcp")
			}
			query, args := "", []any{}
			switch change {
			case "ambiguous-revoked", "session-revoked":
				query, args = `UPDATE station.sessions SET revoked_at=clock_timestamp() WHERE session_id=$1`, []any{session}
			case "member":
				query, args = `UPDATE station.memberships SET role='member' WHERE user_id=$1`, []any{user}
			case "inactive":
				query, args = `UPDATE station.memberships SET active=false WHERE user_id=$1`, []any{user}
			case "locked":
				query, args = `UPDATE station.users SET locked_until=clock_timestamp()+interval '1 hour' WHERE user_id=$1`, []any{user}
			case "user-revoked":
				query, args = `UPDATE station.users SET revocation_version=revocation_version+1 WHERE user_id=$1`, []any{user}
			case "expired":
				query, args = `UPDATE station.sessions SET expires_at=clock_timestamp()-interval '1 second',issued_at=clock_timestamp()-interval '1 hour' WHERE session_id=$1`, []any{session}
			case "org-disabled":
				query, args = `UPDATE station.organizations SET status='disabled' WHERE organization_id=$1`, []any{f.org}
			case "provider":
				f.browser.err = ErrConnectionUnavailable
			case "mapping":
				f.browser.identity.MappingEpoch++
			case "connection":
				f.connection.connection.Status = "deleted"
			}
			if query != "" {
				if _, err := f.pool.Exec(t.Context(), query, args...); err != nil {
					t.Fatal(err)
				}
			}
			out, err := f.flow.ResolveContentCredential(t.Context(), CredentialLocation{token, f.station})
			if err == nil || out.Kind != "" {
				t.Fatal("invalid namespace or authority accepted")
			}
			if change == "provider" && !errors.Is(err, ErrConnectionUnavailable) {
				t.Fatal("dependency failure misclassified", err)
			}
		})
	}
}

type contentChangingBrowser struct {
	GrantBrowserAuthority
	change func()
}

func (b contentChangingBrowser) RecheckBrowser(ctx context.Context, id string) (GrantIdentity, error) {
	b.change()
	return b.GrantBrowserAuthority.RecheckBrowser(ctx, id)
}

func TestContentCredentialSinglePoolAndMidflightCollision(t *testing.T) {
	f := newGrantFixture(t)
	token := f.issue(t).AccessToken
	cfg := f.pool.Config()
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	f.flow.pool = pool
	f.flow.browser = databaseRecheckBrowser{f.browser, pool}
	if _, err := f.flow.ResolveContentCredential(t.Context(), CredentialLocation{token, f.station}); err != nil {
		t.Fatal("held connection during live checks", err)
	}
	f.flow.browser = contentChangingBrowser{f.browser, func() { contentAdmin(t, f, token, "mcp") }}
	if out, err := f.flow.ResolveContentCredential(t.Context(), CredentialLocation{token, f.station}); err == nil || out.Kind != "" {
		t.Fatal("midflight namespace collision returned kind")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if out, err := f.flow.ResolveContentCredential(ctx, CredentialLocation{token, f.station}); err == nil || out.Kind != "" {
		t.Fatal("canceled request returned kind")
	}
}
