package desktopoauth

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func (f grantFixture) introspection(token string) CredentialIntrospection {
	return CredentialIntrospection{token, f.station, f.connection.connection.ConnectionID, f.connection.connection.Resource, f.connection.connection.ScopeID}
}

func TestCredentialIntrospectionUsesLiveBindingsWithoutPromotion(t *testing.T) {
	f := newGrantFixture(t)
	first := f.issue(t)
	second := f.issue(t)
	for _, token := range []string{first.AccessToken, second.AccessToken} {
		out, err := f.flow.Introspect(t.Context(), f.introspection(token))
		if err != nil {
			t.Fatal(err)
		}
		if out.Kind != "business_mcp" || out.SubjectID != f.user || out.MappingID != f.mapping || out.HostProductID != "workbuddy" || out.ExpiresAt.After(time.Now().Add(2*time.Hour)) {
			t.Fatal("invalid current principal")
		}
		raw, _ := json.Marshal(out)
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(raw, &fields)
		if len(fields) != 15 || strings.Contains(string(raw), token) || fields["browser_session_id"] != nil || fields["scope"] != nil {
			t.Fatal("unexpected principal or secret")
		}
	}
	if f.tokenState(t, first.AccessToken) != "current" || f.tokenState(t, second.AccessToken) != "replacement" {
		t.Fatal("introspection falsely promoted host acceptance")
	}
	if err := f.flow.RevokeToken(t.Context(), grantSource(), RevocationRequest{f.client, first.AccessToken, ""}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.flow.Introspect(t.Context(), f.introspection(first.AccessToken)); !errors.Is(err, ErrGrantDenied) {
		t.Fatal("revoked token cached", err)
	}
	if _, err := f.flow.Introspect(t.Context(), f.introspection(second.AccessToken)); err != nil {
		t.Fatal("other grant changed", err)
	}
}

func TestCredentialIntrospectionRejectsChangedAuthorities(t *testing.T) {
	tests := []struct {
		name   string
		change func(*testing.T, *grantFixture, *CredentialIntrospection)
	}{
		{"unknown-token", func(t *testing.T, f *grantFixture, in *CredentialIntrospection) { in.Token = strings.Repeat("z", 43) }},
		{"station", func(t *testing.T, f *grantFixture, in *CredentialIntrospection) { in.StationID = revocationID() }},
		{"resource", func(t *testing.T, f *grantFixture, in *CredentialIntrospection) {
			in.Resource = "https://other.example.invalid/mcp/desktop/" + in.ConnectionID
		}},
		{"connection", func(t *testing.T, f *grantFixture, in *CredentialIntrospection) {
			in.ConnectionID = revocationID()
			in.Resource = "https://studio.example.invalid/mcp/desktop/" + in.ConnectionID
		}},
		{"scope", func(t *testing.T, f *grantFixture, in *CredentialIntrospection) { in.ScopeID = "admin" }},
		{"provider-revoked", func(t *testing.T, f *grantFixture, in *CredentialIntrospection) { f.browser.err = ErrGrantDenied }},
		{"provider-unavailable", func(t *testing.T, f *grantFixture, in *CredentialIntrospection) {
			f.browser.err = ErrConnectionUnavailable
		}},
		{"provider-expired", func(t *testing.T, f *grantFixture, in *CredentialIntrospection) {
			f.browser.identity.ExpiresAt = time.Now().Add(-time.Second)
		}},
		{"session-rebound", func(t *testing.T, f *grantFixture, in *CredentialIntrospection) {
			f.browser.identity.SessionID = revocationID()
		}},
		{"subject", func(t *testing.T, f *grantFixture, in *CredentialIntrospection) {
			f.browser.identity.SubjectID = revocationID()
		}},
		{"organization", func(t *testing.T, f *grantFixture, in *CredentialIntrospection) {
			f.browser.identity.OrganizationID = revocationID()
		}},
		{"mapping", func(t *testing.T, f *grantFixture, in *CredentialIntrospection) { f.browser.identity.MappingEpoch++ }},
		{"user-revoke", func(t *testing.T, f *grantFixture, in *CredentialIntrospection) {
			f.browser.identity.UserRevocationVersion++
		}},
		{"admin-kind", func(t *testing.T, f *grantFixture, in *CredentialIntrospection) { f.browser.identity.Kind = "session" }},
		{"connection-revision", func(t *testing.T, f *grantFixture, in *CredentialIntrospection) { f.connection.connection.Revision++ }},
		{"connection-epoch", func(t *testing.T, f *grantFixture, in *CredentialIntrospection) {
			f.connection.connection.AuthorizationEpoch++
		}},
		{"connection-device", func(t *testing.T, f *grantFixture, in *CredentialIntrospection) {
			f.connection.connection.DeviceID = "other-device"
		}},
		{"connection-inactive", func(t *testing.T, f *grantFixture, in *CredentialIntrospection) {
			f.connection.connection.Status = "revoked"
		}},
		{"connection-unavailable", func(t *testing.T, f *grantFixture, in *CredentialIntrospection) {
			f.connection.err = ErrConnectionUnavailable
		}},
		{"local-member", func(t *testing.T, f *grantFixture, in *CredentialIntrospection) {
			if _, e := f.pool.Exec(t.Context(), `UPDATE station.memberships SET active=false WHERE user_id=$1`, f.user); e != nil {
				t.Fatal(e)
			}
		}},
		{"local-mapping", func(t *testing.T, f *grantFixture, in *CredentialIntrospection) {
			if _, e := f.pool.Exec(t.Context(), `UPDATE station.external_identity_mappings SET active=false,revoked_at=now(),revision=revision+1,mapping_epoch=mapping_epoch+1 WHERE mapping_id=$1`, f.mapping); e != nil {
				t.Fatal(e)
			}
		}},
		{"connection-floor", func(t *testing.T, f *grantFixture, in *CredentialIntrospection) {
			_, e := f.service.RevokeConnection(t.Context(), "fixture-service", ConnectionRevocationRequest{revocationID(), f.station, in.ConnectionID, 1})
			if e != nil {
				t.Fatal(e)
			}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newGrantFixture(t)
			token := f.issue(t)
			in := f.introspection(token.AccessToken)
			if _, e := f.flow.Introspect(t.Context(), in); e != nil {
				t.Fatal("baseline rejected", e)
			}
			test.change(t, &f, &in)
			if out, e := f.flow.Introspect(t.Context(), in); e == nil || out.CredentialID != "" {
				t.Fatal("changed authority accepted", out, e)
			}
		})
	}
}

// This authority deliberately needs the SAME one-connection local pool to
// expose nested domain/browser leases. No production provider is simulated.
type databaseRecheckBrowser struct {
	*fixtureGrantBrowser
	pool *pgxpool.Pool
}

func (b databaseRecheckBrowser) RecheckBrowser(ctx context.Context, id string) (GrantIdentity, error) {
	var one int
	if e := b.pool.QueryRow(ctx, `SELECT 1`).Scan(&one); e != nil {
		return GrantIdentity{}, e
	}
	return b.fixtureGrantBrowser.RecheckBrowser(ctx, id)
}
func TestCredentialIntrospectionSinglePoolAndNoPersistedAcceptance(t *testing.T) {
	f := newGrantFixture(t)
	token := f.issue(t)
	cfg := f.pool.Config()
	cfg.MaxConns = 1
	small, e := pgxpool.NewWithConfig(t.Context(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer small.Close()
	f.flow, e = NewGrantService(small, f.station, f.flow.surface, databaseRecheckBrowser{f.browser, small}, f.connection)
	if e != nil {
		t.Fatal(e)
	}
	var before, after int
	if e = f.pool.QueryRow(t.Context(), `SELECT count(*) FROM station.desktop_oauth_events`).Scan(&before); e != nil {
		t.Fatal(e)
	}
	for range 3 {
		if _, e = f.flow.Introspect(t.Context(), f.introspection(token.AccessToken)); e != nil {
			t.Fatal("nested lease or unavailable", e)
		}
	}
	if e = f.pool.QueryRow(t.Context(), `SELECT count(*) FROM station.desktop_oauth_events`).Scan(&after); e != nil || after != before {
		t.Fatal("introspection produced acceptance audit", e)
	}
	f.flow.browser = nil
	if _, e = f.flow.Introspect(t.Context(), f.introspection(token.AccessToken)); !errors.Is(e, ErrConnectionUnavailable) {
		t.Fatal("missing authority fallback", e)
	}
}

func TestCredentialExchangeDoesNotHoldPoolDuringBrowserRecheck(t *testing.T) {
	f := newGrantFixture(t)
	in := f.allow(t)
	cfg := f.pool.Config()
	cfg.MaxConns = 1
	small, e := pgxpool.NewWithConfig(t.Context(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer small.Close()
	f.flow, e = NewGrantService(small, f.station, f.flow.surface, databaseRecheckBrowser{f.browser, small}, f.connection)
	if e != nil {
		t.Fatal(e)
	}
	token, e := f.flow.Exchange(t.Context(), grantSource(), in)
	if e != nil || token.AccessToken == "" {
		t.Fatal("exchange starved the browser authority connection", e)
	}
	if _, e = f.flow.Introspect(t.Context(), f.introspection(token.AccessToken)); e != nil {
		t.Fatal(e)
	}
}
