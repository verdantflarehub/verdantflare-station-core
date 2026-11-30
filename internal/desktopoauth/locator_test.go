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

func TestCredentialLocatorBoundary(t *testing.T) {
	surface, _ := NewSurface("https://studio.example.invalid")
	s := &GrantService{station: revocationID(), surface: surface}
	for _, in := range []CredentialLocation{{}, {"token", revocationID()}, {" ", s.station}, {strings.Repeat("x", 4097), s.station}, {"a\nb", s.station}} {
		if out, err := s.Locate(t.Context(), in); err == nil || out.CredentialID != "" {
			t.Fatal("invalid locator reached database or returned principal")
		}
	}
}

func TestCredentialLocatorLiveCurrentReplacementAndRevocation(t *testing.T) {
	f := newGrantFixture(t)
	first, second := f.issue(t), f.issue(t)
	var before, after int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM station.desktop_oauth_events`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{first.AccessToken, second.AccessToken} {
		for range 2 {
			out, err := f.flow.Locate(t.Context(), CredentialLocation{token, f.station})
			if err != nil {
				t.Fatal(err)
			}
			expected, err := f.flow.Introspect(t.Context(), f.introspection(token))
			if err != nil || out.CredentialID != expected.CredentialID || out.ConnectionID != expected.ConnectionID || out.MappingID != expected.MappingID || out.Resource != f.connection.connection.Resource {
				t.Fatal("locator bypassed original binding", err)
			}
			raw, _ := json.Marshal(out)
			var fields map[string]json.RawMessage
			_ = json.Unmarshal(raw, &fields)
			if len(fields) != 15 || strings.Contains(string(raw), token) || fields["token_hash"] != nil || fields["browser_session_id"] != nil {
				t.Fatal("locator leaked secret or changed principal contract")
			}
		}
	}
	if f.tokenState(t, first.AccessToken) != "current" || f.tokenState(t, second.AccessToken) != "replacement" {
		t.Fatal("lookup promoted replacement")
	}
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM station.desktop_oauth_events`).Scan(&after); err != nil || after != before {
		t.Fatal("lookup wrote host acceptance", err)
	}
	if err := f.flow.RevokeToken(t.Context(), grantSource(), RevocationRequest{f.client, first.AccessToken, ""}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.flow.Locate(t.Context(), CredentialLocation{first.AccessToken, f.station}); !errors.Is(err, ErrGrantDenied) {
		t.Fatal("revocation cached", err)
	}
	if _, err := f.flow.Locate(t.Context(), CredentialLocation{second.AccessToken, f.station}); err != nil {
		t.Fatal("unrelated grant revoked", err)
	}
}

func TestCredentialLocatorRejectsLiveAuthorityChanges(t *testing.T) {
	cases := []struct {
		name   string
		change func(*testing.T, *grantFixture, *CredentialLocation)
	}{
		{"unknown", func(_ *testing.T, _ *grantFixture, i *CredentialLocation) { i.Token = strings.Repeat("z", 43) }},
		{"station", func(_ *testing.T, _ *grantFixture, i *CredentialLocation) { i.StationID = revocationID() }},
		{"mapping", func(_ *testing.T, f *grantFixture, _ *CredentialLocation) { f.browser.identity.MappingEpoch++ }},
		{"browser", func(_ *testing.T, f *grantFixture, _ *CredentialLocation) { f.browser.err = ErrGrantDenied }},
		{"provider-unavailable", func(_ *testing.T, f *grantFixture, _ *CredentialLocation) { f.browser.err = ErrConnectionUnavailable }},
		{"browser-expired", func(_ *testing.T, f *grantFixture, _ *CredentialLocation) {
			f.browser.identity.ExpiresAt = time.Now().Add(-time.Second)
		}},
		{"admin", func(_ *testing.T, f *grantFixture, _ *CredentialLocation) { f.browser.identity.Kind = "session" }},
		{"revision", func(_ *testing.T, f *grantFixture, _ *CredentialLocation) { f.connection.connection.Revision++ }},
		{"deleted", func(_ *testing.T, f *grantFixture, _ *CredentialLocation) { f.connection.connection.Status = "deleted" }},
		{"scope", func(_ *testing.T, f *grantFixture, _ *CredentialLocation) { f.connection.connection.ScopeID = "admin" }},
		{"member-disabled", func(t *testing.T, f *grantFixture, _ *CredentialLocation) {
			if _, err := f.pool.Exec(t.Context(), `UPDATE station.memberships SET active=false WHERE user_id=$1 AND organization_id=$2`, f.user, f.org); err != nil {
				t.Fatal(err)
			}
		}},
		{"revoke-floor", func(t *testing.T, f *grantFixture, _ *CredentialLocation) {
			if _, err := f.pool.Exec(t.Context(), `UPDATE station.desktop_credential_epochs SET revoked_through_epoch=1 WHERE station_id=$1 AND connection_id=$2`, f.station, f.connection.connection.ConnectionID); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newGrantFixture(t)
			token := f.issue(t)
			in := CredentialLocation{token.AccessToken, f.station}
			tc.change(t, &f, &in)
			if out, err := f.flow.Locate(t.Context(), in); err == nil || out.CredentialID != "" {
				t.Fatal("changed authority disclosed a usable connection")
			}
		})
	}
}

func TestCredentialLocatorSinglePoolCancellationAndShorterLifetime(t *testing.T) {
	f := newGrantFixture(t)
	token := f.issue(t)
	cfg := f.pool.Config()
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	f.flow, err = NewGrantService(pool, f.station, f.flow.surface, databaseRecheckBrowser{f.browser, pool}, f.connection)
	if err != nil {
		t.Fatal(err)
	}
	f.browser.identity.ExpiresAt = time.Now().Add(time.Minute).UTC()
	out, err := f.flow.Locate(t.Context(), CredentialLocation{token.AccessToken, f.station})
	if err != nil || out.ExpiresAt.After(f.browser.identity.ExpiresAt) {
		t.Fatal("nested pool lease or extended lifetime", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if out, err := f.flow.Locate(ctx, CredentialLocation{token.AccessToken, f.station}); err == nil || out.CredentialID != "" {
		t.Fatal("cancelled locator returned identity")
	}
}
