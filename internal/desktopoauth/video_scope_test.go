package desktopoauth

import (
	"errors"
	"testing"
)

func TestVideoProfileGrantIntrospectionLocationAndRevocation(t *testing.T) {
	testMediaProfile(t, "workbuddy-b02-v1")
}

func TestAudioProfileGrantIntrospectionLocationAndRevocation(t *testing.T) {
	testMediaProfile(t, "workbuddy-b03-v1")
}

func testMediaProfile(t *testing.T, scope string) {
	f := newGrantFixture(t)
	f.connection.connection.ScopeID = scope
	token := f.issue(t)
	in := f.introspection(token.AccessToken)
	p, err := f.flow.Introspect(t.Context(), in)
	if err != nil || p.ScopeID != scope || p.ConnectionID != f.connection.connection.ConnectionID || token.Scope != Scope {
		t.Fatal("video business profile lost or confused with OAuth scope", err)
	}
	located, err := f.flow.Locate(t.Context(), CredentialLocation{Token: token.AccessToken, StationID: f.station})
	if err != nil || located.ScopeID != p.ScopeID || located.ConnectionID != p.ConnectionID {
		t.Fatal("content locator lost original profile", err)
	}
	wrong := in
	wrong.ScopeID = "workbuddy-b01-v1"
	if _, err := f.flow.Introspect(t.Context(), wrong); !errors.Is(err, ErrGrantDenied) {
		t.Fatal("token accepted for another profile", err)
	}
	f.connection.connection.ScopeID = "workbuddy-b01-v1"
	if _, err := f.flow.Introspect(t.Context(), in); !errors.Is(err, ErrGrantDenied) {
		t.Fatal("connection profile drift ignored", err)
	}
	f.connection.connection.ScopeID = scope
	if err := f.flow.RevokeToken(t.Context(), grantSource(), RevocationRequest{f.client, token.AccessToken, ""}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.flow.Introspect(t.Context(), in); !errors.Is(err, ErrGrantDenied) {
		t.Fatal("revoked video credential accepted", err)
	}
	if _, err := f.flow.Locate(t.Context(), CredentialLocation{Token: token.AccessToken, StationID: f.station}); !errors.Is(err, ErrGrantDenied) {
		t.Fatal("revoked content credential accepted", err)
	}
}
