package desktopoauth

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
)

const origin = "https://studio.example.invalid"
const resource = origin + "/mcp/desktop/fixture-connection"
const redirect = "http://127.0.0.1:49152/oauth/callback"
const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

func surface(t *testing.T) Surface {
	t.Helper()
	s, e := NewSurface(origin)
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func TestControlledPublicOrigin(t *testing.T) {
	for _, raw := range []string{"", "http://studio.example.invalid", origin + "/", origin + "/path", origin + "?", origin + "#", origin + "%2f", "https://Studio.example.invalid", "https://user@studio.example.invalid", "https://studio.example.invalid:443", "https://studio.example.invalid:0444", "https://studio.example.invalid:0", "https://studio.example.invalid:65536", "https://127.0.0.1", "https://127.1", "https://0177.0.0.1", "https://studio.0x7f", "https://studio.example.invalid.", "https://工作.example.invalid", "https://studio.example.invalid\r\nOther: value"} {
		t.Run(raw, func(t *testing.T) {
			if _, e := NewSurface(raw); e == nil {
				t.Fatal("uncontrolled origin accepted")
			}
		})
	}
	if _, e := NewSurface(origin + ":8443"); e != nil {
		t.Fatal(e)
	}
}
func TestDiscoveryAndChallengeAreExactAndNonSecret(t *testing.T) {
	s := surface(t)
	m, e := s.ResourceMetadata(resource)
	if e != nil || m["resource"] != resource {
		t.Fatal("resource metadata mismatch")
	}
	raw, _ := json.Marshal(m)
	for _, forbidden := range []string{"owner", "organization", "active", "token"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatal("private field in public discovery")
		}
	}
	c, e := s.Challenge(resource)
	expected := `Bearer resource_metadata="` + origin + `/.well-known/oauth-protected-resource/mcp/desktop/fixture-connection", scope="vf:mcp"`
	if e != nil || c != expected {
		t.Fatal("challenge mismatch")
	}
	a, e := s.AuthorizationMetadata()
	if e != nil || a["issuer"] != origin+"/identity/desktop/oauth" {
		t.Fatal("issuer mismatch")
	}
	if a["revocation_endpoint"] != s.Issuer()+"/revoke" {
		t.Fatal("missing native revocation discovery")
	}
	for _, k := range []string{"grant_types_supported", "response_types_supported", "code_challenge_methods_supported", "token_endpoint_auth_methods_supported", "revocation_endpoint_auth_methods_supported"} {
		if len(a[k].([]string)) != 1 {
			t.Fatal("metadata policy broadened")
		}
	}
	for _, bad := range []string{origin + "/mcp", resource + "/other", resource + "?q=1", resource + "#", origin + "/mcp/desktop/..", origin + "/mcp/desktop/", origin + "/mcp/desktop/%61", "https://else.example.invalid/mcp/desktop/fixture-connection"} {
		if _, e := s.Challenge(bad); e == nil {
			t.Fatal("invalid resource admitted")
		}
		if _, e := s.ResourceMetadata(bad); e == nil {
			t.Fatal("invalid resource metadata emitted")
		}
	}
	var zero Surface
	if _, e := zero.AuthorizationMetadata(); e == nil {
		t.Fatal("zero surface emitted metadata")
	}
	if _, e := zero.Challenge(resource); e == nil {
		t.Fatal("zero surface emitted challenge")
	}
}
func TestNativeLoopbackAndDynamicPort(t *testing.T) {
	if !AuthorizationRedirect(redirect, "http://127.0.0.1:32123/oauth/callback") {
		t.Fatal("dynamic native callback port rejected")
	}
	for _, bad := range []string{"workbuddy://oauth/callback", "http://localhost:49152/oauth/callback", "http://127.1:49152/oauth/callback", "http://127.0.0.1/oauth/callback", "http://127.0.0.1:049152/oauth/callback", "http://127.0.0.1:0/oauth/callback", "http://127.0.0.1:65536/oauth/callback", "http://127.0.0.1:49152/oauth/%63allback", redirect + "/", redirect + "?", redirect + "#", "https://127.0.0.1:49152/oauth/callback", "http://192.168.1.1:49152/oauth/callback", "http://user@127.0.0.1:49152/oauth/callback"} {
		if LoopbackRedirect(bad) || AuthorizationRedirect(redirect, bad) || AuthorizationRedirect(bad, redirect) {
			t.Fatal("invalid callback admitted")
		}
	}
}
func registrationRaw(t *testing.T, change func(map[string]any)) []byte {
	t.Helper()
	m := map[string]any{"client_name": "WorkBuddy", "redirect_uris": []string{redirect}, "grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"}, "token_endpoint_auth_method": "none"}
	change(m)
	raw, e := json.Marshal(m)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}
func TestWorkBuddyRegistrationReturnsCodeOnly(t *testing.T) {
	m, e := Registration(registrationRaw(t, func(m map[string]any) { m["scope"] = Scope }))
	if e != nil || m.AuthMethod != "none" || len(m.GrantTypes) != 1 || m.GrantTypes[0] != "authorization_code" || m.Name != "WorkBuddy" {
		t.Fatal("native registration policy mismatch")
	}
	raw := registrationRaw(t, func(m map[string]any) { m["redirect_uris"] = []string{"workbuddy://oauth/callback"} })
	_, e = Registration(raw)
	var pe *ProtocolError
	if !errors.As(e, &pe) || pe.Code != "invalid_redirect_uri" || pe.Description != "redirect_uri is not supported; use 127.0.0.1 loopback" {
		t.Fatal("native redirect fallback error mismatch")
	}
}
func TestRegistrationRejectsAmbiguousAndPrivilegedInput(t *testing.T) {
	cases := []func(map[string]any){
		func(m map[string]any) { m["scope"] = "admin" }, func(m map[string]any) { m["scope"] = nil },
		func(m map[string]any) { m["client_name"] = strings.Repeat("x", 129) }, func(m map[string]any) { m["client_name"] = "name\nforged" },
		func(m map[string]any) { m["grant_types"] = []string{"refresh_token"} }, func(m map[string]any) { m["grant_types"] = []string{"authorization_code", "client_credentials"} },
		func(m map[string]any) { m["grant_types"] = []string{"authorization_code", "authorization_code"} },
		func(m map[string]any) { m["response_types"] = []string{"code", "token"} }, func(m map[string]any) { m["token_endpoint_auth_method"] = "client_secret_post" },
		func(m map[string]any) { m["redirect_uris"] = []string{redirect, redirect} }, func(m map[string]any) { m["client_uri"] = "https://private.invalid/metadata" },
		func(m map[string]any) { m["resource"] = resource }, func(m map[string]any) { delete(m, "token_endpoint_auth_method") },
	}
	for i, mutate := range cases {
		if _, e := Registration(registrationRaw(t, mutate)); e == nil {
			t.Fatalf("registration case %d admitted", i)
		}
	}
	raw := registrationRaw(t, func(map[string]any) {})
	for _, bad := range [][]byte{nil, []byte("null"), []byte("[]"), append(append([]byte{}, raw...), []byte(" {}")...), []byte(strings.Repeat(" ", maxInput+1)), bytesDuplicate(raw)} {
		if _, e := Registration(bad); e == nil {
			t.Fatal("malformed registration admitted")
		}
	}
}
func bytesDuplicate(raw []byte) []byte {
	return append([]byte(`{"scope":"vf:mcp","scope":"admin",`), raw[1:]...)
}
func authQuery() url.Values {
	return url.Values{"client_id": {"registered-client"}, "redirect_uri": {redirect}, "response_type": {"code"}, "state": {"opaque-state"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}, "resource": {resource}, "scope": {Scope}}
}
func TestAuthorizationBindsRegistryAndExactResource(t *testing.T) {
	s := surface(t)
	q := authQuery()
	q.Set("redirect_uri", "http://127.0.0.1:32123/oauth/callback")
	a, e := s.Authorization(q.Encode(), "registered-client", redirect, resource)
	if e != nil || a.State != "opaque-state" || a.Resource != resource || a.RedirectURI != q.Get("redirect_uri") {
		t.Fatal("native authorization shape rejected")
	}
	if _, e := s.Authorization(q.Encode(), "other-client", redirect, resource); e == nil {
		t.Fatal("client binding bypass")
	}
	if _, e := s.Authorization(q.Encode(), "registered-client", redirect, origin+"/mcp/desktop/other"); e == nil {
		t.Fatal("connection binding bypass")
	}
}
func TestAuthorizationRejectsDuplicatesWrongAudienceAndPlainPKCE(t *testing.T) {
	s := surface(t)
	bad := map[string]string{"client_id": "other", "redirect_uri": "http://localhost:49152/oauth/callback", "response_type": "token", "state": "", "code_challenge_method": "plain", "code_challenge": "wrong", "scope": "admin", "resource": "https://attacker.invalid/mcp/desktop/fixture-connection"}
	for key, value := range bad {
		q := authQuery()
		q.Set(key, value)
		if _, e := s.Authorization(q.Encode(), "registered-client", redirect, resource); e == nil {
			t.Fatalf("invalid %s admitted", key)
		}
	}
	for _, key := range []string{"client_id", "redirect_uri", "response_type", "state", "code_challenge", "code_challenge_method", "resource", "scope"} {
		q := authQuery()
		q.Add(key, q.Get(key))
		if _, e := s.Authorization(q.Encode(), "registered-client", redirect, resource); e == nil {
			t.Fatalf("duplicate %s admitted", key)
		}
	}
	for _, raw := range []string{authQuery().Encode() + "&unknown=1", authQuery().Encode() + "&state=%zz", strings.Repeat("x", maxInput+1)} {
		if _, e := s.Authorization(raw, "registered-client", redirect, resource); e == nil {
			t.Fatal("invalid query admitted")
		}
	}
}
func TestPKCERFC7636VectorAndCanonicalEncoding(t *testing.T) {
	if !VerifyPKCE(verifier, challenge) {
		t.Fatal("RFC 7636 S256 vector rejected")
	}
	for _, v := range []string{"", strings.Repeat("x", 42), strings.Repeat("x", 129), verifier + "=", verifier + "\n", strings.Repeat("x", 43)} {
		if VerifyPKCE(v, challenge) {
			t.Fatal("invalid or mismatched verifier accepted")
		}
	}
	for _, c := range []string{challenge + "=", challenge + "\n", challenge[:42] + "N", "", strings.Repeat("A", 44)} {
		if VerifyPKCE(verifier, c) {
			t.Fatal("invalid or mismatched challenge accepted")
		}
	}
}
