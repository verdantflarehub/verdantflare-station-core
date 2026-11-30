package desktopoauth

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
)

const formType = "application/x-www-form-urlencoded"

func tokenForm() url.Values {
	return url.Values{
		"grant_type": {"authorization_code"}, "client_id": {"fixture-client"},
		"code": {"synthetic-code+/="}, "redirect_uri": {redirect},
		"code_verifier": {verifier}, "resource": {resource},
	}
}

func revokeForm() url.Values {
	return url.Values{"client_id": {"fixture-client"}, "token": {"synthetic-token+/="}, "token_type_hint": {"access_token"}}
}

func TestNativeTokenFormAndExactExchangeRedirect(t *testing.T) {
	q := tokenForm()
	request, err := surface(t).Token(formType, []byte(q.Encode()))
	if err != nil || request.ClientID != "fixture-client" || request.Code != q.Get("code") ||
		request.Verifier != verifier || request.Resource != resource || request.RedirectURI != redirect {
		t.Fatal("native public client token request rejected or changed")
	}
	otherPort := "http://127.0.0.1:32123/oauth/callback"
	if !AuthorizationRedirect(redirect, otherPort) || TokenRedirect(redirect, otherPort) {
		t.Fatal("authorization dynamic port exception reached token exchange")
	}
	if !TokenRedirect(otherPort, otherPort) || TokenRedirect("", "") || TokenRedirect("workbuddy://oauth/callback", "workbuddy://oauth/callback") {
		t.Fatal("invalid exact token callback check")
	}
	q.Set("redirect_uri", otherPort)
	if _, err := surface(t).Token(formType, []byte(q.Encode())); err != nil {
		t.Fatal("parser confused callback syntax with saved code binding")
	}
	if _, err := (Surface{}).Token(formType, []byte(tokenForm().Encode())); err == nil {
		t.Fatal("unconfigured surface admitted token resource")
	}
}

func TestTokenRejectsAmbiguousAndPrivilegedForms(t *testing.T) {
	s := surface(t)
	for _, field := range []string{"grant_type", "client_id", "code", "redirect_uri", "code_verifier", "resource"} {
		for _, kind := range []string{"missing", "empty", "duplicate", "encoded-duplicate"} {
			t.Run(field+"/"+kind, func(t *testing.T) {
				q := tokenForm()
				var suffix string
				switch kind {
				case "missing":
					q.Del(field)
				case "empty":
					q.Set(field, "")
				case "duplicate":
					q.Add(field, q.Get(field))
				case "encoded-duplicate":
					suffix = "&%" + strings.ToUpper(stringHex(field[0])) + field[1:] + "=" + url.QueryEscape(q.Get(field))
				}
				if _, err := s.Token(formType, []byte(q.Encode()+suffix)); err == nil {
					t.Fatal("ambiguous token input accepted")
				}
			})
		}
	}
	for field, badValues := range map[string][]string{
		"client_id":     {"x y", "x\x00y", "账户", strings.Repeat("x", 257)},
		"code":          {"x y", "x\r\ny", strings.Repeat("x", 1025)},
		"redirect_uri":  {"workbuddy://oauth/callback", "http://localhost:49152/oauth/callback", redirect + "?x=y"},
		"code_verifier": {strings.Repeat("x", 42), strings.Repeat("x", 129), strings.Repeat("x", 42) + "+"},
		"resource":      {"https://else.example.invalid/mcp/desktop/fixture-connection", resource + "/other", resource + "?x=y"},
		"client_secret": {"synthetic-secret"}, "scope": {"admin"}, "refresh_token": {"synthetic-refresh"},
	} {
		for _, value := range badValues {
			q := tokenForm()
			q.Set(field, value)
			if _, err := s.Token(formType, []byte(q.Encode())); err == nil {
				t.Fatalf("invalid field accepted: %s", field)
			}
		}
	}
	for _, grant := range []string{"refresh_token", "client_credentials", "password", "Authorization_Code"} {
		q := tokenForm()
		q.Set("grant_type", grant)
		_, err := s.Token(formType, []byte(q.Encode()))
		var pe *ProtocolError
		if !errors.As(err, &pe) || pe.Code != "unsupported_grant_type" {
			t.Fatal("unsupported grant did not receive fixed OAuth error")
		}
	}
}

func stringHex(b byte) string {
	return string([]byte{"0123456789abcdef"[b>>4], "0123456789abcdef"[b&15]})
}

func TestFormTransportLimitsAndSyntax(t *testing.T) {
	s := surface(t)
	for _, contentType := range []string{formType, formType + "; charset=UTF-8", "Application/X-WWW-Form-Urlencoded; charset=\"utf-8\""} {
		if _, err := s.Token(contentType, []byte(tokenForm().Encode())); err != nil {
			t.Fatal("valid form media type rejected")
		}
	}
	for _, contentType := range []string{"", "application/json", "multipart/form-data; boundary=x", formType + "; charset=latin1",
		formType + "; charset=utf-8; charset=utf-8", formType + "; charset=utf-8; charset=latin1", formType + "; boundary=x",
		formType + "; charset=utf-8; extra=x", formType + ", " + formType} {
		if _, err := s.Token(contentType, []byte(tokenForm().Encode())); err == nil {
			t.Fatal("invalid media type admitted")
		}
		if _, err := Revocation(contentType, []byte(revokeForm().Encode())); err == nil {
			t.Fatal("invalid revocation media type admitted")
		}
	}
	for _, raw := range [][]byte{nil, []byte(tokenForm().Encode() + "&code=%ZZ"), []byte(tokenForm().Encode() + ";x=y"),
		[]byte(tokenForm().Encode() + "&unexpected=x"), []byte(strings.Repeat("x", maxInput+1))} {
		if _, err := s.Token(formType, raw); err == nil {
			t.Fatal("invalid form body admitted")
		}
	}
}

func TestNativeRevocationAndAdvisoryHints(t *testing.T) {
	for _, hint := range []string{"access_token", "refresh_token", "future_token", ""} {
		q := revokeForm()
		if hint == "" {
			q.Del("token_type_hint")
		} else {
			q.Set("token_type_hint", hint)
		}
		request, err := Revocation(formType, []byte(q.Encode()))
		if err != nil || request.ClientID != q.Get("client_id") || request.Token != q.Get("token") || request.Hint != hint {
			t.Fatal("public client revoke form or advisory hint rejected or changed")
		}
	}
	for _, field := range []string{"client_id", "token", "token_type_hint"} {
		for _, value := range []string{"", "a b", "x\ny", strings.Repeat("x", 4097)} {
			q := revokeForm()
			q.Set(field, value)
			if _, err := Revocation(formType, []byte(q.Encode())); err == nil {
				t.Fatalf("invalid revoke value admitted: %s", field)
			}
		}
		q := revokeForm()
		q.Add(field, q.Get(field))
		if _, err := Revocation(formType, []byte(q.Encode())); err == nil {
			t.Fatal("duplicate revoke field admitted")
		}
	}
	q := revokeForm()
	q.Set("resource", resource)
	if _, err := Revocation(formType, []byte(q.Encode())); err == nil {
		t.Fatal("unknown revoke field admitted")
	}
}

func TestFormErrorsNeverEchoSecrets(t *testing.T) {
	q := tokenForm()
	q.Set("code", "SENSITIVE-CODE\n")
	q.Set("code_verifier", "SENSITIVE-VERIFIER")
	_, tokenErr := surface(t).Token(formType, []byte(q.Encode()))
	r := revokeForm()
	r.Set("token", "SENSITIVE-TOKEN\n")
	_, revokeErr := Revocation(formType, []byte(r.Encode()))
	for _, err := range []error{tokenErr, revokeErr} {
		var pe *ProtocolError
		if !errors.As(err, &pe) {
			t.Fatal("missing fixed protocol error")
		}
		raw, marshalErr := json.Marshal(pe)
		if marshalErr != nil || strings.Contains(string(raw), "SENSITIVE") || strings.Contains(err.Error(), "SENSITIVE") {
			t.Fatal("secret echoed in OAuth error")
		}
	}
}
