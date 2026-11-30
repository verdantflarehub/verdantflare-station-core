package desktopoauth

import (
	"mime"
	"net/url"
	"strings"
)

// strictForm parses only an already bounded HTTP body, never a request URL or
// merged Request.Form. HTTP handlers must bound reads before allocating the body
// and separately reject query parameters, duplicate headers and mixed identity.
func strictForm(contentType string, raw []byte, required, optional []string) (url.Values, error) {
	media, params, err := mime.ParseMediaType(contentType)
	if err != nil || media != "application/x-www-form-urlencoded" || len(params) > 1 {
		return nil, invalid()
	}
	for key, value := range params {
		if key != "charset" || !strings.EqualFold(value, "utf-8") {
			return nil, invalid()
		}
	}
	// ParseMediaType accepts identical duplicate parameters. This profile admits
	// at most one charset, so explicitly reject an additional parameter segment.
	// Quoted semicolons cannot occur in the only admitted value (UTF-8).
	if strings.Count(contentType, ";") > 1 || len(raw) == 0 || len(raw) > maxInput {
		return nil, invalid()
	}
	values, err := url.ParseQuery(string(raw))
	if err != nil {
		return nil, invalid()
	}
	allowed := make(map[string]bool, len(required)+len(optional))
	for _, key := range required {
		allowed[key] = true
		if len(values[key]) != 1 || values[key][0] == "" {
			return nil, invalid()
		}
	}
	for _, key := range optional {
		allowed[key] = true
	}
	for key, entries := range values {
		if !allowed[key] || len(entries) != 1 || entries[0] == "" {
			return nil, invalid()
		}
	}
	return values, nil
}

func opaqueValue(value string, limit int) bool {
	return printable(value, 1, limit) && !strings.Contains(value, " ")
}

// TokenRequest is untrusted protocol input, not an identity or grant. Never log
// it: Code and Verifier are secrets. A successful parse performs no code lookup,
// authorization, issuance or atomic consumption.
type TokenRequest struct {
	ClientID, Code, RedirectURI, Verifier, Resource string
}

func (s Surface) Token(contentType string, raw []byte) (TokenRequest, error) {
	var request TokenRequest
	values, err := strictForm(contentType, raw, []string{
		"grant_type", "client_id", "code", "redirect_uri", "code_verifier", "resource",
	}, nil)
	if err != nil {
		return request, err
	}
	if values.Get("grant_type") != "authorization_code" {
		return request, &ProtocolError{"unsupported_grant_type", "grant type is not supported"}
	}
	request = TokenRequest{values.Get("client_id"), values.Get("code"), values.Get("redirect_uri"),
		values.Get("code_verifier"), values.Get("resource")}
	if !opaqueValue(request.ClientID, 256) || !opaqueValue(request.Code, 1024) ||
		!LoopbackRedirect(request.RedirectURI) || !unreserved.MatchString(request.Verifier) || !s.validResource(request.Resource) {
		return TokenRequest{}, invalid()
	}
	return request, nil
}

// TokenRedirect must be used with the actual redirect URI saved on the code,
// not the registration's redirect URI. The dynamic-port exception applies only
// before code issuance; exchange requires an exact match including the port.
func TokenRedirect(bound, requested string) bool {
	return LoopbackRedirect(bound) && bound == requested
}

// RevocationRequest is secret input only. Hint is advisory even if recognized;
// the service must look up the actual token kind and client binding. Unknown,
// expired and other-client tokens must not produce distinguishable responses.
type RevocationRequest struct {
	ClientID, Token, Hint string
}

func Revocation(contentType string, raw []byte) (RevocationRequest, error) {
	var request RevocationRequest
	values, err := strictForm(contentType, raw, []string{"client_id", "token"}, []string{"token_type_hint"})
	if err != nil {
		return request, err
	}
	request = RevocationRequest{values.Get("client_id"), values.Get("token"), values.Get("token_type_hint")}
	if !opaqueValue(request.ClientID, 256) || !opaqueValue(request.Token, 4096) ||
		(request.Hint != "" && !opaqueValue(request.Hint, 128)) {
		return RevocationRequest{}, invalid()
	}
	return request, nil
}
