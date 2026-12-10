package gateway

import (
	"errors"
	"net/http"
	"strings"

	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
)

const selfMCPCredentialsPath = "/identity/mcp-credentials/v1"

func selfMCPRevokeID(path string) string {
	return identityActionID(path, selfMCPCredentialsPath, "revoke")
}

func selfMCPProbeID(path string) string {
	return identityActionID(path, selfMCPCredentialsPath, "probe")
}

func selfMCPSecretID(path string) string {
	return identityActionID(path, selfMCPCredentialsPath, "secret")
}

// selfMCPItemID matches exactly /identity/mcp-credentials/v1/{uuidv7}.
func selfMCPItemID(path string) string {
	id, ok := strings.CutPrefix(path, selfMCPCredentialsPath+"/")
	if !ok || strings.Contains(id, "/") || !canonicalUUIDv7(id) {
		return ""
	}
	return id
}

func isSelfMCPRoute(path string) bool {
	return path == "/identity/business-me" || path == selfMCPCredentialsPath || selfMCPRevokeID(path) != "" || selfMCPProbeID(path) != "" || selfMCPSecretID(path) != "" || selfMCPItemID(path) != ""
}

// emptyBody accepts only a request without a body: no Content-Length, no
// chunked transfer and nothing readable.
func emptyBody(r *http.Request) bool {
	return emptyMemberGET(r)
}

func credentialFailure(w http.ResponseWriter, requestID string, err error) {
	if errors.Is(err, identity.ErrMCPCredentialCipherUnavailable) {
		reply(w, 503, ErrorResponse{"SERVICE_UNAVAILABLE", "MCP credential encryption is unavailable", requestID})
		return
	}
	if err == identity.ErrCredentialLimit {
		reply(w, 429, ErrorResponse{"CREDENTIAL_LIMIT", "Credential issuance limit reached", requestID})
		return
	}
	if err == identity.Conflict {
		reply(w, 409, ErrorResponse{"CONFLICT", "Credential request conflicts with current state", requestID})
		return
	}
	failure(w, requestID, err)
}

func (s *Server) selfMCPCredentials(w http.ResponseWriter, r *http.Request, requestID string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	for _, key := range []string{"Authorization", "Content-Type", "Content-Encoding", "Idempotency-Key", "If-Match"} {
		if len(r.Header.Values(key)) > 1 {
			failure(w, requestID, identity.Invalid)
			return
		}
	}
	if r.Header.Get("Content-Encoding") != "" || strings.Contains(r.URL.EscapedPath(), "%") || r.URL.ForceQuery {
		failure(w, requestID, identity.Invalid)
		return
	}
	if r.URL.Path == "/identity/business-me" {
		if r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			failure(w, requestID, identity.Invalid)
			return
		}
		out, err := s.Identity.BusinessMe(r.Context(), requestID, bearer(r))
		if err != nil {
			failure(w, requestID, err)
			return
		}
		reply(w, 200, out)
		return
	}
	if r.Method == http.MethodGet {
		limit, after, err := mappingPagination(r)
		if err != nil || limit > 50 {
			failure(w, requestID, identity.Invalid)
			return
		}
		out, err := s.Identity.ListMCPCredentials(r.Context(), bearer(r), after, limit)
		if err != nil {
			failure(w, requestID, err)
			return
		}
		reply(w, 200, out)
		return
	}
	if r.URL.RawQuery != "" {
		failure(w, requestID, identity.Invalid)
		return
	}
	if id := selfMCPItemID(r.URL.Path); id != "" {
		// DELETE carries no body and no Content-Type requirement.
		rev, ok := identityRevision(r)
		if !ok || len(r.Header.Values("Idempotency-Key")) > 0 || !emptyBody(r) {
			failure(w, requestID, identity.Invalid)
			return
		}
		out, err := s.Identity.DeleteMCPCredential(r.Context(), requestID, bearer(r), id, rev)
		if err != nil {
			credentialFailure(w, requestID, err)
			return
		}
		reply(w, 200, out)
		return
	}
	if id := selfMCPProbeID(r.URL.Path); id != "" {
		if len(r.Header.Values("Idempotency-Key")) > 0 || len(r.Header.Values("If-Match")) > 0 {
			failure(w, requestID, identity.Invalid)
			return
		}
		if err := decode(w, r, &struct{}{}, false); err != nil {
			failure(w, requestID, err)
			return
		}
		out, err := s.Identity.ProbeMCPCredential(r.Context(), bearer(r), id)
		if err != nil {
			credentialFailure(w, requestID, err)
			return
		}
		reply(w, 200, out)
		return
	}
	if id := selfMCPSecretID(r.URL.Path); id != "" {
		if len(r.Header.Values("Idempotency-Key")) > 0 || len(r.Header.Values("If-Match")) > 0 {
			failure(w, requestID, identity.Invalid)
			return
		}
		if err := decode(w, r, &struct{}{}, false); err != nil {
			failure(w, requestID, err)
			return
		}
		out, err := s.Identity.RevealMCPCredentialSecret(r.Context(), requestID, bearer(r), id)
		if err != nil {
			credentialFailure(w, requestID, err)
			return
		}
		reply(w, 200, out)
		return
	}
	if id := selfMCPRevokeID(r.URL.Path); id != "" {
		rev, ok := identityRevision(r)
		if !ok {
			failure(w, requestID, identity.Invalid)
			return
		}
		if err := decode(w, r, &struct{}{}, false); err != nil {
			failure(w, requestID, err)
			return
		}
		out, err := s.Identity.RevokeMCPCredential(r.Context(), requestID, bearer(r), id, rev)
		if err != nil {
			credentialFailure(w, requestID, err)
			return
		}
		reply(w, 200, out)
		return
	}
	var in identity.MCPCredentialRequest
	if err := decode(w, r, &in, false); err != nil {
		failure(w, requestID, err)
		return
	}
	out, err := s.Identity.CreateMCPCredential(r.Context(), requestID, bearer(r), r.Header.Get("Idempotency-Key"), in)
	if err != nil {
		credentialFailure(w, requestID, err)
		return
	}
	status := 200
	if out.Created {
		status = 201
	}
	reply(w, status, out)
}
