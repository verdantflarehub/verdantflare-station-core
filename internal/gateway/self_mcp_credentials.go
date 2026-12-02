package gateway

import (
	"net/http"
	"strings"

	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
)

const selfMCPCredentialsPath = "/identity/mcp-credentials/v1"

func selfMCPRevokeID(path string) string {
	return identityActionID(path, selfMCPCredentialsPath, "revoke")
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
			failure(w, requestID, err)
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
		if err == identity.ErrCredentialLimit {
			reply(w, 429, ErrorResponse{"CREDENTIAL_LIMIT", "Credential issuance limit reached", requestID})
			return
		}
		if err == identity.Conflict {
			reply(w, 409, ErrorResponse{"CONFLICT", "Credential request conflicts with current state", requestID})
			return
		}
		failure(w, requestID, err)
		return
	}
	status := 200
	if out.Created {
		status = 201
	}
	reply(w, status, out)
}
