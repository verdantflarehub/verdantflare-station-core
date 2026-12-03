package gateway

import (
	"io"
	"net/http"
	"strings"

	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
)

const localMembersPath = "/identity/local-members/v1"
const memberActivationPath = "/identity/member-activation/v1"

func localMemberRoute(path string) (id, action string, ok bool) {
	if path == localMembersPath {
		return "", "", true
	}
	if !strings.HasPrefix(path, localMembersPath+"/") {
		return "", "", false
	}
	parts := strings.Split(strings.TrimPrefix(path, localMembersPath+"/"), "/")
	if len(parts) != 2 || !canonicalUUIDv7(parts[0]) || (parts[1] != "activation" && parts[1] != "disable") {
		return "", "", false
	}
	return parts[0], parts[1], true
}
func canonicalUUIDv7(value string) bool {
	return selfMCPRevokeID(selfMCPCredentialsPath+"/"+value+"/revoke") == value && value != ""
}
func (s *Server) localMembers(w http.ResponseWriter, r *http.Request, requestID string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	fail := func(err error) {
		if err == identity.Conflict {
			reply(w, 409, ErrorResponse{"CONFLICT", "Member request conflicts with current state", requestID})
			return
		}
		if err == identity.ActivationInvalid {
			reply(w, 400, ErrorResponse{"ACTIVATION_INVALID", "Activation information is invalid or expired", requestID})
			return
		}
		failure(w, requestID, err)
	}
	for _, key := range []string{"Authorization", "Content-Type", "Content-Encoding", "Idempotency-Key", "If-Match"} {
		if len(r.Header.Values(key)) > 1 {
			fail(identity.Invalid)
			return
		}
	}
	if r.Header.Get("Content-Encoding") != "" || r.URL.ForceQuery || strings.Contains(r.URL.EscapedPath(), "%") || strings.Contains(r.URL.Path, "\\") {
		fail(identity.Invalid)
		return
	}
	for _, key := range []string{"X-User-Id", "X-Organization-Id", "X-Organization-Admin"} {
		if len(r.Header.Values(key)) > 0 {
			fail(identity.Invalid)
			return
		}
	}
	if r.Method == http.MethodGet {
		if !emptyMemberGET(r) {
			fail(identity.Invalid)
			return
		}
		limit, after, err := mappingPagination(r)
		if _, exists := r.URL.Query()["limit"]; !exists {
			limit = 50
		}
		if err != nil || limit > 50 {
			fail(identity.Invalid)
			return
		}
		out, err := s.Identity.ListLocalMembers(r.Context(), bearer(r), after, limit)
		if err != nil {
			fail(err)
			return
		}
		reply(w, 200, out)
		return
	}
	if r.URL.RawQuery != "" || len(r.Header.Values("Content-Type")) != 1 {
		fail(identity.Invalid)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if r.URL.Path == memberActivationPath {
		if len(r.Header.Values("Authorization")) > 0 || len(r.Header.Values("Idempotency-Key")) > 0 || len(r.Header.Values("If-Match")) > 0 {
			fail(identity.Invalid)
			return
		}
		var in identity.MemberActivationRequest
		if err := decode(w, r, &in, false); err != nil {
			fail(err)
			return
		}
		out, err := s.Identity.ActivateLocalMember(r.Context(), requestID, in)
		if err != nil {
			fail(err)
			return
		}
		reply(w, 201, out)
		return
	}
	id, action, _ := localMemberRoute(r.URL.Path)
	if action != "" {
		rev, ok := identityRevision(r)
		if !ok || len(r.Header.Values("Idempotency-Key")) > 0 {
			fail(identity.Invalid)
			return
		}
		if err := decode(w, r, &struct{}{}, false); err != nil {
			fail(err)
			return
		}
		out, err := s.Identity.UpdateLocalMember(r.Context(), requestID, bearer(r), id, rev, action == "activation")
		if err != nil {
			fail(err)
			return
		}
		reply(w, 200, out)
		return
	}
	if len(r.Header.Values("If-Match")) > 0 {
		fail(identity.Invalid)
		return
	}
	var in identity.LocalMemberRequest
	if err := decode(w, r, &in, false); err != nil {
		fail(err)
		return
	}
	out, err := s.Identity.CreateLocalMember(r.Context(), requestID, bearer(r), r.Header.Get("Idempotency-Key"), in)
	if err != nil {
		fail(err)
		return
	}
	status := 200
	if out.Created {
		status = 201
	}
	reply(w, status, out)
}

// Keep GET request bodies out of this protocol (including chunked empties).
func emptyMemberGET(r *http.Request) bool {
	if r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
		return false
	}
	if r.Body != nil {
		b, e := io.ReadAll(io.LimitReader(r.Body, 1))
		return e == nil && len(b) == 0
	}
	return true
}
