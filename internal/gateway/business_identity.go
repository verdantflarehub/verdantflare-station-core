package gateway

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
)

const membersPath = "/identity/admin/business-members/v1"
const mappingsPath = "/identity/admin/external-mappings/v1"

func businessIdentityFailure(w http.ResponseWriter, requestID string, err error) {
	if errors.Is(err, identity.Conflict) {
		reply(w, http.StatusConflict, ErrorResponse{string(identity.Conflict), "Business identity operation conflicts with current state", requestID})
		return
	}
	failure(w, requestID, err)
}

func mappingRevokeID(path string) string {
	return identityActionID(path, mappingsPath, "revoke")
}

func memberDisableID(path string) string {
	return identityActionID(path, membersPath, "disable")
}

func identityActionID(path, prefix, action string) string {
	if !strings.HasPrefix(path, prefix+"/") || !strings.HasSuffix(path, "/"+action) {
		return ""
	}
	id := strings.TrimSuffix(strings.TrimPrefix(path, prefix+"/"), "/"+action)
	u, err := uuid.Parse(id)
	if err != nil || u.Version() != 7 || u.String() != id {
		return ""
	}
	return id
}

func isBusinessIdentityMutation(path string) bool {
	return path == membersPath || path == mappingsPath || mappingRevokeID(path) != "" || memberDisableID(path) != ""
}

func mappingPagination(r *http.Request) (int, string, error) {
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.URL.ForceQuery {
		return 0, "", identity.Invalid
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return 0, "", identity.Invalid
	}
	limit, after := 20, ""
	for key, entries := range values {
		if len(entries) != 1 || entries[0] == "" {
			return 0, "", identity.Invalid
		}
		switch key {
		case "limit":
			limit, err = strconv.Atoi(entries[0])
			if err != nil || limit < 1 || limit > 100 || strconv.Itoa(limit) != entries[0] {
				return 0, "", identity.Invalid
			}
		case "after":
			u, err := uuid.Parse(entries[0])
			if err != nil || u.Version() != 7 || u.String() != entries[0] {
				return 0, "", identity.Invalid
			}
			after = entries[0]
		default:
			return 0, "", identity.Invalid
		}
	}
	return limit, after, nil
}

func (s *Server) businessIdentityList(w http.ResponseWriter, r *http.Request, requestID string, actor identity.IdentityContext) {
	w.Header().Set("Cache-Control", "no-store")
	if !businessScope(actor, "identity:mapping:manage") {
		businessIdentityFailure(w, requestID, identity.Denied)
		return
	}
	limit, after, err := mappingPagination(r)
	if err != nil {
		businessIdentityFailure(w, requestID, err)
		return
	}
	if s.BusinessIdentity == nil {
		businessIdentityFailure(w, requestID, identity.ProviderUnavailable)
		return
	}
	result, err := s.BusinessIdentity.ListMappings(r.Context(), bearer(r), after, limit)
	if err != nil {
		businessIdentityFailure(w, requestID, err)
		return
	}
	reply(w, http.StatusOK, result)
}

func businessScope(actor identity.IdentityContext, scope string) bool {
	for _, candidate := range actor.Scopes {
		if candidate == scope {
			return true
		}
	}
	return false
}

func identityRevision(r *http.Request) (int64, bool) {
	if len(r.Header.Values("If-Match")) != 1 {
		return 0, false
	}
	value := r.Header.Get("If-Match")
	if len(value) < 3 || value[0] != '"' || value[len(value)-1] != '"' {
		return 0, false
	}
	bare := value[1 : len(value)-1]
	revision, err := strconv.ParseInt(bare, 10, 64)
	return revision, err == nil && revision > 0 && strconv.FormatInt(revision, 10) == bare
}

func (s *Server) businessIdentityMutation(w http.ResponseWriter, r *http.Request, requestID string, actor identity.IdentityContext) {
	w.Header().Set("Cache-Control", "no-store")
	scope := "identity:mapping:manage"
	if r.URL.Path == membersPath || memberDisableID(r.URL.Path) != "" {
		scope = "identity:member:manage"
	}
	if !businessScope(actor, scope) {
		businessIdentityFailure(w, requestID, identity.Denied)
		return
	}
	if len(r.Header.Values("Idempotency-Key")) != 1 || r.Header.Get("Idempotency-Key") == "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		businessIdentityFailure(w, requestID, identity.Invalid)
		return
	}
	if s.BusinessIdentity == nil {
		businessIdentityFailure(w, requestID, identity.ProviderUnavailable)
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if id := memberDisableID(r.URL.Path); id != "" {
		if len(r.Header.Values("If-Match")) != 0 || len(r.Header.Values("If-None-Match")) != 0 {
			businessIdentityFailure(w, requestID, identity.Invalid)
			return
		}
		var request struct {
			Reason string `json:"reason"`
		}
		if err := decode(w, r, &request, false); err != nil {
			businessIdentityFailure(w, requestID, err)
			return
		}
		result, err := s.BusinessIdentity.DisableMember(r.Context(), requestID, bearer(r), key,
			identity.DisableBusinessMemberRequest{UserID: id, Reason: request.Reason})
		if err != nil {
			businessIdentityFailure(w, requestID, err)
			return
		}
		reply(w, http.StatusOK, result)
		return
	}
	if r.URL.Path == membersPath {
		var request identity.BusinessMemberRequest
		if err := decode(w, r, &request, false); err != nil {
			businessIdentityFailure(w, requestID, err)
			return
		}
		member, err := s.BusinessIdentity.ProvisionMember(r.Context(), requestID, bearer(r), key, request)
		if err != nil {
			businessIdentityFailure(w, requestID, err)
			return
		}
		reply(w, http.StatusCreated, member)
		return
	}
	if r.URL.Path == mappingsPath {
		// The existing strict decoder accepts scalar top-level fields. Keep
		// this flattened wire type rather than losing embedded JSON fields.
		var request struct {
			ProviderRef             string `json:"provider_ref"`
			ExternalSubjectRef      string `json:"external_subject_ref"`
			ExternalOrganizationRef string `json:"external_organization_ref"`
			DirectoryRevision       string `json:"directory_revision"`
			LocalMemberRef          string `json:"local_member_ref"`
		}
		if err := decode(w, r, &request, false); err != nil {
			businessIdentityFailure(w, requestID, err)
			return
		}
		result, err := s.BusinessIdentity.CreateMapping(r.Context(), requestID, bearer(r), key,
			identity.ExternalMappingRequest{BusinessMemberRequest: identity.BusinessMemberRequest{
				ProviderRef: request.ProviderRef, ExternalSubjectRef: request.ExternalSubjectRef,
				ExternalOrganizationRef: request.ExternalOrganizationRef, DirectoryRevision: request.DirectoryRevision},
				LocalMemberRef: request.LocalMemberRef})
		if err != nil {
			businessIdentityFailure(w, requestID, err)
			return
		}
		reply(w, http.StatusCreated, result)
		return
	}
	revision, ok := identityRevision(r)
	if !ok {
		businessIdentityFailure(w, requestID, identity.Invalid)
		return
	}
	var request struct {
		Reason string `json:"reason"`
	}
	if err := decode(w, r, &request, false); err != nil {
		businessIdentityFailure(w, requestID, err)
		return
	}
	result, err := s.BusinessIdentity.RevokeMapping(r.Context(), requestID, bearer(r), key,
		identity.RevokeMappingRequest{MappingID: mappingRevokeID(r.URL.Path), ExpectedRevision: revision, Reason: request.Reason})
	if err != nil {
		businessIdentityFailure(w, requestID, err)
		return
	}
	reply(w, http.StatusOK, result)
}
