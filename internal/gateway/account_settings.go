package gateway

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
)

const passwordPath = "/identity/password/v1"
const stationSettingsPath = "/station/settings/v1"

// strictIdentityHeaders applies the common management-protocol guards: no
// duplicated protocol headers, no content encoding, no ambiguous paths or bare
// query markers, and no client-asserted identity headers.
func strictIdentityHeaders(r *http.Request) bool {
	for _, key := range []string{"Authorization", "Content-Type", "Content-Encoding", "Idempotency-Key", "If-Match"} {
		if len(r.Header.Values(key)) > 1 {
			return false
		}
	}
	if r.Header.Get("Content-Encoding") != "" || r.URL.ForceQuery || strings.Contains(r.URL.EscapedPath(), "%") || strings.Contains(r.URL.Path, "\\") {
		return false
	}
	for _, key := range []string{"X-User-Id", "X-Organization-Id", "X-Organization-Admin"} {
		if len(r.Header.Values(key)) > 0 {
			return false
		}
	}
	return true
}

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func settingsETag(revision int64) string { return `"` + strconv.FormatInt(revision, 10) + `"` }

// accountPassword serves POST /identity/password/v1 for native local sessions.
func (s *Server) accountPassword(w http.ResponseWriter, r *http.Request, requestID string) {
	noStore(w)
	if !strictIdentityHeaders(r) || r.URL.RawQuery != "" || len(r.Header.Values("Idempotency-Key")) > 0 || len(r.Header.Values("If-Match")) > 0 {
		failure(w, requestID, identity.Invalid)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var in identity.PasswordChangeRequest
	if err := decode(w, r, &in, false); err != nil {
		failure(w, requestID, err)
		return
	}
	out, err := s.Identity.ChangePassword(r.Context(), requestID, bearer(r), in)
	if err != nil {
		failure(w, requestID, err)
		return
	}
	reply(w, 200, out)
}

// stationSettings serves GET | PUT /station/settings/v1.
func (s *Server) stationSettings(w http.ResponseWriter, r *http.Request, requestID string) {
	noStore(w)
	if !strictIdentityHeaders(r) || r.URL.RawQuery != "" || len(r.Header.Values("Idempotency-Key")) > 0 {
		failure(w, requestID, identity.Invalid)
		return
	}
	if r.Method == http.MethodGet {
		if len(r.Header.Values("If-Match")) > 0 || !emptyMemberGET(r) {
			failure(w, requestID, identity.Invalid)
			return
		}
		out, err := s.Identity.StationSettings(r.Context(), bearer(r))
		if err != nil {
			failure(w, requestID, err)
			return
		}
		w.Header().Set("ETag", settingsETag(out.Revision))
		reply(w, 200, out)
		return
	}
	revision, ok := identityRevision(r)
	if !ok {
		failure(w, requestID, identity.Invalid)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var in identity.StationSettingsUpdate
	if err := decode(w, r, &in, false); err != nil {
		failure(w, requestID, err)
		return
	}
	out, err := s.Identity.UpdateStationSettings(r.Context(), requestID, bearer(r), revision, in)
	if err != nil {
		if err == identity.Precondition {
			reply(w, 412, ErrorResponse{"PRECONDITION_FAILED", "Station settings revision has changed", requestID})
			return
		}
		failure(w, requestID, err)
		return
	}
	w.Header().Set("ETag", settingsETag(out.Revision))
	reply(w, 200, out)
}
