package gateway

import (
	"context"
	"errors"
	"net/http"
	"regexp"

	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
)

var updateLogQuery = regexp.MustCompile(`^appId=([a-z0-9][a-z0-9-]{0,62})$`)

func (s *Server) serveUpdateLog(w http.ResponseWriter, r *http.Request, ctx context.Context, id string, user identity.IdentityContext) {
	w.Header().Set("Cache-Control", "no-store")
	if !identity.CanReadAppCenter(user) {
		failure(w, id, identity.Denied)
		return
	}
	match := updateLogQuery.FindStringSubmatch(r.URL.RawQuery)
	if match == nil || r.URL.RawPath != "" || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		failure(w, id, identity.Invalid)
		return
	}
	if s.Operations == nil {
		reply(w, 503, ErrorResponse{"APPCENTER_DEPENDENCY_UNAVAILABLE", "Update log unavailable", id})
		return
	}
	items, err := s.Operations.UpdateLog(ctx, user, match[1])
	if errors.Is(err, identity.Denied) {
		failure(w, id, err)
		return
	}
	if err != nil {
		reply(w, 503, ErrorResponse{"APPCENTER_DEPENDENCY_UNAVAILABLE", "Update log unavailable", id})
		return
	}
	reply(w, 200, map[string]any{"appId": match[1], "stationId": user.StationID, "organizationId": user.OrganizationID, "userId": user.UserID, "items": items})
}
