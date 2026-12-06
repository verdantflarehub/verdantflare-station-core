package gateway

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/operations"
)

func matchAppSnapshotPath(path string) (string, bool) {
	const prefix = "/api/v1/apps/"
	const suffix = "/snapshot"
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
		return "", false
	}
	segment := path[len(prefix) : len(path)-len(suffix)]
	if segment == "" || strings.Contains(segment, "/") {
		return "", false
	}
	return segment, true
}

func (s *Server) serveAppSnapshot(w http.ResponseWriter, r *http.Request, ctx context.Context, requestID string, actor identity.IdentityContext, appID string) {
	w.Header().Set("Cache-Control", "no-store")
	if !slices.Contains(actor.Roles, "admin") || !slices.Contains(actor.Scopes, "app:read") || !slices.Contains(actor.Scopes, "app:manage") {
		failure(w, requestID, identity.Denied)
		return
	}
	if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		reply(w, http.StatusBadRequest, ErrorResponse{"INVALID_REQUEST", "Invalid snapshot request", requestID})
		return
	}
	if !operations.ValidSnapshotAppID(appID) {
		reply(w, http.StatusBadRequest, ErrorResponse{"INVALID_APP_ID", "Invalid application identifier", requestID})
		return
	}
	if s.Operations == nil {
		reply(w, http.StatusServiceUnavailable, ErrorResponse{"SNAPSHOT_UNAVAILABLE", "Snapshot service unavailable", requestID})
		return
	}
	snap, err := s.Operations.SnapshotApp(ctx, actor, appID)
	if err != nil {
		switch {
		case errors.Is(err, identity.Denied):
			reply(w, http.StatusForbidden, ErrorResponse{"FORBIDDEN", "Insufficient permissions", requestID})
		case errors.Is(err, identity.Invalid):
			reply(w, http.StatusBadRequest, ErrorResponse{"INVALID_REQUEST", "Invalid snapshot request", requestID})
		case errors.Is(err, operations.ErrAppNotInstalled):
			reply(w, http.StatusNotFound, ErrorResponse{"APP_NOT_INSTALLED", "Application is not installed", requestID})
		case errors.Is(err, operations.ErrSnapshotBindingMismatch):
			reply(w, http.StatusConflict, ErrorResponse{"SNAPSHOT_BINDING_MISMATCH", "Application installation binding mismatch", requestID})
		case errors.Is(err, operations.ErrSnapshotUnsupported):
			reply(w, http.StatusNotImplemented, ErrorResponse{"SNAPSHOT_UNSUPPORTED", "Runtime does not support application snapshots", requestID})
		case errors.Is(err, operations.ErrSnapshotInvalidPayload):
			reply(w, http.StatusBadGateway, ErrorResponse{"SNAPSHOT_INVALID_PAYLOAD", "Invalid snapshot payload from runtime", requestID})
		default:
			reply(w, http.StatusServiceUnavailable, ErrorResponse{"SNAPSHOT_UNAVAILABLE", "Application snapshot unavailable", requestID})
		}
		return
	}
	reply(w, http.StatusOK, snap)
}
