package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/verdantflarehub/verdantflare-station-core/internal/operations"
	"io"
	"mime"
	"net/http"
	"slices"
	"time"

	"github.com/verdantflarehub/verdantflare-station-core/internal/appcenter"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
)

func (s *Server) serveAppCenterV2View(w http.ResponseWriter, r *http.Request, ctx context.Context, requestID string, user identity.IdentityContext) {
	w.Header().Set("Cache-Control", "no-store")
	if !identity.CanReadAppCenter(user) {
		failure(w, requestID, identity.Denied)
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
		failure(w, requestID, identity.Invalid)
		return
	}
	if r.Body != nil {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1))
		if err != nil || len(body) != 0 {
			failure(w, requestID, identity.Invalid)
			return
		}
	}
	if s.Operations == nil {
		reply(w, 503, ErrorResponse{"APPCENTER_DEPENDENCY_UNAVAILABLE", "Application view is unavailable", requestID})
		return
	}
	view, err := s.Operations.AppCenterViewV2(ctx, user, requestID, s.AppCenterSyncV2)
	if err != nil {
		if errors.Is(err, identity.Denied) {
			failure(w, requestID, err)
			return
		}
		code := "APPCENTER_DEPENDENCY_UNAVAILABLE"
		if errors.Is(err, appcenter.ErrLimit) {
			code = "APPCENTER_LIMIT_EXCEEDED"
		}
		reply(w, 503, ErrorResponse{code, "Application view is unavailable", requestID})
		return
	}
	raw, err := json.Marshal(view)
	if err != nil || len(raw) > 4<<20 {
		reply(w, 503, ErrorResponse{"APPCENTER_LIMIT_EXCEEDED", "Application view exceeds response limit", requestID})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Server) serveAppCenterV2Events(w http.ResponseWriter, r *http.Request, ctx context.Context, requestID string, user identity.IdentityContext) {
	if !identity.CanReadAppCenter(user) {
		failure(w, requestID, identity.Denied)
		return
	}
	if s.AppCenterSyncV2 == nil {
		reply(w, 503, ErrorResponse{"APPCENTER_DEPENDENCY_UNAVAILABLE", "AppCenter v2 event stream is unavailable", requestID})
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, ": connected\n\n")
	_ = rc.Flush()

	_, ch, unsub := s.AppCenterSyncV2.Subscribe(user.OrganizationID)
	defer unsub()

	keepalive := time.NewTicker(30 * time.Second)
	defer keepalive.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.Context().Done():
			return
		case <-keepalive.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			_ = rc.Flush()
		case ev, open := <-ch:
			if !open {
				return
			}
			if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Event, ev.Data); err != nil {
				return
			}
			_ = rc.Flush()
		}
	}
}

func (s *Server) serveAppCenterV2Refresh(w http.ResponseWriter, r *http.Request, ctx context.Context, requestID string, user identity.IdentityContext) {
	w.Header().Set("Cache-Control", "no-store")
	if !slices.Contains(user.Roles, "admin") || !slices.Contains(user.Scopes, "app:read") {
		failure(w, requestID, identity.Denied)
		return
	}
	if s.AppCenterSyncV2 == nil {
		reply(w, 503, ErrorResponse{"APPCENTER_DEPENDENCY_UNAVAILABLE", "AppCenter v2 sync hub is unavailable", requestID})
		return
	}
	rev, coalesced := s.AppCenterSyncV2.TriggerManualRefresh(ctx)
	reply(w, http.StatusOK, map[string]any{
		"schemaVersion": appcenter.SchemaVersionV2,
		"requestId":     requestID,
		"revision":      rev,
		"coalesced":     coalesced,
	})
}

func (s *Server) serveAppCenterV2Command(w http.ResponseWriter, r *http.Request, ctx context.Context, requestID string, actor identity.IdentityContext) {
	w.Header().Set("Cache-Control", "no-store")
	if !slices.Contains(actor.Roles, "admin") || !slices.Contains(actor.Scopes, "app:read") || !slices.Contains(actor.Scopes, "app:manage") {
		reply(w, http.StatusForbidden, appcenter.CommandRejectedV2{
			SchemaVersion: appcenter.SchemaVersionV2,
			Status:        "rejected",
			HTTPStatus:    http.StatusForbidden,
			Code:          "PERMISSION_DENIED",
			Message:       "Administrator app:manage scope is required",
		})
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.Body == nil || err != nil || media != "application/json" {
		reply(w, http.StatusBadRequest, appcenter.CommandRejectedV2{
			SchemaVersion: appcenter.SchemaVersionV2,
			Status:        "rejected",
			HTTPStatus:    http.StatusBadRequest,
			Code:          "INVALID_ARGUMENT",
			Message:       "Request must be application/json",
		})
		return
	}
	var req appcenter.CommandRequestV2
	if err := appcenter.Decode(r.Body, "v2/command-request", 64<<10, &req); err != nil {
		reply(w, http.StatusBadRequest, appcenter.CommandRejectedV2{
			SchemaVersion: appcenter.SchemaVersionV2,
			Status:        "rejected",
			HTTPStatus:    http.StatusBadRequest,
			Code:          "INVALID_ARGUMENT",
			Message:       "Command payload failed v2 schema validation",
		})
		return
	}
	if s.Operations == nil {
		reply(w, 503, ErrorResponse{"APPCENTER_DEPENDENCY_UNAVAILABLE", "Operation service unavailable", requestID})
		return
	}
	accepted, rejected := s.Operations.SubmitAppCenterV2(ctx, actor, req, s.AppCenterSyncV2)
	if rejected != nil {
		reply(w, rejected.HTTPStatus, rejected)
		return
	}
	reply(w, http.StatusAccepted, accepted)
}

func (s *Server) repairDatabase(w http.ResponseWriter, r *http.Request, ctx context.Context, user identity.IdentityContext) {
	var input struct {
		AppID string `json:"appId"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	dec.DisallowUnknownFields()
	if dec.Decode(&input) != nil || dec.Decode(&struct{}{}) != io.EOF || input.AppID == "" {
		reply(w, 400, map[string]string{"code": "INVALID_APP"})
		return
	}
	if err := s.Operations.RepairDatabase(ctx, user, input.AppID); err != nil {
		reply(w, 409, map[string]string{"code": "DATABASE_REPAIR_FAILED", "message": operations.DatabaseFailure(err)})
		return
	}
	reply(w, 200, map[string]string{"appId": input.AppID, "status": "verified"})
}

func (s *Server) serveUpgrade(w http.ResponseWriter, r *http.Request, ctx context.Context, id string, u identity.IdentityContext, route string) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || r.Body == nil || r.URL.RawQuery != "" || s.Operations == nil {
		failure(w, id, identity.Invalid)
		return
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	var out any
	if route == "/appcenter/v2/upgrade-preview" {
		var q operations.UpgradeQuery
		if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF {
			failure(w, id, identity.Invalid)
			return
		}
		out, err = s.Operations.PreviewUpgrade(ctx, u, id, q, s.AppCenterSyncV2)
	} else {
		var q struct {
			OperationID string `json:"operationId"`
			Key         string `json:"idempotencyKey"`
		}
		if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF {
			failure(w, id, identity.Invalid)
			return
		}
		out, err = s.Operations.UpgradeStatus(ctx, u, q.Key, q.OperationID)
	}
	if errors.Is(err, identity.Denied) || errors.Is(err, identity.Invalid) {
		failure(w, id, err)
		return
	}
	if err != nil {
		reply(w, 409, ErrorResponse{"UPGRADE_UNAVAILABLE", "Cannot verify upgrade binding or operation", id})
		return
	}
	reply(w, 200, out)
}
