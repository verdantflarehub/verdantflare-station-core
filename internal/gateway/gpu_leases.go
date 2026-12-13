package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
)

// GPU lease management (resources dashboard "租约管理"). Exclusive card holds and the
// administrator actions on running task leases are owned by Station Runtime; this file
// only authorises and forwards. Reads need organisation membership, writes need the
// manager role; the actor is always the authenticated user, never a body field.

const gpuLeasesRoute = "/resources/gpu-leases"

var gpuLeaseActions = map[string]bool{
	"detail": false, "suggest": false, // read actions (member)
	"create": true, "patch": true, "release": true, "force-clear": true, // manager
	"lease-patch": true, "lease-terminate": true,
}

func gpuLeaseRoutes(prefix string) map[string]string {
	out := map[string]string{prefix + gpuLeasesRoute: "GET"}
	for action := range gpuLeaseActions {
		out[prefix+gpuLeasesRoute+"/"+action] = "POST"
	}
	return out
}

// gpuLeaseAction splits a request path into the action ("" for the list route).
func gpuLeaseAction(path, prefix string) (string, bool) {
	base := prefix + gpuLeasesRoute
	if path == base {
		return "", true
	}
	if !strings.HasPrefix(path, base+"/") {
		return "", false
	}
	action := strings.TrimPrefix(path, base+"/")
	if _, ok := gpuLeaseActions[action]; !ok {
		return "", false
	}
	return action, true
}

type gpuLeaseInput struct {
	HoldID             string     `json:"hold_id,omitempty"`
	LeaseID            string     `json:"lease_id,omitempty"`
	HolderAppID        string     `json:"holder_app_id,omitempty"`
	IdempotencyKey     string     `json:"idempotency_key,omitempty"`
	StartAt            *time.Time `json:"start_at,omitempty"`
	DeadlineAt         *time.Time `json:"deadline_at,omitempty"`
	ClearDeadline      bool       `json:"clear_deadline,omitempty"`
	BudgetMiB          *int64     `json:"budget_mib,omitempty"`
	Purpose            string     `json:"purpose,omitempty"`
	ConfigKey          string     `json:"config_key,omitempty"`
	PreferredGPUUUID   *string    `json:"preferred_gpu_uuid,omitempty"`
	Version            int64      `json:"version,omitempty"`
	AdminDeadlineAt    *time.Time `json:"admin_deadline_at,omitempty"`
	ClearAdminDeadline bool       `json:"clear_admin_deadline,omitempty"`
	Reason             string     `json:"reason,omitempty"`
}

func validUUID(v string) bool {
	_, err := uuid.Parse(v)
	return err == nil && len(v) == 36
}

func (s *Server) internalResourcesGPULeases(w http.ResponseWriter, r *http.Request, ctx context.Context, requestID, action string) {
	user, org, ok := s.delegatedApp(w, r, requestID, "resources")
	if !ok {
		return
	}
	s.serveGPULeases(w, r, ctx, requestID, action, user, org, s.AppAccess.withMember, s.AppAccess.manager)
}

func (s *Server) resourcesGPULeases(w http.ResponseWriter, r *http.Request, ctx context.Context, requestID, action string, user identity.IdentityContext) {
	s.serveGPULeases(w, r, ctx, requestID, action, user.UserID, user.OrganizationID, s.Identity.WithMember, s.Identity.WithManager)
}

func (s *Server) serveGPULeases(
	w http.ResponseWriter,
	r *http.Request,
	ctx context.Context,
	requestID, action, userID, orgID string,
	withMember func(context.Context, string, string, func(context.Context) error) error,
	withManager func(context.Context, string, string, func(context.Context) error) error,
) {
	if r.URL.RawQuery != "" || r.URL.RawPath != "" || r.URL.ForceQuery || r.Header.Get("Content-Encoding") != "" {
		failure(w, requestID, identity.Invalid)
		return
	}
	control := s.GPUSchedulerControl
	if control == nil {
		reply(w, 503, ErrorResponse{"SERVICE_UNAVAILABLE", "GPU scheduler runtime is not configured", requestID})
		return
	}
	qCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := withMember(qCtx, userID, orgID, func(context.Context) error { return nil }); err != nil {
		failure(w, requestID, err)
		return
	}
	canManage := withManager != nil && withManager(qCtx, userID, orgID, func(context.Context) error { return nil }) == nil
	if gpuLeaseActions[action] && !canManage {
		failure(w, requestID, identity.Denied)
		return
	}

	var in gpuLeaseInput
	if action != "" {
		if err := decode(w, r, &in, false); err != nil {
			failure(w, requestID, err)
			return
		}
	}
	method, path, body, ok := gpuLeaseRuntimeCall(action, in, userID)
	if !ok {
		failure(w, requestID, identity.Invalid)
		return
	}
	var reader io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(qCtx, method, control.Endpoint+path, reader)
	if err != nil {
		failure(w, requestID, err)
		return
	}
	req.Header.Set("Authorization", "Bearer "+control.RuntimeToken)
	req.Header.Set("X-Request-ID", requestID)
	if reader != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := control.Client.Do(req)
	if err != nil {
		reply(w, 502, ErrorResponse{"BAD_GATEWAY", "Failed to reach GPU lease management on Runtime", requestID})
		return
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 || resp.Header.Get("Content-Encoding") != "" || !json.Valid(raw) {
		reply(w, 502, ErrorResponse{"BAD_GATEWAY", "Invalid GPU lease management response from Runtime", requestID})
		return
	}
	switch resp.StatusCode {
	case 200:
		out := map[string]any{"result": json.RawMessage(raw), "viewer_can_manage": canManage, "request_id": requestID}
		if ids := gpuLeaseRequesters(raw); len(ids) > 0 && s.Identity != nil {
			// Display names are best effort: a lookup failure must not hide the leases.
			if names, nerr := s.Identity.OrgUsernames(qCtx, orgID, ids); nerr == nil && len(names) > 0 {
				out["user_names"] = names
			}
		}
		reply(w, 200, out)
	case 400, 403, 404, 409:
		var e struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		code := e.Error.Code
		if code == "" {
			code = "RUNTIME_REJECTED"
		}
		reply(w, resp.StatusCode, ErrorResponse{code, "GPU lease management rejected the request", requestID})
	default:
		reply(w, 502, ErrorResponse{"BAD_GATEWAY", "Unexpected GPU lease management status from Runtime", requestID})
	}
}

// gpuLeaseRuntimeCall maps a gateway action onto the Runtime route and body.
func gpuLeaseRuntimeCall(action string, in gpuLeaseInput, actor string) (method, path string, body any, ok bool) {
	const holds = "/internal/v1/gpu-scheduler/holds"
	const leases = "/internal/v1/gpu-scheduler/leases/"
	holdOK := validUUID(in.HoldID)
	leaseOK := validUUID(in.LeaseID)
	switch action {
	case "":
		return http.MethodGet, holds, nil, true
	case "detail":
		return http.MethodGet, holds + "/" + in.HoldID, nil, holdOK
	case "suggest":
		app := strings.TrimSpace(in.HolderAppID)
		if app == "" || len(app) > 128 || len(in.ConfigKey) > 256 {
			return "", "", nil, false
		}
		q := url.Values{"holder_app_id": {app}, "config_key": {in.ConfigKey}}
		return http.MethodGet, holds + "/suggest?" + q.Encode(), nil, true
	case "create":
		app := strings.TrimSpace(in.HolderAppID)
		if app == "" || len(app) > 128 || in.IdempotencyKey == "" || len(in.IdempotencyKey) > 256 {
			return "", "", nil, false
		}
		budget := int64(0)
		if in.BudgetMiB != nil {
			budget = *in.BudgetMiB
		}
		preferred := ""
		if in.PreferredGPUUUID != nil {
			preferred = *in.PreferredGPUUUID
		}
		return http.MethodPost, holds, map[string]any{
			"holder_app_id": app, "idempotency_key": in.IdempotencyKey, "start_at": in.StartAt, "deadline_at": in.DeadlineAt,
			"budget_mib": budget, "purpose": in.Purpose, "config_key": in.ConfigKey, "preferred_gpu_uuid": preferred, "actor_user_id": actor,
		}, true
	case "patch":
		return http.MethodPatch, holds + "/" + in.HoldID, map[string]any{
			"version": in.Version, "budget_mib": in.BudgetMiB, "deadline_at": in.DeadlineAt, "clear_deadline": in.ClearDeadline,
			"preferred_gpu_uuid": in.PreferredGPUUUID, "actor_user_id": actor,
		}, holdOK && in.Version > 0
	case "release", "force-clear":
		return http.MethodPost, holds + "/" + in.HoldID + "/" + action, map[string]any{"actor_user_id": actor, "reason": in.Reason}, holdOK
	case "lease-patch":
		return http.MethodPatch, leases + in.LeaseID, map[string]any{
			"budget_mib": in.BudgetMiB, "admin_deadline_at": in.AdminDeadlineAt, "clear_admin_deadline": in.ClearAdminDeadline, "actor_user_id": actor,
		}, leaseOK
	case "lease-terminate":
		return http.MethodPost, leases + in.LeaseID + "/terminate", map[string]any{"actor_user_id": actor, "reason": in.Reason}, leaseOK
	}
	return "", "", nil, false
}

// gpuLeaseRequesters collects the distinct requested_by user IDs in a Runtime reply.
func gpuLeaseRequesters(raw []byte) []string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	var walk func(any)
	walk = func(n any) {
		switch t := n.(type) {
		case map[string]any:
			for k, c := range t {
				if id, ok := c.(string); ok && k == "requested_by" && validUUID(id) && !seen[id] {
					seen[id] = true
					out = append(out, id)
				}
				walk(c)
			}
		case []any:
			for _, c := range t {
				walk(c)
			}
		}
	}
	walk(v)
	return out
}
