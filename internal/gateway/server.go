package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/google/uuid"

	"github.com/verdantflarehub/verdantflare-station-core/internal/appstate"
	"github.com/verdantflarehub/verdantflare-station-core/internal/catalog"
	"github.com/verdantflarehub/verdantflare-station-core/internal/egress"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/operations"
	"github.com/verdantflarehub/verdantflare-station-core/internal/resources"
	"github.com/verdantflarehub/verdantflare-station-core/internal/telemetry"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
)

const Version = "0.3.95"

var requestIDPattern = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,128}$`)

type ErrorResponse struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id"`
}
type Probe struct {
	Status           string `json:"status"`
	Version          string `json:"version"`
	ContractsMajor   int    `json:"contracts_major"`
	MigrationVersion int    `json:"migration_version"`
	RequestID        string `json:"request_id"`
}
type StationHealth struct {
	StationID  string            `json:"station_id"`
	Version    string            `json:"version"`
	Status     string            `json:"status"`
	Components map[string]string `json:"components"`
	RequestID  string            `json:"request_id"`
}
type Server struct {
	AppStates           *appstate.Service
	AppStateCollector   *appstate.CollectorHandler
	AppCenterSyncV2     *appstate.SyncHubV2
	Identity            *identity.Service
	BusinessIdentity    *identity.BusinessService
	BootstrapToken      string
	Logger              *slog.Logger
	Catalog             *catalog.Service
	Operations          *operations.Service
	Telemetry           *telemetry.Service
	BlenderControl      *BlenderControl
	GPUSchedulerControl *RuntimeControl
	ModelCacheControl   *RuntimeControl
	ModelStore          resources.ModelStore
	Egress              *egress.Service
	AppAccess           *AppAccess
	InstallationAccess  *InstallationAccess
}
type responseWriter struct {
	http.ResponseWriter
	status    int
	appCenter bool
}

func (w *responseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
		w.ResponseWriter.WriteHeader(status)
	}
}
func (w *responseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *responseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *responseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(200)
	}
	return w.ResponseWriter.Write(p)
}
func reply(w http.ResponseWriter, status int, value any) {
	if routeWriter, ok := w.(*responseWriter); ok && routeWriter.appCenter {
		if failure, ok := value.(ErrorResponse); ok {
			value = struct {
				Code      string `json:"code"`
				RequestID string `json:"requestId"`
			}{failure.Code, failure.RequestID}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if value != nil {
		_ = json.NewEncoder(w).Encode(value)
	}
}
func failure(w http.ResponseWriter, requestID string, err error) {
	var fault identity.Fault
	code := "SERVICE_UNAVAILABLE"
	message := "Station database is unavailable"
	status := 503
	if errors.As(err, &fault) {
		code = string(fault)
		switch fault {
		case identity.Invalid:
			status = 400
			message = "Request fields are invalid"
		case identity.Unauthenticated:
			status = 401
			message = "Valid credentials are required"
		case identity.Revoked:
			status = 401
			message = "Session has been revoked"
		case identity.Denied:
			status = 403
			message = "Access is not permitted"
		case identity.Locked:
			status = 423
			message = "Account is temporarily locked"
		case identity.Conflict:
			status = 409
			message = "Station has already been initialized"
		case identity.BusinessNotFound:
			status = 404
			message = "Business identity was not found"
		case identity.Precondition:
			status = 412
			message = "Identity revision has changed"
		case identity.MappingExists:
			status = 409
			message = "Identity mapping already exists"
		case identity.MappingInvalid:
			status = 409
			message = "Identity mapping is no longer valid"
		case identity.ProviderUnavailable:
			status = 503
			message = "Identity provider is unavailable"
		}
	}
	if status == 401 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="station"`)
	}
	reply(w, status, ErrorResponse{code, message, requestID})
}

// Decode uses a bounded body and rejects duplicate keys before unmarshalling.
// All current identity request fields are scalars; nested objects are rejected
// by the typed second pass. Credentials never appear in decode errors or logs.
func decode(w http.ResponseWriter, r *http.Request, target any, allowEmpty bool) error {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil {
		return identity.Invalid
	}
	if len(bytes.TrimSpace(data)) == 0 {
		if allowEmpty {
			return nil
		}
		return identity.Invalid
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return identity.Invalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	t, err := d.Token()
	if err != nil || t != json.Delim('{') {
		return identity.Invalid
	}
	allowed := map[string]bool{}
	fields := reflect.TypeOf(target).Elem()
	for i := 0; i < fields.NumField(); i++ {
		allowed[strings.Split(fields.Field(i).Tag.Get("json"), ",")[0]] = true
	}
	seen := map[string]bool{}
	for d.More() {
		key, e := d.Token()
		if e != nil {
			return identity.Invalid
		}
		name, ok := key.(string)
		if !ok || seen[name] || !allowed[name] {
			return identity.Invalid
		}
		seen[name] = true
		var raw json.RawMessage
		if d.Decode(&raw) != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return identity.Invalid
		}
	}
	if _, err = d.Token(); err != nil {
		return identity.Invalid
	}
	if _, err = d.Token(); !errors.Is(err, io.EOF) {
		return identity.Invalid
	}
	typed := json.NewDecoder(bytes.NewReader(data))
	typed.DisallowUnknownFields()
	if typed.Decode(target) != nil {
		return identity.Invalid
	}
	return nil
}
func bearer(r *http.Request) string {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return parts[1]
}
func (s *Server) ServeHTTP(original http.ResponseWriter, r *http.Request) {
	w := &responseWriter{ResponseWriter: original, appCenter: strings.HasPrefix(r.URL.Path, "/appcenter/v1/") || strings.HasPrefix(r.URL.Path, "/appcenter/v2/")}
	started := time.Now()
	requestID := r.Header.Get("X-Request-ID")
	valid := requestID == "" || requestIDPattern.MatchString(requestID)
	if requestID == "" || !valid {
		id, err := uuid.NewV7()
		if err != nil {
			http.Error(w, "Request failed", 500)
			return
		}
		requestID = id.String()
	}
	w.Header().Set("X-Request-ID", requestID)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	route := "unknown"
	sessionID := ""
	defer func() {
		if recover() != nil {
			reply(w, 500, ErrorResponse{"INTERNAL", "Request failed", requestID})
		}
		s.Logger.Info("http_request", "request_id", requestID, "session_id", sessionID, "task_id", "", "attempt_id", "", "route", route, "status", w.status, "duration_ms", time.Since(started).Milliseconds())
	}()
	if !valid {
		failure(w, requestID, identity.Invalid)
		return
	}
	if r.URL.Path == "/api/v1/proxies" || strings.HasPrefix(r.URL.Path, "/api/v1/proxies/") {
		route = "/api/v1/proxies"
		s.serveEgress(w, r, requestID)
		return
	}
	routes := map[string]string{
		transitionPath:                                     "POST",
		forwardRecoveryPath:                                "POST",
		"/internal/app-states/v1/stream":                   "POST",
		"/app-states/v1":                                   "GET",
		"/appcenter/v1/facts":                              "GET",
		"/appcenter/v1/commands":                           "POST",
		"/appcenter/v1/operations":                         "GET",
		"/appcenter/v2/database-access":                    "GET",
		"/appcenter/v2/database-repair":                    "POST",
		"/appcenter/v2/logs":                               "GET",
		"/appcenter/v2/view":                               "GET",
		"/appcenter/v2/events":                             "GET",
		"/appcenter/v2/refresh":                            "POST",
		"/appcenter/v2/upgrade-preview":                    "POST",
		"/appcenter/v2/upgrade-status":                     "POST",
		"/appcenter/v2/commands":                           "POST",
		"/internal/v1/app-installations/authorize":         "POST",
		"/internal/v1/app-installations/authorize-worker":  "POST",
		"/preinstalled/commands":                           "POST",
		"/internal/v1/app-access":                          "POST",
		"/internal/v1/app-namespace/migrate":               "POST",
		"/internal/v1/resources/snapshot":                  "GET",
		"/internal/v1/resources/workspaces":                "GET",
		"/internal/v1/resources/workspaces/release":        "POST",
		"/internal/v1/resources/models":                    "GET",
		"/internal/v1/resources/gpu-scheduler":             "GET",
		"/internal/v1/resources/gpu-residency/evict":       "POST",
		"/internal/v1/resources/gpu-residency/force-drain": "POST",
		"/internal/v1/blender/create":                      "POST",
		"/internal/v1/blender/start":                       "POST",
		"/internal/v1/blender/stop":                        "POST",
		"/internal/v1/blender/destroy":                     "POST",
		"/internal/v1/blender/reconcile":                   "POST",
		"/internal/v1/blender/access":                      "POST",
		"/internal/v1/blender/options":                     "POST",
		"/app-commands":                                    "POST", "/healthz": "GET", "/readyz": "GET", "/identity/bootstrap": "POST", "/identity/login": "POST", "/identity/refresh": "POST", "/identity/logout": "POST", "/identity/me": "GET", "/identity/scopes": "GET", "/station/health": "GET",
		"/api/v1/resources/gpu": "GET", "/api/v1/resources/node": "GET", "/api/v1/resources/summary": "GET", "/api/v1/resources/workloads": "GET", "/api/v1/resources/workspaces": "GET", "/api/v1/resources/workspaces/release": "POST", "/api/v1/resources/models": "GET",
		"/api/v1/resources/gpu-scheduler": "GET", "/api/v1/resources/gpu-residency/evict": "POST", "/api/v1/resources/gpu-residency/force-drain": "POST"}
	if _, action, ok := localMemberRoute(r.URL.Path); ok {
		routes[r.URL.Path] = "POST"
		if action == "" {
			routes[r.URL.Path] = "GET, POST"
		}
	}
	if r.URL.Path == memberActivationPath {
		routes[r.URL.Path] = "POST"
	}
	evictPrefix, evictSHA, isModelEvict := matchModelEvictPath(r.URL.Path)
	if r.URL.Path == "/identity/business-me" {
		routes[r.URL.Path] = "GET"
	}
	if r.URL.Path == selfMCPCredentialsPath {
		routes[r.URL.Path] = "GET, POST"
	}
	if selfMCPRevokeID(r.URL.Path) != "" || selfMCPProbeID(r.URL.Path) != "" || selfMCPSecretID(r.URL.Path) != "" {
		routes[r.URL.Path] = "POST"
	}
	if selfMCPItemID(r.URL.Path) != "" {
		routes[r.URL.Path] = "DELETE"
	}
	if r.URL.Path == passwordPath {
		routes[r.URL.Path] = "POST"
	}
	if r.URL.Path == stationSettingsPath {
		routes[r.URL.Path] = "GET, PUT"
	}
	if isBusinessIdentityMutation(r.URL.Path) {
		routes[r.URL.Path] = "POST"
	}
	if _, ok := matchAppSnapshotPath(r.URL.Path); ok {
		routes[r.URL.Path] = "GET"
	}
	if r.URL.Path == mappingsPath {
		routes[r.URL.Path] = "GET, POST"
	}
	if isModelEvict {
		routes[r.URL.Path] = "POST"
	}
	for _, prefix := range []string{"/internal/v1", "/api/v1"} {
		if method, ok := gpuLeaseRoutes(prefix)[r.URL.Path]; ok {
			routes[r.URL.Path] = method
		}
	}
	if strings.HasPrefix(r.URL.Path, "/app-operations/") || r.URL.Path == "/catalog/apps" || strings.HasPrefix(r.URL.Path, "/catalog/apps/") {
		routes[r.URL.Path] = "GET"
	}
	if r.URL.Path == "/app-installations" || strings.HasPrefix(r.URL.Path, "/app-installations/") {
		routes[r.URL.Path] = "GET"
	}
	if strings.HasPrefix(r.URL.Path, "/app-states/v1/installations/") {
		routes[r.URL.Path] = "GET"
	}
	if strings.HasPrefix(r.URL.Path, "/preinstalled/apps/") || strings.HasPrefix(r.URL.Path, "/preinstalled/releases/") {
		routes[r.URL.Path] = "GET"
	}
	if strings.HasPrefix(r.URL.Path, forwardRecoveryPath+"/") {
		routes[r.URL.Path] = "GET"
	}
	if strings.HasPrefix(r.URL.Path, transitionPath+"/") {
		routes[r.URL.Path] = "GET"
	}
	method, ok := routes[r.URL.Path]
	if !ok {
		reply(w, 404, ErrorResponse{"NOT_FOUND", "Endpoint not found", requestID})
		return
	}
	route = r.URL.Path
	if !slices.Contains(strings.Split(method, ", "), r.Method) {
		w.Header().Set("Allow", method)
		reply(w, 405, ErrorResponse{"INVALID_ARGUMENT", "Method not allowed", requestID})
		return
	}
	if route == "/internal/app-states/v1/stream" {
		s.AppStateCollector.ServeHTTP(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if _, _, ok := localMemberRoute(route); ok || route == memberActivationPath {
		s.localMembers(w, r.WithContext(ctx), requestID)
		return
	}
	if isSelfMCPRoute(route) {
		s.selfMCPCredentials(w, r.WithContext(ctx), requestID)
		return
	}
	if route == passwordPath {
		s.accountPassword(w, r.WithContext(ctx), requestID)
		return
	}
	if route == stationSettingsPath {
		s.stationSettings(w, r.WithContext(ctx), requestID)
		return
	}
	if isModelEvict && evictPrefix == "/internal/v1/resources/models/" {
		s.internalResourcesEvictModel(w, r, requestID, evictSHA)
		return
	}
	if action, ok := gpuLeaseAction(route, "/internal/v1"); ok {
		s.internalResourcesGPULeases(w, r, ctx, requestID, action)
		return
	}
	switch route {
	case "/internal/v1/app-installations/authorize", "/internal/v1/app-installations/authorize-worker":
		s.installationAccess(w, r.WithContext(ctx), requestID)
		return
	case "/internal/v1/app-access":
		s.appAccess(w, r, requestID)
		return
	case "/internal/v1/app-namespace/migrate":
		s.migrateAppNamespace(w, r.WithContext(ctx), requestID)
		return
	case "/internal/v1/resources/snapshot":
		s.resourcesSnapshot(w, r, requestID)
		return
	case "/internal/v1/resources/workspaces":
		s.internalResourcesWorkspaces(w, r, ctx, requestID)
		return
	case "/internal/v1/resources/workspaces/release":
		s.internalResourcesReleaseWorkspace(w, r, requestID)
		return
	case "/internal/v1/resources/models":
		s.internalResourcesModels(w, r, ctx, requestID)
		return
	case "/internal/v1/resources/gpu-scheduler":
		s.internalResourcesGPUScheduler(w, r, ctx, requestID)
		return
	case "/internal/v1/resources/gpu-residency/evict":
		s.internalResourcesEvictGPUResidency(w, r, requestID)
		return
	case "/internal/v1/resources/gpu-residency/force-drain":
		s.internalResourcesForceDrainGPUResidency(w, r, requestID)
		return
	case "/internal/v1/blender/options":
		s.blenderOptions(w, r, requestID)
		return
	case "/internal/v1/blender/create":
		s.blenderCreate(w, r, requestID)
		return
	case "/internal/v1/blender/start":
		s.blenderStart(w, r, requestID)
		return
	case "/internal/v1/blender/stop":
		s.blenderStop(w, r, requestID)
		return
	case "/internal/v1/blender/destroy":
		s.blenderDestroy(w, r, requestID)
		return
	case "/internal/v1/blender/reconcile", "/internal/v1/blender/access":
		s.blenderAccess(w, r, requestID)
		return
	case "/healthz":
		reply(w, 200, Probe{"Alive", Version, migrations.ContractsMajor, migrations.Version, requestID})
		return
	case "/readyz":
		readyCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if migrations.CheckServing(readyCtx, s.Identity.Pool, s.Identity.StationID) != nil {
			reply(w, 503, Probe{"NotReady", Version, migrations.ContractsMajor, migrations.Version, requestID})
			return
		}
		reply(w, 200, Probe{"Ready", Version, migrations.ContractsMajor, migrations.Version, requestID})
		return
	case "/app-commands":
		user, e := s.Identity.Me(ctx, requestID, bearer(r))
		if e != nil {
			failure(w, requestID, e)
			return
		}
		var command operations.Command
		if e = decode(w, r, &command, false); e != nil {
			failure(w, requestID, e)
			return
		}
		if s.Operations == nil {
			reply(w, 503, ErrorResponse{"SERVICE_UNAVAILABLE", "Application operations are not configured", requestID})
			return
		}
		op, e := s.Operations.Submit(ctx, user, command)
		if e != nil {
			failure(w, requestID, e)
			return
		}
		reply(w, 202, op)
		return
	case "/identity/bootstrap":
		expected := sha256.Sum256([]byte(s.BootstrapToken))
		actual := sha256.Sum256([]byte(r.Header.Get("X-Bootstrap-Token")))
		if s.BootstrapToken == "" || subtle.ConstantTimeCompare(expected[:], actual[:]) != 1 {
			failure(w, requestID, identity.Denied)
			return
		}
		var input identity.BootstrapRequest
		if err := decode(w, r, &input, false); err != nil {
			failure(w, requestID, err)
			return
		}
		session, err := s.Identity.Bootstrap(ctx, requestID, input)
		if err != nil {
			failure(w, requestID, err)
			return
		}
		sessionID = session.SessionID
		reply(w, 201, session)
		return
	case "/identity/login":
		var input identity.LoginRequest
		if err := decode(w, r, &input, false); err != nil {
			failure(w, requestID, err)
			return
		}
		session, err := s.Identity.Login(ctx, requestID, input)
		if err != nil {
			failure(w, requestID, err)
			return
		}
		sessionID = session.SessionID
		reply(w, 201, session)
		return
	case "/identity/refresh":
		if err := decode(w, r, &struct{}{}, true); err != nil {
			failure(w, requestID, err)
			return
		}
		session, err := s.Identity.Refresh(ctx, requestID, bearer(r))
		if err != nil {
			failure(w, requestID, err)
			return
		}
		sessionID = session.SessionID
		reply(w, 200, session)
		return
	case "/identity/logout":
		if err := decode(w, r, &struct{}{}, true); err != nil {
			failure(w, requestID, err)
			return
		}
		if err := s.Identity.Logout(ctx, requestID, bearer(r)); err != nil {
			failure(w, requestID, err)
			return
		}
		w.WriteHeader(204)
		return
	}
	var user identity.IdentityContext
	var err error
	if route == "/appcenter/v2/database-repair" {
		// Same native or MCP identity as the existing business APIs. The installation
		// lookup below is scoped to the authenticated organization and this station.
		user, err = s.Identity.BusinessMe(ctx, requestID, bearer(r))
	} else if isAppCenterReadRoute(route) {
		// Read-only AppCenter routes admit same-organization native members;
		// lifecycle commands keep the administrator-only Me contract below.
		user, err = s.Identity.AppReader(ctx, requestID, bearer(r))
	} else {
		user, err = s.Identity.Me(ctx, requestID, bearer(r))
	}
	if err != nil {
		failure(w, requestID, err)
		return
	}
	sessionID = user.SessionID
	if route == mappingsPath && r.Method == "GET" {
		s.businessIdentityList(w, r, requestID, user)
		return
	}
	if isBusinessIdentityMutation(route) {
		s.businessIdentityMutation(w, r, requestID, user)
		return
	}
	if appID, ok := matchAppSnapshotPath(route); ok {
		s.serveAppSnapshot(w, r, ctx, requestID, user, appID)
		return
	}
	if route == "/appcenter/v1/facts" {
		s.serveAppCenter(w, r, ctx, requestID, user)
		return
	}
	if route == "/appcenter/v1/commands" {
		s.serveAppCenterCommand(w, r, ctx, requestID, user)
		return
	}
	if route == "/appcenter/v1/operations" {
		s.serveAppCenterOperations(w, r, ctx, requestID, user)
		return
	}
	if route == "/appcenter/v2/database-access" || route == "/appcenter/v2/database-repair" {
		w.Header().Set("Cache-Control", "no-store")
		if s.Operations == nil || (r.Method == http.MethodGet && !identity.CanReadAppCenter(user)) {
			failure(w, requestID, identity.Denied)
			return
		}
		if r.Method == http.MethodGet {
			rows, err := s.Operations.DatabaseAccessList(ctx, user)
			if err != nil {
				reply(w, 503, map[string]string{"code": "DATABASE_ACCESS_UNAVAILABLE"})
				return
			}
			reply(w, 200, rows)
			return
		}
		s.repairDatabase(w, r, ctx, user)
		return
	}
	if route == "/appcenter/v2/logs" {
		s.serveUpdateLog(w, r, ctx, requestID, user)
		return
	}
	if route == "/appcenter/v2/view" {
		s.serveAppCenterV2View(w, r, ctx, requestID, user)
		return
	}
	if route == "/appcenter/v2/events" {
		// SSE is long-lived: authenticate under the 10s request budget, then
		// stream on the client connection context so the budget never cuts it.
		s.serveAppCenterV2Events(w, r, appCenterHandlerContext(route, r, ctx), requestID, user)
		return
	}
	if route == "/appcenter/v2/refresh" {
		s.serveAppCenterV2Refresh(w, r, ctx, requestID, user)
		return
	}
	if route == "/appcenter/v2/upgrade-preview" || route == "/appcenter/v2/upgrade-status" {
		s.serveUpgrade(w, r, ctx, requestID, user, route)
		return
	}
	if route == "/appcenter/v2/commands" {
		s.serveAppCenterV2Command(w, r, ctx, requestID, user)
		return
	}
	if strings.HasPrefix(route, "/preinstalled/") {
		s.servePreinstalled(w, r, ctx, requestID, user)
		return
	}
	if route == "/app-states/v1" || strings.HasPrefix(route, "/app-states/v1/installations/") {
		s.serveAppStates(w, r, ctx, requestID, user)
		return
	}
	if route == forwardRecoveryPath || strings.HasPrefix(route, forwardRecoveryPath+"/") {
		s.serveForwardRecovery(w, r, ctx, requestID, user)
		return
	}
	if route == transitionPath || strings.HasPrefix(route, transitionPath+"/") {
		s.serveTransitions(w, r, ctx, requestID, user)
		return
	}
	if route == "/app-installations" || strings.HasPrefix(route, "/app-installations/") {
		s.serveInstallations(w, r, ctx, requestID, user)
		return
	}
	if strings.HasPrefix(route, "/app-operations/") {
		if s.Operations == nil {
			reply(w, 503, ErrorResponse{"SERVICE_UNAVAILABLE", "Application operations are not configured", requestID})
			return
		}
		op, e := s.Operations.Get(ctx, user, strings.TrimPrefix(route, "/app-operations/"))
		if errors.Is(e, pgx.ErrNoRows) {
			reply(w, 404, ErrorResponse{"NOT_FOUND", "Operation not found", requestID})
			return
		}
		if e != nil {
			failure(w, requestID, e)
			return
		}
		reply(w, 200, op)
		return
	}
	if route == "/api/v1/resources/workspaces" {
		s.resourcesWorkspaces(w, r, ctx, requestID, user)
		return
	}
	if route == "/api/v1/resources/workspaces/release" {
		s.resourcesReleaseWorkspace(w, r, requestID, user)
		return
	}
	if route == "/api/v1/resources/models" {
		s.resourcesModels(w, r, ctx, requestID, user)
		return
	}
	if route == "/api/v1/resources/gpu-scheduler" {
		s.resourcesGPUScheduler(w, r, ctx, requestID, user)
		return
	}
	if route == "/api/v1/resources/gpu-residency/evict" {
		s.resourcesEvictGPUResidency(w, r, requestID, user)
		return
	}
	if route == "/api/v1/resources/gpu-residency/force-drain" {
		s.resourcesForceDrainGPUResidency(w, r, requestID, user)
		return
	}
	if action, ok := gpuLeaseAction(route, "/api/v1"); ok {
		s.resourcesGPULeases(w, r, ctx, requestID, action, user)
		return
	}
	if isModelEvict && evictPrefix == "/api/v1/resources/models/" {
		s.resourcesEvictModel(w, r, requestID, evictSHA, user)
		return
	}
	if strings.HasPrefix(route, "/api/v1/resources/") {
		if s.Telemetry == nil {
			reply(w, 503, ErrorResponse{"SERVICE_UNAVAILABLE", "Telemetry service is not configured", requestID})
			return
		}
		switch route {
		case "/api/v1/resources/gpu":
			gpus, e := s.Telemetry.GetGPUs(ctx)
			if e != nil {
				reply(w, 502, ErrorResponse{"BAD_GATEWAY", fmt.Sprintf("Failed to query GPU telemetry: %v", e), requestID})
				return
			}
			reply(w, 200, map[string]any{"gpus": gpus, "request_id": requestID})
			return
		case "/api/v1/resources/node":
			node, e := s.Telemetry.GetNode(ctx)
			if e != nil {
				reply(w, 502, ErrorResponse{"BAD_GATEWAY", fmt.Sprintf("Failed to query node telemetry: %v", e), requestID})
				return
			}
			reply(w, 200, map[string]any{"node": node, "request_id": requestID})
			return
		case "/api/v1/resources/summary":
			summary, e := s.Telemetry.GetSummary(ctx)
			if e != nil {
				reply(w, 502, ErrorResponse{"BAD_GATEWAY", fmt.Sprintf("Failed to query resource summary: %v", e), requestID})
				return
			}
			reply(w, 200, map[string]any{"summary": summary, "request_id": requestID})
			return
		case "/api/v1/resources/workloads":
			workloads, e := s.Telemetry.GetWorkloads(ctx)
			if e != nil {
				reply(w, 502, ErrorResponse{"BAD_GATEWAY", fmt.Sprintf("Failed to query workloads telemetry: %v", e), requestID})
				return
			}
			reply(w, 200, struct {
				*telemetry.WorkloadsResponse
				RequestID string `json:"request_id"`
			}{workloads, requestID})
			return
		}
	}
	if route == "/catalog/apps" || strings.HasPrefix(route, "/catalog/apps/") {
		s.serveCatalog(w, r, ctx, requestID, user)
		return
	}
	if route == "/station/health" {
		core := "Ready"
		status := "Degraded"
		if migrations.CheckServing(ctx, s.Identity.Pool, s.Identity.StationID) != nil {
			core = "NotReady"
			status = "Unavailable"
		}
		reply(w, 200, StationHealth{s.Identity.StationID, Version, status, map[string]string{"core": core, "mcp": "NotReady", "runtime": "NotReady", "artifact": "NotReady"}, requestID})
		return
	}
	reply(w, 200, user)
}

// isAppCenterReadRoute lists the read-only AppCenter routes that native members
// may call. Command, refresh and legacy management routes are intentionally absent.
func isAppCenterReadRoute(route string) bool {
	return route == "/appcenter/v2/logs" || route == "/appcenter/v2/database-access" || route == "/appcenter/v1/facts" || route == "/appcenter/v2/view" || route == "/appcenter/v2/events"
}

// appCenterHandlerContext exempts the long-lived v2 SSE stream from the 10s
// request budget; it still ends with the client connection. Other routes keep ctx.
func appCenterHandlerContext(route string, r *http.Request, ctx context.Context) context.Context {
	if route == "/appcenter/v2/events" {
		return r.Context()
	}
	return ctx
}
