package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/getsentry/sentry-go"

	"github.com/comma-compliance/arc-relay/internal/config"
	"github.com/comma-compliance/arc-relay/internal/llm"
	"github.com/comma-compliance/arc-relay/internal/mcp"
	"github.com/comma-compliance/arc-relay/internal/middleware"
	"github.com/comma-compliance/arc-relay/internal/oauth"
	"github.com/comma-compliance/arc-relay/internal/optimizer"
	"github.com/comma-compliance/arc-relay/internal/proxy"
	"github.com/comma-compliance/arc-relay/internal/safego"
	"github.com/comma-compliance/arc-relay/internal/store"
	"github.com/comma-compliance/arc-relay/internal/web"
)

// Server is the main HTTP server for Arc Relay.
type Server struct {
	cfg             *config.Config
	servers         *store.ServerStore
	users           *store.UserStore
	proxy           *proxy.Manager
	oauthMgr        *oauth.Manager
	accessStore     *store.AccessStore
	profileStore    *store.ProfileStore
	requestLogs     *store.RequestLogStore
	sessionStore    *store.SessionStore
	middlewareStore *store.MiddlewareStore
	mwRegistry      *middleware.Registry
	healthMon       *proxy.HealthMonitor
	inviteStore     *store.InviteStore
	oauthTokenStore *store.OAuthTokenStore
	optimizeStore   *store.OptimizeStore
	llmClient       *llm.Client
	optimizeRunner  *optimizer.Runner
	optimizer       *middleware.Optimizer
	mux             *http.ServeMux
}

// New creates a new HTTP server.
func New(cfg *config.Config, servers *store.ServerStore, users *store.UserStore, proxyMgr *proxy.Manager, oauthMgr *oauth.Manager, accessStore *store.AccessStore, profileStore *store.ProfileStore, requestLogs *store.RequestLogStore, sessionStore *store.SessionStore, middlewareStore *store.MiddlewareStore, mwRegistry *middleware.Registry, healthMon *proxy.HealthMonitor, inviteStore *store.InviteStore, oauthTokenStore *store.OAuthTokenStore, optimizeStore *store.OptimizeStore, llmClient *llm.Client, optimizeRunner *optimizer.Runner) *Server {
	s := &Server{
		cfg:             cfg,
		servers:         servers,
		users:           users,
		proxy:           proxyMgr,
		oauthMgr:        oauthMgr,
		accessStore:     accessStore,
		profileStore:    profileStore,
		requestLogs:     requestLogs,
		sessionStore:    sessionStore,
		middlewareStore: middlewareStore,
		mwRegistry:      mwRegistry,
		healthMon:       healthMon,
		inviteStore:     inviteStore,
		oauthTokenStore: oauthTokenStore,
		optimizeStore:   optimizeStore,
		llmClient:       llmClient,
		optimizeRunner:  optimizeRunner,
		optimizer:       middleware.NewOptimizer(optimizeStore, servers),
		mux:             http.NewServeMux(),
	}
	s.routes()
	return s
}

func (s *Server) routes() {
	baseURL := s.cfg.PublicBaseURL()

	// MCP proxy endpoints (API key + OAuth token auth + rate limiting)
	limiter := NewRateLimiter(100, 200) // 100 req/sec sustained, 200 burst
	s.mux.Handle("/mcp/", MCPAuth(s.users, s.oauthTokenStore, baseURL)(limiter.Middleware(http.HandlerFunc(s.handleMCPProxy))))

	// REST API for server management (API key auth only - no OAuth tokens)
	apiAuth := APIKeyAuth(s.users, baseURL)
	s.mux.Handle("/api/servers", apiAuth(http.HandlerFunc(s.handleServers)))
	s.mux.Handle("/api/servers/", apiAuth(http.HandlerFunc(s.handleServerByID)))

	// Health check
	s.mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})

	// Web UI
	webHandlers := web.NewHandlers(s.cfg, s.servers, s.users, s.proxy, s.oauthMgr, s.accessStore, s.profileStore, s.requestLogs, s.sessionStore, s.middlewareStore, s.mwRegistry, s.healthMon, s.inviteStore, s.oauthTokenStore, s.optimizeStore, s.llmClient, s.optimizeRunner)
	webHandlers.StartSessionCleanup(15 * time.Minute)
	webHandlers.RegisterRoutes(s.mux)
}

// responseWriter wraps http.ResponseWriter to capture the status code and bytes written.
type responseWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
	bytes       int
}

func (rw *responseWriter) WriteHeader(code int) {
	if !rw.wroteHeader {
		rw.status = code
		rw.wroteHeader = true
	}
	rw.ResponseWriter.WriteHeader(code)
}

func (rw *responseWriter) Write(b []byte) (int, error) {
	if !rw.wroteHeader {
		rw.status = http.StatusOK
		rw.wroteHeader = true
	}
	n, err := rw.ResponseWriter.Write(b)
	rw.bytes += n
	return n, err
}

// Unwrap exposes the underlying ResponseWriter for http.ResponseController.
func (rw *responseWriter) Unwrap() http.ResponseWriter {
	return rw.ResponseWriter
}

// Flush implements http.Flusher so SSE streaming works through the wrapper.
func (rw *responseWriter) Flush() {
	if f, ok := rw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	hub := sentry.GetHubFromContext(r.Context())
	if hub == nil {
		hub = sentry.CurrentHub().Clone()
	}
	hub.Scope().SetRequest(r)

	rw := &responseWriter{ResponseWriter: w, status: http.StatusOK}

	defer func() {
		if rv := recover(); rv != nil {
			rw.status = http.StatusInternalServerError
			hub.RecoverWithContext(r.Context(), rv)
			sentry.Flush(2 * time.Second)
			slog.Error("panic recovered", "method", r.Method, "path", r.URL.Path, "panic", rv)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		}

		// Log access for every request, including panics.
		level := slog.LevelInfo
		if r.URL.Path == "/health" {
			level = slog.LevelDebug
		}
		slog.Log(r.Context(), level, "http request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rw.status,
			"duration_ms", time.Since(start).Milliseconds(),
			"bytes", rw.bytes,
			"remote", r.RemoteAddr,
		)
	}()

	rw.Header().Set("X-Content-Type-Options", "nosniff")
	rw.Header().Set("X-Frame-Options", "DENY")
	rw.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
	rw.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'")
	s.mux.ServeHTTP(rw, r)
}

func (s *Server) ListenAndServe() error {
	addr := s.cfg.Addr()
	slog.Info("arc relay listening", "addr", addr)
	srv := &http.Server{
		Addr:              addr,
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
	}
	return srv.ListenAndServe()
}

// methodShouldLog returns true for methods that represent meaningful user actions.
func methodShouldLog(method string) bool {
	switch method {
	case "initialize", "ping", "tools/list", "resources/list", "prompts/list",
		"notifications/initialized":
		return false
	}
	return true
}

// endpointFields names the parameter that says which endpoint a method acts on.
var endpointFields = map[string]struct{ endpointType, field string }{
	"tools/call":            {"tool", "name"},
	"resources/read":        {"resource", "uri"},
	"resources/subscribe":   {"resource", "uri"},
	"resources/unsubscribe": {"resource", "uri"},
	"prompts/get":           {"prompt", "name"},
}

// extractEndpointName extracts the endpoint type and name from a JSON-RPC method+params.
// The name is empty if the params do not name exactly one endpoint. The params
// are forwarded as they came, so a name that JSON readers could understand
// differently must not be used for a decision.
func extractEndpointName(method string, params json.RawMessage) (endpointType, endpointName string) {
	endpoint, ok := endpointFields[method]
	if !ok {
		return "", ""
	}
	name, err := uniqueStringField(params, endpoint.field)
	if err != nil {
		return endpoint.endpointType, ""
	}
	return endpoint.endpointType, name
}

// templateTarget stands for the resource templates of a server. A profile that
// grants no resource of the server does not see them.
const templateTarget = "resource template"

// permissionTarget returns the endpoint whose permission a message needs. It is
// the endpoint the message acts on, or the prompt a completion asks values for.
// An empty type means that no permission is needed. Completions for resource
// templates have a type of their own, because permissions and tiers name single
// resources and nobody could be granted a template.
func permissionTarget(method string, params json.RawMessage) (endpointType, endpointName string) {
	if method != "completion/complete" {
		return extractEndpointName(method, params)
	}
	ref, err := uniqueField(params, "ref")
	if err != nil {
		return "completion", ""
	}
	refType, err := uniqueStringField(ref, "type")
	if err != nil {
		return "completion", ""
	}
	switch refType {
	case "ref/prompt":
		name, err := uniqueStringField(ref, "name")
		if err != nil {
			return "prompt", ""
		}
		return "prompt", name
	case "ref/resource":
		return templateTarget, ""
	default:
		return "completion", ""
	}
}

// uniqueStringField reads one text field of a JSON object.
func uniqueStringField(raw json.RawMessage, field string) (string, error) {
	item, err := uniqueField(raw, field)
	if err != nil {
		return "", err
	}
	var value *string
	if err := json.Unmarshal(item, &value); err != nil {
		return "", err
	}
	if value == nil {
		return "", fmt.Errorf("field %q is null", field)
	}
	return *value, nil
}

// uniqueField reads one field of a JSON object. Unlike json.Unmarshal it does
// not accept the field twice or in another spelling such as "Name".
func uniqueField(raw json.RawMessage, field string) (json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if start, err := decoder.Token(); err != nil || start != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	var value json.RawMessage
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		var item json.RawMessage
		if err := decoder.Decode(&item); err != nil {
			return nil, err
		}
		key, _ := token.(string)
		if !strings.EqualFold(key, field) {
			continue
		}
		if key != field || value != nil {
			return nil, fmt.Errorf("field %q is not unique", field)
		}
		value = item
	}
	if value == nil {
		return nil, fmt.Errorf("field %q is missing", field)
	}
	return value, nil
}

// handleMCPProxy is the core proxy handler. Routes /mcp/{server-name} to the right backend.
// Implements Streamable HTTP transport: handles both requests (with id) and notifications (without id).
// Every message is authorized and run through the middleware pipeline before it
// is forwarded; methodShouldLog decides which allowed ones are logged.
func (s *Server) handleMCPProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed, use POST"}`, http.StatusMethodNotAllowed)
		return
	}

	path := strings.TrimPrefix(r.URL.Path, "/mcp/")
	serverName := strings.Split(path, "/")[0]
	if serverName == "" {
		http.Error(w, `{"error":"missing server name in path"}`, http.StatusBadRequest)
		return
	}

	srv, err := s.servers.GetByName(serverName)
	if err != nil {
		slog.Error("error looking up server", "server", serverName, "err", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}
	if srv == nil {
		http.Error(w, fmt.Sprintf(`{"error":"server %q not found"}`, serverName), http.StatusNotFound)
		return
	}

	user := UserFromContext(r.Context())

	// Server-level access, checked before the body is read: reading it (a
	// 100 Continue) or parsing it (a 400) would tell an inaccessible server
	// apart from a missing one. Unauthorized callers get the same 404 as an
	// unknown server so server names cannot be probed. The method is not
	// known yet, so the denial is logged without one.
	if !s.canProxyToServer(r, srv.ID) {
		if s.requestLogs != nil {
			go s.logRequest(user, srv.ID, "", "", 0, "denied", "server access denied")
		}
		http.Error(w, fmt.Sprintf(`{"error":"server %q not found"}`, serverName), http.StatusNotFound)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, `{"error":"failed to read request body"}`, http.StatusBadRequest)
		return
	}

	var mcpReq mcp.Request
	if err := json.Unmarshal(body, &mcpReq); err != nil {
		http.Error(w, `{"error":"invalid JSON-RPC request"}`, http.StatusBadRequest)
		return
	}
	// Decide notification vs request from the decoded ID, the same field the
	// archive middleware and backends read. A separate lookup of the literal
	// "id" key disagreed with it for case variants such as "ID", which
	// encoding/json also decodes into mcpReq.ID. An explicit null id decodes
	// to "null", so it still counts as present.
	hasID := len(mcpReq.ID) > 0

	startTime := time.Now()
	_, endpointName := extractEndpointName(mcpReq.Method, mcpReq.Params)

	// Authorization, logging and the middleware pipeline run for every message,
	// notifications included. Whether a message carries an id is a transport
	// detail and must never decide whether a security control applies.

	backend, started, ok := s.proxy.GetRunning(srv.ID)
	if !ok {
		http.Error(w, fmt.Sprintf(`{"error":"server %q is not running"}`, serverName), http.StatusServiceUnavailable)
		return
	}

	// Only genuine MCP notifications may omit the id. An id-less tools/call
	// (or any other request method) is rejected rather than fire-and-forgotten.
	isNotificationMethod := strings.HasPrefix(mcpReq.Method, "notifications/")
	if !hasID && !isNotificationMethod {
		if s.requestLogs != nil {
			go s.logRequest(user, srv.ID, mcpReq.Method, endpointName, time.Since(startTime).Milliseconds(), "blocked", "id-less non-notification")
		}
		http.Error(w, `{"error":"JSON-RPC requests must include an id; only notifications/* methods may omit it"}`, http.StatusBadRequest)
		return
	}
	// A notifications/* method sent with an id would skip the notification
	// allowlist below and reach the shared backend as a request.
	if hasID && isNotificationMethod {
		if s.requestLogs != nil {
			go s.logRequest(user, srv.ID, mcpReq.Method, endpointName, time.Since(startTime).Milliseconds(), "blocked", "notification with id")
		}
		http.Error(w, `{"error":"notifications/* methods must not include an id"}`, http.StatusBadRequest)
		return
	}

	slog.Debug("proxy message", "server", serverName, "method", mcpReq.Method, "id", string(mcpReq.ID), "notification", !hasID)

	// Access control enforcement
	if s.accessStore != nil || s.profileStore != nil {
		if denied := s.checkEndpointAccess(r, srv.ID, &mcpReq); denied != nil {
			durationMs := time.Since(startTime).Milliseconds()
			if s.requestLogs != nil && methodShouldLog(mcpReq.Method) {
				go s.logRequest(user, srv.ID, mcpReq.Method, endpointName, durationMs, "denied", "access denied")
			}
			if !hasID {
				http.Error(w, `{"error":"access denied"}`, http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(denied)
			return
		}
	}

	// Build middleware pipeline for this server
	var mwMeta *middleware.RequestMeta
	var pipeline *middleware.Pipeline
	if s.mwRegistry != nil {
		pipeline = s.mwRegistry.BuildPipeline(srv.ID)
		if pipeline.Len() > 0 {
			mwMeta = &middleware.RequestMeta{
				ServerID:   srv.ID,
				ServerName: srv.Name,
				Method:     mcpReq.Method,
				ToolName:   endpointName,
				ClientIP:   r.RemoteAddr,
				RequestID:  string(mcpReq.ID),
			}
			if user != nil {
				mwMeta.UserID = user.ID
			}

			// Run request middleware
			modifiedReq, err := pipeline.ProcessRequest(r.Context(), &mcpReq, mwMeta)
			if err != nil {
				durationMs := time.Since(startTime).Milliseconds()
				if s.requestLogs != nil && methodShouldLog(mcpReq.Method) {
					go s.logRequest(user, srv.ID, mcpReq.Method, endpointName, durationMs, "blocked", "middleware: "+err.Error())
				}
				if !hasID {
					http.Error(w, `{"error":"blocked by middleware"}`, http.StatusForbidden)
					return
				}
				errResp := mcp.NewErrorResponse(mcpReq.ID, mcp.ErrCodeInternal, err.Error())
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(errResp)
				return
			}
			mcpReq = *modifiedReq
		}
	}

	if !hasID {
		// Notifications get no response, so 202 either way. Only forward the
		// ones that are safe on a backend shared by every client; the rest
		// have been authorized, logged and run through middleware above.
		if !forwardableNotifications[mcpReq.Method] {
			if s.requestLogs != nil {
				go s.logRequest(user, srv.ID, mcpReq.Method, endpointName, time.Since(startTime).Milliseconds(), "dropped", "notification not forwarded")
			}
			w.WriteHeader(http.StatusAccepted)
			return
		}
		status, errMsg := "success", ""
		if notifier, ok := backend.(interface {
			SendNotification(n *mcp.Notification) error
		}); ok {
			notif := mcp.Notification{JSONRPC: mcpReq.JSONRPC, Method: mcpReq.Method, Params: mcpReq.Params}
			if err := notifier.SendNotification(&notif); err != nil {
				status, errMsg = "error", err.Error()
			}
		}
		if s.requestLogs != nil && methodShouldLog(mcpReq.Method) {
			go s.logRequest(user, srv.ID, mcpReq.Method, endpointName, time.Since(startTime).Milliseconds(), status, errMsg)
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}

	resp, err := backend.Send(r.Context(), &mcpReq)
	durationMs := time.Since(startTime).Milliseconds()
	if err == nil && resp == nil {
		err = fmt.Errorf("%s: %w", mcpReq.Method, mcp.ErrNilResponse)
	}

	if err != nil {
		slog.Error("error proxying to server", "server", serverName, "err", srv.Redact(err.Error()))
		if s.requestLogs != nil && methodShouldLog(mcpReq.Method) {
			go s.logRequest(user, srv.ID, mcpReq.Method, endpointName, durationMs, "error", err.Error())
		}
		errResp := mcp.NewErrorResponse(mcpReq.ID, mcp.ErrCodeInternal, "proxy error: "+store.PublicError(err.Error()))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(errResp)
		return
	}

	if resp.Error != nil {
		answer := *resp
		answer.Error = s.cleanUpstreamError(resp.Error, srv, started)
		resp = &answer
	} else if isToolError(resp.Result) {
		answer := *resp
		for _, source := range s.settingsSources(srv, started) {
			answer.Result = source.RedactResult(answer.Result)
		}
		resp = &answer
	}

	// Run response middleware
	if pipeline != nil && pipeline.Len() > 0 {
		resp, err = pipeline.ProcessResponse(r.Context(), &mcpReq, resp, mwMeta)
		if err != nil {
			if s.requestLogs != nil && methodShouldLog(mcpReq.Method) {
				go s.logRequest(user, srv.ID, mcpReq.Method, endpointName, durationMs, "blocked", "middleware: "+err.Error())
			}
			errResp := mcp.NewErrorResponse(mcpReq.ID, mcp.ErrCodeInternal, err.Error())
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(errResp)
			return
		}
	}

	// Apply tool optimization if enabled for this server
	if s.optimizer != nil && mcpReq.Method == "tools/list" {
		if mwMeta == nil {
			mwMeta = &middleware.RequestMeta{
				ServerID:   srv.ID,
				ServerName: srv.Name,
				Method:     mcpReq.Method,
			}
		}
		resp, _ = s.optimizer.ProcessResponse(r.Context(), &mcpReq, resp, mwMeta)
	}

	// Filter list responses to only include endpoints the user has permission for
	if user != nil && user.ProfileID != nil && s.profileStore != nil {
		resp = s.filterListResponse(resp, mcpReq.Method, user, srv.ID)
	}

	if s.requestLogs != nil && methodShouldLog(mcpReq.Method) {
		go s.logRequest(user, srv.ID, mcpReq.Method, endpointName, durationMs, "success", "")
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// settingsSources returns the settings whose values an error of this server can
// repeat: those it was started with, those stored when the call came in, and
// those stored now, since a token may have been refreshed.
func (s *Server) settingsSources(srv, started *store.Server) []*store.Server {
	sources := []*store.Server{srv}
	if started != nil {
		sources = append(sources, started)
	}
	if now, err := s.servers.Get(srv.ID); err == nil && now != nil {
		sources = append(sources, now)
	}
	return sources
}

// errCodeURLElicitation is the MCP error "URL elicitation required".
const errCodeURLElicitation = -32042

// cleanUpstreamError blanks out keys and addresses that a server repeats in an
// error it wrote itself.
func (s *Server) cleanUpstreamError(rpcErr *mcp.RPCError, srv, started *store.Server) *mcp.RPCError {
	clean := *rpcErr
	for _, source := range s.settingsSources(srv, started) {
		clean.Message = source.Redact(clean.Message)
		// The data of this error are links for the user to open, for example to
		// sign in. A masked link would not work.
		if clean.Code != errCodeURLElicitation {
			clean.Data = source.RedactJSON(clean.Data)
		}
	}
	return &clean
}

// isToolError reports whether a tool result carries an error text of the tool.
func isToolError(result json.RawMessage) bool {
	var outcome struct {
		IsError bool `json:"isError"`
	}
	return json.Unmarshal(result, &outcome) == nil && outcome.IsError
}

// logRequest writes a request log entry in the background.
func (s *Server) logRequest(user *store.User, serverID, method, endpointName string, durationMs int64, status, errMsg string) {
	defer safego.Recover("request log")
	rl := &store.RequestLog{
		ServerID:     serverID,
		Method:       method,
		EndpointName: endpointName,
		DurationMs:   durationMs,
		Status:       status,
		ErrorMsg:     errMsg,
	}
	if user != nil {
		rl.UserID = user.ID
	}
	if err := s.requestLogs.Create(rl); err != nil {
		slog.Warn("failed to log request", "err", err)
	}
}

// checkEndpointAccess verifies the user has sufficient access level for the requested endpoint.
// Returns an error response if denied, nil if allowed.
func (s *Server) checkEndpointAccess(r *http.Request, serverID string, req *mcp.Request) *mcp.Response {
	user := UserFromContext(r.Context())
	if user != nil && user.Role == "admin" {
		return nil // admin bypasses all checks
	}

	if user == nil {
		return mcp.NewErrorResponse(req.ID, mcp.ErrCodeInternal, "authentication required")
	}
	endpointType, endpointName := permissionTarget(req.Method, req.Params)
	if endpointType == "" {
		return nil // non-endpoint methods (initialize, ping, list) pass through
	}
	if endpointType == templateTarget {
		if user.ProfileID != nil && !s.grantsResources(user, serverID) {
			return mcp.NewErrorResponse(req.ID, mcp.ErrCodeInternal, "access denied: not permitted by profile")
		}
		return nil
	}
	if endpointName == "" {
		return mcp.NewErrorResponse(req.ID, mcp.ErrCodeInternal, "access denied: the request must name one endpoint")
	}

	// Profile-based enforcement (new path)
	if user.ProfileID != nil && s.profileStore != nil {
		allowed, err := s.profileStore.CheckPermission(*user.ProfileID, serverID, endpointType, endpointName)
		if err != nil {
			slog.Error("profile permission check error", "err", err)
			return mcp.NewErrorResponse(req.ID, mcp.ErrCodeInternal, "permission check failed")
		}
		if !allowed {
			slog.Warn("access denied",
				"user", user.Username, "profile", *user.ProfileID,
				"endpoint_type", endpointType, "endpoint", endpointName, "server_id", serverID)
			return mcp.NewErrorResponse(req.ID, mcp.ErrCodeInternal, "access denied: not permitted by profile")
		}
		return nil
	}

	// Legacy tier-based check (users and keys without a profile)
	if user.ProfileID != nil || s.accessStore == nil {
		return mcp.NewErrorResponse(req.ID, mcp.ErrCodeInternal, "access denied: no current profile")
	}
	tier := s.accessStore.GetTier(serverID, endpointType, endpointName)
	if !s.accessStore.CheckAccess(user.AccessLevel, tier) {
		slog.Warn("access denied",
			"user", user.Username, "level", user.AccessLevel,
			"endpoint_type", endpointType, "endpoint", endpointName, "tier", tier)
		return mcp.NewErrorResponse(req.ID, mcp.ErrCodeInternal,
			fmt.Sprintf("access denied: requires %s level", tier))
	}
	return nil
}

// grantsResources reports whether the user's profile grants at least one
// resource of the server.
func (s *Server) grantsResources(user *store.User, serverID string) bool {
	perms, err := s.profileStore.GetPermissionsForServer(*user.ProfileID, serverID)
	if err != nil {
		slog.Error("profile permission check error", "err", err)
		return false
	}
	return slices.ContainsFunc(perms, func(p store.ProfilePermission) bool { return p.EndpointType == "resource" })
}

// filterListResponse filters tools/list, resources/list, and prompts/list responses
// to only include endpoints the user's profile grants access to. This reduces the
// context window for LLM clients to only the actions they can actually perform.
func (s *Server) filterListResponse(resp *mcp.Response, method string, user *store.User, serverID string) *mcp.Response {
	if resp == nil || resp.Error != nil || user.ProfileID == nil {
		return resp
	}

	if method == "resources/templates/list" {
		if !s.grantsResources(user, serverID) {
			resp.Result = json.RawMessage(`{"resourceTemplates":[]}`)
		}
		return resp
	}

	var endpointType, listKey, nameField string
	switch method {
	case "tools/list":
		endpointType, listKey, nameField = "tool", "tools", "name"
	case "resources/list":
		endpointType, listKey, nameField = "resource", "resources", "uri"
	case "prompts/list":
		endpointType, listKey, nameField = "prompt", "prompts", "name"
	default:
		return resp
	}

	// Get permitted endpoints for this user+server
	permitted, err := s.profileStore.PermittedForServer(*user.ProfileID, serverID)
	if err != nil {
		slog.Warn("error fetching profile permissions for filtering", "err", err)
		return mcp.NewErrorResponse(resp.ID, mcp.ErrCodeInternal, "permission check failed")
	}

	// Parse the result object
	var result map[string]json.RawMessage
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		return resp
	}
	listRaw, ok := result[listKey]
	if !ok {
		return resp
	}

	var items []json.RawMessage
	if err := json.Unmarshal(listRaw, &items); err != nil {
		return resp
	}

	// Filter to only permitted items
	var filtered []json.RawMessage
	for _, raw := range items {
		var item map[string]json.RawMessage
		if json.Unmarshal(raw, &item) != nil {
			continue
		}
		nameRaw, ok := item[nameField]
		if !ok {
			continue
		}
		var name string
		if json.Unmarshal(nameRaw, &name) != nil {
			continue
		}
		if permitted(endpointType, name) {
			filtered = append(filtered, raw)
		}
	}

	slog.Debug("profile filter applied",
		"method", method, "before", len(items), "after", len(filtered),
		"list_key", listKey, "user", user.Username, "server_id", serverID)

	// Reconstruct the result with filtered list
	if filtered == nil {
		filtered = []json.RawMessage{} // ensure JSON array, not null
	}
	filteredBytes, _ := json.Marshal(filtered)
	result[listKey] = filteredBytes
	newResult, _ := json.Marshal(result)
	resp.Result = newResult
	return resp
}

// REST API handlers

func (s *Server) handleServers(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.listServers(w, r)
	case http.MethodPost:
		s.createServer(w, r)
	default:
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
	}
}

func (s *Server) listServers(w http.ResponseWriter, r *http.Request) {
	allServers, err := s.servers.List()
	if err != nil {
		http.Error(w, `{"error":"failed to list servers"}`, http.StatusInternalServerError)
		return
	}

	// Filter servers by user's profile permissions (admins see all)
	user := UserFromContext(r.Context())
	servers := allServers
	if user != nil && user.Role != "admin" {
		if user.ProfileID != nil && s.profileStore != nil {
			allowed, err := s.profileStore.ServerIDsForProfile(*user.ProfileID)
			if err != nil {
				slog.Warn("error getting server IDs for profile", "err", err)
				allowed = nil
			}
			var filtered []*store.Server
			for _, srv := range allServers {
				if allowed[srv.ID] {
					filtered = append(filtered, srv)
				}
			}
			servers = filtered
		} else {
			// No profile = no server visibility (deny-by-default)
			servers = nil
		}
	}

	w.Header().Set("Content-Type", "application/json")
	answer := make([]*store.Server, 0, len(servers))
	for _, srv := range servers {
		answer = append(answer, srv.Public())
	}
	_ = json.NewEncoder(w).Encode(answer)
}

// serverRequest is a server as a client sends it. Config is accepted here and
// never sent back: an API key, of any access level, does not get stored
// settings. Only the admin web login shows them.
type serverRequest struct {
	store.Server
	Config json.RawMessage `json:"config"`
}

// publicEndpoints cleans the error text that a failed enumeration leaves behind.
func publicEndpoints(endpoints *mcp.ServerEndpoints) *mcp.ServerEndpoints {
	if endpoints == nil || endpoints.Error == "" {
		return endpoints
	}
	public := *endpoints
	public.Error = store.PublicError(endpoints.Error)
	return &public
}

// writeAPIError answers with an error text as JSON.
func writeAPIError(w http.ResponseWriter, status int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

// visibleEndpoints returns the cached endpoints of a server that the user may
// see: all for an admin, else what the profile permits.
func (s *Server) visibleEndpoints(r *http.Request, serverID string) (*mcp.ServerEndpoints, error) {
	endpoints, user := s.proxy.Endpoints.Get(serverID), UserFromContext(r.Context())
	if user != nil && user.Role == "admin" {
		return endpoints, nil
	}
	if user == nil || user.ProfileID == nil {
		return nil, nil
	}
	permitted, err := s.profileStore.PermittedForServer(*user.ProfileID, serverID)
	if err != nil {
		return nil, err
	}
	return endpoints.Only(permitted), nil
}

func (s *Server) createServer(w http.ResponseWriter, r *http.Request) {
	if !requireAdminAccess(w, r) {
		return
	}

	var body serverRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}
	srv := body.Server
	srv.ID = "" // the relay chooses it
	srv.Config = body.Config

	if srv.Name == "" || srv.DisplayName == "" || srv.ServerType == "" {
		http.Error(w, `{"error":"name, display_name, and server_type are required"}`, http.StatusBadRequest)
		return
	}

	if err := store.ValidateServerConfig(srv.ServerType, srv.Config); err != nil {
		writeAPIError(w, http.StatusBadRequest, err)
		return
	}

	// Check for duplicate name
	existing, _ := s.servers.GetByName(srv.Name)
	if existing != nil {
		http.Error(w, `{"error":"server name already exists"}`, http.StatusConflict)
		return
	}

	if err := s.servers.Create(&srv); err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"failed to create server: %s"}`, err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(srv.Public())
}

// canProxyToServer checks if the user may send MCP traffic to the given server.
// Users with a profile are limited to the servers of that profile. Users without
// one keep the legacy model that the web UI offers for them (see
// store.ValidateAPIKey): every server, limited per endpoint by their access
// level in checkEndpointAccess. They get no server metadata and no management.
func (s *Server) canProxyToServer(r *http.Request, serverID string) bool {
	user := UserFromContext(r.Context())
	if user != nil && user.Role != "admin" && user.ProfileID == nil {
		return s.accessStore != nil
	}
	return s.canAccessServerAPI(r, serverID)
}

// forwardableNotifications are the client notifications the proxy passes to
// a backend. Backends are shared by every client, so others are accepted and
// dropped: notifications/cancelled and notifications/progress name a request
// ID, letting one user cancel or spoof progress for another user's call, and
// notifications/roots/list_changed would make the server ask for roots it
// cannot route back to the right client.
var forwardableNotifications = map[string]bool{
	"notifications/initialized": true,
}

// canAccessServerAPI checks if the API user has access to the given server.
// Admins can access all servers. Non-admins need profile permissions.
func (s *Server) canAccessServerAPI(r *http.Request, serverID string) bool {
	user := UserFromContext(r.Context())
	if user == nil {
		return false
	}
	if user.Role == "admin" {
		return true
	}
	if user.ProfileID == nil || s.profileStore == nil {
		return false
	}
	allowed, err := s.profileStore.ServerIDsForProfile(*user.ProfileID)
	if err != nil {
		return false
	}
	return allowed[serverID]
}

func (s *Server) handleServerByID(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/servers/")
	parts := strings.Split(path, "/")
	id := parts[0]

	if id == "" {
		http.Error(w, `{"error":"missing server id"}`, http.StatusBadRequest)
		return
	}

	// Management actions are admin-only (no further access check needed since admin bypasses)
	if len(parts) > 1 {
		switch parts[1] {
		case "start", "stop", "enumerate", "optimize", "optimize-toggle":
			if !requireAdminAccess(w, r) {
				return
			}
			// Admin already verified - dispatch directly
			switch parts[1] {
			case "start":
				s.startServer(w, r, id)
			case "stop":
				s.stopServer(w, r, id)
			case "enumerate":
				s.enumerateServer(w, r, id)
			case "optimize":
				s.runOptimize(w, r, id)
			case "optimize-toggle":
				s.toggleOptimize(w, r, id)
			}
			return
		}

		// Read-only actions (endpoints, health) only require server access
		if !s.canAccessServerAPI(r, id) {
			jsonError(w, `{"error":"server not found"}`, http.StatusNotFound)
			return
		}

		switch parts[1] {
		case "endpoints":
			s.getEndpoints(w, r, id)
		case "health":
			s.checkServerHealth(w, r, id)
		case "tool-audit":
			s.getToolAudit(w, r, id)
		default:
			http.Error(w, `{"error":"unknown action"}`, http.StatusNotFound)
		}
		return
	}

	// Object-level access check for GET; admin-only for PUT/DELETE
	switch r.Method {
	case http.MethodGet:
		if !s.canAccessServerAPI(r, id) {
			jsonError(w, `{"error":"server not found"}`, http.StatusNotFound)
			return
		}
		s.getServer(w, r, id)
	case http.MethodPut:
		if !requireAdminAccess(w, r) {
			return
		}
		s.updateServer(w, r, id)
	case http.MethodDelete:
		if !requireAdminAccess(w, r) {
			return
		}
		s.deleteServer(w, r, id)
	default:
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
	}
}

func (s *Server) getServer(w http.ResponseWriter, r *http.Request, id string) {
	srv, err := s.servers.Get(id)
	if err != nil {
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}
	if srv == nil {
		http.Error(w, `{"error":"server not found"}`, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(srv.Public())
}

func (s *Server) updateServer(w http.ResponseWriter, r *http.Request, id string) {
	if !requireAdminAccess(w, r) {
		return
	}

	existing, err := s.servers.Get(id)
	if err != nil || existing == nil {
		http.Error(w, `{"error":"server not found"}`, http.StatusNotFound)
		return
	}

	var body serverRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}
	srv := body.Server
	srv.ID = id
	srv.Config = body.Config
	srv.ErrorMsg = existing.ErrorMsg // the relay's own text, not the client's
	// A client cannot read the settings, so one that sends a server back without
	// them means "unchanged". Settings of another server type would not fit.
	update := s.servers.Update
	if len(srv.Config) == 0 || string(srv.Config) == "null" {
		if srv.ServerType != existing.ServerType {
			http.Error(w, `{"error":"config is required when server_type changes"}`, http.StatusBadRequest)
			return
		}
		update = s.servers.UpdateKeepingConfig
	} else if err := store.ValidateServerConfig(srv.ServerType, srv.Config); err != nil {
		writeAPIError(w, http.StatusBadRequest, err)
		return
	}

	if err := store.ValidateSlug(srv.Name); err != nil {
		writeAPIError(w, http.StatusBadRequest, err)
		return
	}

	oldName := existing.Name
	if err := update(&srv); err != nil {
		if errors.Is(err, store.ErrSlugConflict) {
			http.Error(w, `{"error":"server slug already exists"}`, http.StatusConflict)
			return
		}
		http.Error(w, `{"error":"failed to update server"}`, http.StatusInternalServerError)
		return
	}

	if len(srv.Config) != 0 && string(srv.Config) != "null" {
		s.oauthMgr.Forget(id)
	}

	if oldName != srv.Name {
		slog.Info("server slug renamed via API", "server_id", id, "old_name", oldName, "new_name", srv.Name)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(srv.Public())
}

func (s *Server) deleteServer(w http.ResponseWriter, r *http.Request, id string) {
	if !requireAdminAccess(w, r) {
		return
	}

	_ = s.proxy.StopServer(r.Context(), id)
	if err := s.servers.Delete(id); err != nil {
		http.Error(w, `{"error":"failed to delete server"}`, http.StatusInternalServerError)
		return
	}
	s.oauthMgr.Forget(id)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) startServer(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	if !requireAdminAccess(w, r) {
		return
	}

	srv, err := s.servers.Get(id)
	if err != nil || srv == nil {
		http.Error(w, `{"error":"server not found"}`, http.StatusNotFound)
		return
	}

	// Use a detached context so the build/start survives client disconnects.
	// Image builds can take minutes; if the CLI or browser closes the connection,
	// we still want the operation to complete.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	if err := s.proxy.StartServer(ctx, srv); err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"failed to start server: %s"}`, store.PublicError(err.Error())), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "started"})
}

func (s *Server) stopServer(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	if !requireAdminAccess(w, r) {
		return
	}

	if err := s.proxy.StopServer(r.Context(), id); err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"failed to stop server: %s"}`, store.PublicError(err.Error())), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "stopped"})
}

func (s *Server) enumerateServer(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	endpoints, err := s.proxy.EnumerateServer(r.Context(), id)
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"enumeration failed: %s"}`, store.PublicError(err.Error())), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(publicEndpoints(endpoints))
}

func (s *Server) checkServerHealth(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	srv, err := s.servers.Get(id)
	if err != nil || srv == nil {
		http.Error(w, `{"error":"server not found"}`, http.StatusNotFound)
		return
	}

	health, healthErr := s.healthMon.CheckHealth(r.Context(), id)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":          srv.Status,
		"health":          health,
		"health_check_at": time.Now().Format(time.RFC3339),
		"health_error":    store.PublicError(healthErr),
	})
}

func (s *Server) getEndpoints(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	endpoints, err := s.visibleEndpoints(r, id)
	if err != nil {
		http.Error(w, `{"error":"permission check failed"}`, http.StatusInternalServerError)
		return
	}
	if endpoints == nil {
		http.Error(w, `{"error":"no endpoints cached for this server"}`, http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(publicEndpoints(endpoints))
}

func (s *Server) getToolAudit(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	srv, err := s.servers.Get(id)
	if err != nil || srv == nil {
		http.Error(w, `{"error":"server not found"}`, http.StatusNotFound)
		return
	}

	endpoints, err := s.visibleEndpoints(r, id)
	if err != nil {
		http.Error(w, `{"error":"permission check failed"}`, http.StatusInternalServerError)
		return
	}
	if endpoints == nil {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(mcp.ToolAudit{
			ServerID:   id,
			ServerName: srv.Name,
			Status:     "no_endpoints",
		})
		return
	}

	stats, totalChars := mcp.AuditTools(endpoints.Tools)
	toolsHash := mcp.HashTools(endpoints.Tools)

	audit := mcp.ToolAudit{
		ServerID:      id,
		ServerName:    srv.Name,
		ToolCount:     len(endpoints.Tools),
		OriginalChars: totalChars,
		EstTokens:     totalChars / 4,
		ToolsHash:     toolsHash,
		Tools:         stats,
		Status:        "none",
	}

	// Check optimization status
	if s.optimizeStore != nil {
		opt, err := s.optimizeStore.Get(id)
		if err == nil && opt != nil {
			audit.HasOptimized = true
			audit.Status = opt.Status
			audit.IsStale = opt.Status == "stale" || opt.ToolsHash != toolsHash
			if opt.OptimizedChars > 0 { // stored result, also kept across a re-run
				audit.OptimizedChars = opt.OptimizedChars
				if totalChars > 0 {
					audit.SavingsPercent = float64(totalChars-opt.OptimizedChars) / float64(totalChars) * 100
				}
			}
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(audit)
}

func (s *Server) runOptimize(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	srv, err := s.servers.Get(id)
	if err != nil || srv == nil {
		http.Error(w, `{"error":"server not found"}`, http.StatusNotFound)
		return
	}

	var tools []mcp.Tool
	if endpoints := s.proxy.Endpoints.Get(id); endpoints != nil {
		tools = endpoints.Tools
	}

	if err := s.optimizeRunner.Start(id, srv.Name, tools); err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, optimizer.ErrNoLLM):
			status = http.StatusServiceUnavailable
		case errors.Is(err, optimizer.ErrNoTools):
			status = http.StatusBadRequest
		case errors.Is(err, optimizer.ErrAlreadyRunning):
			status = http.StatusConflict
		default:
			slog.Error("failed to start optimization", "server_id", id, "err", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	// "running" is kept for API compatibility; the job may briefly be queued.
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "running"})
}

func (s *Server) toggleOptimize(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	if err := s.servers.SetOptimizeEnabled(id, req.Enabled); err != nil {
		slog.Error("failed to toggle optimize", "server_id", id, "enabled", req.Enabled, "err", err)
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}

	slog.Info("optimize toggled", "server_id", id, "enabled", req.Enabled)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"enabled": req.Enabled})
}
