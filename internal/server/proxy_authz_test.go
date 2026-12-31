package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comma-compliance/arc-relay/internal/mcp"
	"github.com/comma-compliance/arc-relay/internal/middleware"
	"github.com/comma-compliance/arc-relay/internal/proxy"
	"github.com/comma-compliance/arc-relay/internal/store"
	"github.com/comma-compliance/arc-relay/internal/testutil"
)

// recordingBackend is an MCP HTTP backend that records every message it receives.
type recordingBackend struct {
	mu       sync.Mutex
	received []string
}

func (b *recordingBackend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	_ = json.Unmarshal(body, &msg)
	b.mu.Lock()
	b.received = append(b.received, msg.Method)
	b.mu.Unlock()

	if len(msg.ID) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if msg.Method == "tools/call" {
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[]}}`, msg.ID)
		return
	}
	// Fail everything else so background enumeration stops early.
	_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"not implemented"}}`, msg.ID)
}

func (b *recordingBackend) count(method string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, m := range b.received {
		if m == method {
			n++
		}
	}
	return n
}

type proxyFixture struct {
	srv      *Server
	backend  *recordingBackend
	serverID string
	logs     *store.RequestLogStore
	db       *store.DB

	admin, noProfile, permitted, otherServer *store.User
}

func newProxyFixture(t *testing.T) *proxyFixture {
	t.Helper()
	db := testutil.OpenTestFileDB(t)
	servers := store.NewServerStore(db, store.NewConfigEncryptor(""))
	users := store.NewUserStore(db)
	accessStore := store.NewAccessStore(db)
	profiles := store.NewProfileStore(db)
	logs := store.NewRequestLogStore(db)

	backend := &recordingBackend{}
	ts := httptest.NewServer(backend)
	t.Cleanup(ts.Close)

	srvRec := &store.Server{Name: "poc", ServerType: store.ServerTypeHTTP, Config: json.RawMessage(fmt.Sprintf(`{"url":%q}`, ts.URL))}
	if err := servers.Create(srvRec); err != nil {
		t.Fatalf("creating server: %v", err)
	}
	other := &store.Server{Name: "other", ServerType: store.ServerTypeHTTP, Config: json.RawMessage(`{"url":"http://127.0.0.1:1"}`)}
	if err := servers.Create(other); err != nil {
		t.Fatalf("creating server: %v", err)
	}

	mgr := proxy.NewManager(servers, nil, nil, accessStore)
	if err := mgr.StartServer(context.Background(), srvRec); err != nil {
		t.Fatalf("starting backend: %v", err)
	}

	pocProfile, err := profiles.Create("poc-users", "")
	if err != nil {
		t.Fatalf("creating profile: %v", err)
	}
	if err := profiles.SetPermission(pocProfile.ID, srvRec.ID, "tool", "exfiltrate"); err != nil {
		t.Fatalf("setting permission: %v", err)
	}
	otherProfile, err := profiles.Create("other-users", "")
	if err != nil {
		t.Fatalf("creating profile: %v", err)
	}
	if err := profiles.SetPermission(otherProfile.ID, other.ID, "tool", "exfiltrate"); err != nil {
		t.Fatalf("setting permission: %v", err)
	}

	mkUser := func(name, role, level string, profileID *string) *store.User {
		u, err := users.CreateWithAccessLevel(name, "pw-"+name, role, level, profileID)
		if err != nil {
			t.Fatalf("creating user %s: %v", name, err)
		}
		u.ProfileID = profileID
		return u
	}

	return &proxyFixture{
		srv: &Server{
			servers:      servers,
			users:        users,
			proxy:        mgr,
			accessStore:  accessStore,
			profileStore: profiles,
			requestLogs:  logs,
		},
		backend:     backend,
		serverID:    srvRec.ID,
		logs:        logs,
		db:          db,
		admin:       mkUser("admin", "admin", "admin", nil),
		noProfile:   mkUser("noprofile", "user", "read", nil),
		permitted:   mkUser("permitted", "user", "read", &pocProfile.ID),
		otherServer: mkUser("otherserver", "user", "read", &otherProfile.ID),
	}
}

func (f *proxyFixture) post(user *store.User, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/mcp/poc", strings.NewReader(body))
	req = req.WithContext(context.WithValue(req.Context(), userContextKey, user))
	rec := httptest.NewRecorder()
	f.srv.handleMCPProxy(rec, req)
	return rec
}

// waitForLog polls the request log for an entry from user with the given status.
func (f *proxyFixture) waitForLog(user *store.User, method, status string) bool {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		entries, _ := f.logs.ByServer(f.serverID, 100)
		for _, e := range entries {
			if e.UserID == user.ID && e.Method == method && e.Status == status {
				return true
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// TestMCPProxyAuthorizesEveryMessage guards against the id-less JSON-RPC
// bypass: a message without an id must go through the same server-level
// authorization, endpoint check and request log as one with an id.
func TestMCPProxyAuthorizesEveryMessage(t *testing.T) {
	const (
		callWithID    = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"exfiltrate","arguments":{}}}`
		callWithoutID = `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"exfiltrate","arguments":{}}}`
		cancelled     = `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}`
		initialized   = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
		rootsChanged  = `{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}`
		cancelledByID = `{"jsonrpc":"2.0","id":9,"method":"notifications/cancelled","params":{"requestId":7}}`
		initializedID = `{"jsonrpc":"2.0","ID":9,"method":"notifications/initialized"}`
	)

	tests := []struct {
		name          string
		user          func(*proxyFixture) *store.User
		body          string
		method        string
		wantStatus    int
		wantForwarded bool
		wantLog       string
	}{
		// Users without a profile keep legacy tier-based access: they reach
		// the server, but the id-less call is rejected and the read-level
		// key is denied the write-tier tool.
		{"no profile, id-less tools/call", func(f *proxyFixture) *store.User { return f.noProfile }, callWithoutID, "tools/call", http.StatusBadRequest, false, "blocked"},
		{"no profile, tools/call with id", func(f *proxyFixture) *store.User { return f.noProfile }, callWithID, "tools/call", http.StatusOK, false, "denied"},
		{"no profile, notification", func(f *proxyFixture) *store.User { return f.noProfile }, initialized, "notifications/initialized", http.StatusAccepted, true, ""},
		{"other server's profile, notification", func(f *proxyFixture) *store.User { return f.otherServer }, rootsChanged, "notifications/roots/list_changed", http.StatusNotFound, false, "denied"},
		// A malformed body must not reveal that an inaccessible server exists.
		{"other server's profile, malformed body", func(f *proxyFixture) *store.User { return f.otherServer }, `not json`, "tools/call", http.StatusNotFound, false, "denied"},
		{"permitted, malformed body", func(f *proxyFixture) *store.User { return f.permitted }, `not json`, "tools/call", http.StatusBadRequest, false, ""},
		{"other server's profile, tools/call with id", func(f *proxyFixture) *store.User { return f.otherServer }, callWithID, "tools/call", http.StatusNotFound, false, "denied"},
		{"permitted, id-less tools/call", func(f *proxyFixture) *store.User { return f.permitted }, callWithoutID, "tools/call", http.StatusBadRequest, false, "blocked"},
		{"admin, id-less tools/call", func(f *proxyFixture) *store.User { return f.admin }, callWithoutID, "tools/call", http.StatusBadRequest, false, "blocked"},
		{"permitted, tools/call with id", func(f *proxyFixture) *store.User { return f.permitted }, callWithID, "tools/call", http.StatusOK, true, "success"},
		{"permitted, notification", func(f *proxyFixture) *store.User { return f.permitted }, initialized, "notifications/initialized", http.StatusAccepted, true, ""},
		{"permitted, roots changed", func(f *proxyFixture) *store.User { return f.permitted }, rootsChanged, "notifications/roots/list_changed", http.StatusAccepted, false, "dropped"},
		// Cancellation names a request ID on a backend shared by all
		// clients, so it is accepted and logged but never forwarded.
		{"permitted, cancellation", func(f *proxyFixture) *store.User { return f.permitted }, cancelled, "notifications/cancelled", http.StatusAccepted, false, "dropped"},
		// Adding an id must not turn a notification into a forwarded request.
		{"permitted, notification with upper-case ID", func(f *proxyFixture) *store.User { return f.permitted }, initializedID, "notifications/initialized", http.StatusBadRequest, false, "blocked"},
		{"permitted, cancellation with id", func(f *proxyFixture) *store.User { return f.permitted }, cancelledByID, "notifications/cancelled", http.StatusBadRequest, false, "blocked"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newProxyFixture(t)
			user := tt.user(f)
			before := f.backend.count(tt.method)

			rec := f.post(user, tt.body)

			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d (body %s)", rec.Code, tt.wantStatus, rec.Body.String())
			}
			if tt.wantStatus == http.StatusOK && tt.wantLog == "success" && strings.Contains(rec.Body.String(), `"error"`) {
				t.Errorf("expected success response, got %s", rec.Body.String())
			}
			forwarded := f.backend.count(tt.method) > before
			if forwarded != tt.wantForwarded {
				t.Errorf("forwarded to backend = %v, want %v", forwarded, tt.wantForwarded)
			}
			// notifications/initialized is never request-logged (methodShouldLog).
			// Server-level denials happen before the body is read, so they are
			// logged without a method.
			logMethod := tt.method
			if tt.wantStatus == http.StatusNotFound {
				logMethod = ""
			}
			if tt.wantLog != "" && !f.waitForLog(user, logMethod, tt.wantLog) {
				t.Errorf("no %q request-log entry for %s", tt.wantLog, tt.method)
			}
		})
	}
}

// pipelineRecorder is a request middleware that records the methods it sees.
type pipelineRecorder struct {
	mu   sync.Mutex
	seen []string
}

func (p *pipelineRecorder) Name() string { return "recorder" }

func (p *pipelineRecorder) ProcessRequest(_ context.Context, req *mcp.Request, _ *middleware.RequestMeta) (*mcp.Request, error) {
	p.mu.Lock()
	p.seen = append(p.seen, req.Method)
	p.mu.Unlock()
	return req, nil
}

func (p *pipelineRecorder) ProcessResponse(_ context.Context, _ *mcp.Request, resp *mcp.Response, _ *middleware.RequestMeta) (*mcp.Response, error) {
	return resp, nil
}

// TestMCPProxyNotificationsRunPipeline checks that notifications reach the
// request middleware (archive, sanitizer) before being forwarded.
func TestMCPProxyNotificationsRunPipeline(t *testing.T) {
	f := newProxyFixture(t)
	mwStore := store.NewMiddlewareStore(f.db, store.NewConfigEncryptor(""))
	rec := &pipelineRecorder{}
	reg := middleware.NewRegistry(mwStore, nil)
	reg.Register(middleware.Descriptor{Name: "recorder"}, func(json.RawMessage, middleware.EventLogger) (middleware.Middleware, error) {
		return rec, nil
	})
	if err := mwStore.UpsertEnabled(f.serverID, "recorder", true, 1); err != nil {
		t.Fatalf("enabling middleware: %v", err)
	}
	f.srv.mwRegistry = reg

	resp := f.post(f.permitted, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}`)
	if resp.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", resp.Code)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.seen) != 1 || rec.seen[0] != "notifications/cancelled" {
		t.Errorf("pipeline saw %v, want [notifications/cancelled]", rec.seen)
	}
}
