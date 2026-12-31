package oauth

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/comma-compliance/arc-relay/internal/store"
	"github.com/comma-compliance/arc-relay/internal/testutil"
)

func setup(t *testing.T, key, cfg string) (*store.ServerStore, *Manager, *store.Server) {
	t.Helper()
	servers := store.NewServerStore(testutil.OpenTestFileDB(t), store.NewConfigEncryptor(key))
	srv := &store.Server{Name: "one", DisplayName: "One", ServerType: store.ServerTypeRemote, Config: json.RawMessage(cfg)}
	if err := servers.Create(srv); err != nil {
		t.Fatal(err)
	}
	return servers, NewManager(servers, "http://relay.example"), srv
}

func stored(t *testing.T, servers *store.ServerStore, id string) string {
	t.Helper()
	srv, err := servers.Get(id)
	if err != nil || srv == nil {
		t.Fatal(srv, err)
	}
	return string(srv.Config)
}

func expired(serverURL, tokenURL string) string {
	return `{"url":"` + serverURL + `","auth":{"type":"oauth","token_url":"` + tokenURL + `","access_token":"OLD","refresh_token":"R1","token_expiry":"2020-01-01T00:00:00Z"}}`
}

func TestRefreshIsStored(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"access_token":"NEW","refresh_token":"R2","expires_in":3600}`)
	}))
	defer provider.Close()
	for _, key := range []string{"", "an-encryption-key"} {
		servers, m, srv := setup(t, key, expired("https://s.example/mcp", provider.URL))
		if token, err := m.GetAccessToken(t.Context(), srv.ID, "https://s.example/mcp"); err != nil || token != "NEW" {
			t.Fatalf("key %q: %q, %v", key, token, err)
		}
		if now := stored(t, servers, srv.ID); !strings.Contains(now, "NEW") || !strings.Contains(now, "R2") {
			t.Errorf("key %q: the refreshed tokens were not stored: %s", key, now)
		}
		// A relay restart starts from what is stored.
		if token, err := NewManager(servers, "x").GetAccessToken(t.Context(), srv.ID, "https://s.example/mcp"); err != nil || token != "NEW" {
			t.Errorf("after a restart: %q, %v", token, err)
		}
		if token, err := m.GetAccessToken(t.Context(), srv.ID, "https://other.example/mcp"); err == nil {
			t.Errorf("another address got %q", token)
		}
	}
}

func TestChangeDuringRefreshIsKept(t *testing.T) {
	const changed = `{"url":"https://changed.example/mcp","auth":{"type":"none"}}`
	var servers *store.ServerStore
	var srv *store.Server
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = servers.UpdateConfig(srv.ID, json.RawMessage(changed))
		_, _ = io.WriteString(w, `{"access_token":"NEW","refresh_token":"R2"}`)
	}))
	defer provider.Close()
	var m *Manager
	servers, m, srv = setup(t, "k", expired("https://s.example/mcp", provider.URL))
	if token, err := m.GetAccessToken(t.Context(), srv.ID, "https://s.example/mcp"); err == nil {
		t.Errorf("got %q although the settings changed", token)
	}
	if now := stored(t, servers, srv.ID); now != changed {
		t.Errorf("the change was undone: %s", now)
	}
}

func TestCallbackGoesOnlyWhereItStarted(t *testing.T) {
	calls := 0
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_, _ = io.WriteString(w, `{"access_token":"NEW","refresh_token":"R2"}`)
	}))
	defer provider.Close()
	cfg := `{"url":"https://s.example/mcp","auth":{"type":"oauth","client_id":"c","auth_url":"https://a.example/a","token_url":"` + provider.URL + `"}}`
	start := func(m *Manager, srv *store.Server) string {
		var parsed store.RemoteConfig
		if err := json.Unmarshal(srv.Config, &parsed); err != nil {
			t.Fatal(err)
		}
		link, err := m.StartAuthFlow(srv.ID, &parsed, "invented-admin")
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(link)
		return u.Query().Get("state")
	}
	servers, m, srv := setup(t, "k", cfg)
	if _, err := m.HandleCallback(t.Context(), start(m, srv), "code", "invented-admin"); err != nil || calls != 1 || !strings.Contains(stored(t, servers, srv.ID), "NEW") {
		t.Fatalf("a normal authorization fails: %v, %d calls", err, calls)
	}
	servers, m, srv = setup(t, "k", strings.Replace(cfg, provider.URL, "https://right.example/t", 1))
	state := start(m, srv)
	_ = servers.UpdateConfig(srv.ID, json.RawMessage(cfg))
	if _, err := m.HandleCallback(t.Context(), state, "code", "invented-admin"); err == nil || calls != 1 {
		t.Errorf("the code went to an address set after the start: %v, %d calls", err, calls)
	}
}

func TestRediscoveredEndpointIsStoredWithItsTokens(t *testing.T) {
	oldClient, oldCheck, oldToken := discoveryClient, checkDiscovered, publicTokenClient
	discoveryClient, checkDiscovered, publicTokenClient = http.DefaultClient, func(string) error { return nil }, http.DefaultClient
	defer func() { discoveryClient, checkDiscovered, publicTokenClient = oldClient, oldCheck, oldToken }()
	down := true
	var provider *httptest.Server
	provider = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/.well-known/oauth-authorization-server":
			_, _ = io.WriteString(w, `{"authorization_endpoint":"`+provider.URL+`/a","token_endpoint":"`+provider.URL+`/new"}`)
		case r.URL.Path == "/new" && !down:
			_, _ = io.WriteString(w, `{"access_token":"NEW","refresh_token":"R2","expires_in":3600}`)
		case r.URL.Path == "/new":
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()
	servers, m, srv := setup(t, "k", expired(provider.URL+"/mcp", provider.URL+"/old"))
	if _, err := m.GetAccessToken(t.Context(), srv.ID, provider.URL+"/mcp"); err == nil {
		t.Fatal("no error while the provider is down")
	}
	down = false
	if token, err := m.GetAccessToken(t.Context(), srv.ID, provider.URL+"/mcp"); err != nil || token != "NEW" {
		t.Errorf("the first call after the outage: %q, %v", token, err)
	}
	if now := stored(t, servers, srv.ID); !strings.Contains(now, "/new") || !strings.Contains(now, "NEW") {
		t.Errorf("stored: %s", now)
	}
}

func TestCallbackRequiresInitiatingUser(t *testing.T) {
	calls := 0
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = io.WriteString(w, `{"access_token":"invented"}`)
	}))
	defer provider.Close()
	_, m, srv := setup(t, "", `{"url":"https://s.example/mcp","auth":{"type":"oauth","client_id":"c","auth_url":"https://a.example/a","token_url":"`+provider.URL+`"}}`)
	var cfg store.RemoteConfig
	if err := json.Unmarshal(srv.Config, &cfg); err != nil {
		t.Fatal(err)
	}
	link, err := m.StartAuthFlow(srv.ID, &cfg, "first-admin")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.HandleCallback(t.Context(), u.Query().Get("state"), "code", "second-admin"); err == nil || calls != 0 {
		t.Fatalf("another user's callback: err=%v calls=%d", err, calls)
	}
}

func TestCachedCredentialsCannotSurviveStoredReplacement(t *testing.T) {
	servers, m, srv := setup(t, "", `{"url":"https://s.example/mcp","auth":{"type":"oauth","access_token":"invented-old","refresh_token":"old-refresh"}}`)
	if token, err := m.GetAccessToken(t.Context(), srv.ID, "https://s.example/mcp"); err != nil || token != "invented-old" {
		t.Fatal(token, err)
	}
	replacement := json.RawMessage(`{"url":"https://s.example/mcp","auth":{"type":"oauth","access_token":"invented-new"}}`)
	if err := servers.UpdateConfig(srv.ID, replacement); err != nil {
		t.Fatal(err)
	}
	// Simulate an older refresh completing after the edit invalidated its cache.
	m.mu.Lock()
	m.tokens[srv.ID] = (&TokenSet{AccessToken: "invented-old"}).bind(&store.RemoteConfig{URL: "https://s.example/mcp"})
	m.mu.Unlock()
	if token, err := m.GetAccessToken(t.Context(), srv.ID, "https://s.example/mcp"); err != nil || token != "invented-new" {
		t.Fatalf("current token = %q, %v", token, err)
	}
	if err := servers.UpdateConfig(srv.ID, json.RawMessage(`{"url":"https://s.example/mcp","auth":{"type":"oauth"}}`)); err != nil {
		t.Fatal(err)
	}
	if token, err := m.GetAccessToken(t.Context(), srv.ID, "https://s.example/mcp"); err == nil {
		t.Fatalf("removed token = %q", token)
	}
}
