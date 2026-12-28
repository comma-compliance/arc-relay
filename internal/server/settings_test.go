package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comma-compliance/arc-relay/internal/config"
	"github.com/comma-compliance/arc-relay/internal/oauth"
	"github.com/comma-compliance/arc-relay/internal/proxy"
	"github.com/comma-compliance/arc-relay/internal/store"
	"github.com/comma-compliance/arc-relay/internal/testutil"
)

const (
	envSecret  = "env-secret-value"
	pathSecret = "private_path_secret"
)

type relay struct {
	t       *testing.T
	s       *Server
	servers *store.ServerStore
	keys    map[string]string
	stdio   *store.Server
	http    *store.Server
}

func newRelay(t *testing.T) *relay {
	t.Helper()
	db := testutil.OpenTestFileDB(t)
	servers := store.NewServerStore(db, store.NewConfigEncryptor(""))
	users, profiles := store.NewUserStore(db), store.NewProfileStore(db)
	oauthTokens, sessions := store.NewOAuthTokenStore(db), store.NewSessionStore(db)
	tokens := oauth.NewManager(servers, "http://relay.example")

	// An address where nothing listens, so that every call fails with its URL.
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL + "/" + pathSecret
	dead.Close()

	r := &relay{t: t, servers: servers, keys: map[string]string{}}
	r.stdio = &store.Server{Name: "stdio-one", DisplayName: "One", ServerType: store.ServerTypeStdio,
		Config: json.RawMessage(`{"image":"x/y:1","env":{"API_KEY":"` + envSecret + `"}}`)}
	r.http = &store.Server{Name: "http-one", DisplayName: "Two", ServerType: store.ServerTypeHTTP,
		Config: json.RawMessage(`{"url":"` + deadURL + `"}`)}
	profile, err := profiles.Create("agents", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, srv := range []*store.Server{r.stdio, r.http} {
		if err := servers.Create(srv); err != nil {
			t.Fatal(err)
		}
		if err := profiles.SetPermission(profile.ID, srv.ID, "tool", "any"); err != nil {
			t.Fatal(err)
		}
		// Texts stored by an older version still hold the secrets.
		_ = servers.UpdateStatus(srv.ID, store.StatusError, "start failed with "+envSecret+" at "+deadURL)
		_ = servers.UpdateHealth(srv.ID, store.HealthUnhealthy, "Post \""+deadURL+"\": refused, "+envSecret)
	}
	for _, level := range []string{"read", "write", "admin"} {
		role, profileID := "user", &profile.ID
		if level == "admin" {
			role, profileID = "admin", nil
		}
		user, err := users.CreateWithAccessLevel(level, "password", role, level, profileID)
		if err != nil {
			t.Fatal(err)
		}
		if err := sessions.Create("session-"+level, user.ID, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if r.keys[level], _, err = users.CreateAPIKey(user.ID, level, nil); err != nil {
			t.Fatal(err)
		}
	}
	mgr := proxy.NewManager(servers, nil, tokens, nil)
	r.s = New(&config.Config{}, servers, users, mgr, tokens, store.NewAccessStore(db), profiles, nil, sessions, nil, nil,
		proxy.NewHealthMonitor(mgr, servers, 0), nil, oauthTokens, nil, nil, nil)
	if err := mgr.StartServer(t.Context(), r.http); err != nil {
		t.Fatal(err)
	}
	_ = servers.UpdateHealth(r.http.ID, store.HealthUnhealthy, "Post \""+deadURL+"\": refused")
	return r
}

func (r *relay) call(level, method, path, body string) *httptest.ResponseRecorder {
	r.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+r.keys[level])
	rec := httptest.NewRecorder()
	r.s.mux.ServeHTTP(rec, req)
	out := rec.Body.String()
	for _, secret := range []string{envSecret, pathSecret, `"config"`} {
		if strings.Contains(out, secret) {
			r.t.Errorf("%s %s %s answers with %s: %s", level, method, path, secret, out)
		}
	}
	return rec
}

func TestAPINeverReturnsSettings(t *testing.T) {
	r := newRelay(t)
	for level := range r.keys {
		if rec := r.call(level, "GET", "/api/servers", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), "stdio-one") {
			t.Errorf("%s list: %d %s", level, rec.Code, rec.Body)
		}
		for _, id := range []string{r.stdio.ID, r.http.ID} {
			if rec := r.call(level, "GET", "/api/servers/"+id, ""); rec.Code != 200 {
				t.Errorf("%s get: %d", level, rec.Code)
			}
			if rec := r.call(level, "POST", "/api/servers/"+id+"/health", ""); rec.Code != 200 {
				t.Errorf("%s health: %d", level, rec.Code)
			}
			r.call(level, "GET", "/api/servers/"+id+"/endpoints", "")
			r.call(level, "GET", "/api/servers/"+id+"/tool-audit", "")
			r.call(level, "POST", "/api/servers/"+id+"/enumerate", "")
		}
	}
}

func TestProxyErrorHidesAddress(t *testing.T) {
	r := newRelay(t)
	for level := range r.keys {
		rec := r.call(level, "POST", "/mcp/http-one", `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
		if !strings.Contains(rec.Body.String(), "proxy error") {
			t.Errorf("%s: %d %s", level, rec.Code, rec.Body)
		}
	}
	// What is stored for the log and the health page is clean as well.
	r.call("admin", "POST", "/api/servers/"+r.http.ID+"/health", "")
	srv, err := r.servers.Get(r.http.ID)
	if err != nil || strings.Contains(srv.HealthError, pathSecret) {
		t.Errorf("stored health error: %q, %v", srv.HealthError, err)
	}
}

func TestCreateAndUpdateKeepSettings(t *testing.T) {
	r := newRelay(t)
	rec := r.call("admin", "POST", "/api/servers", `{"name":"new-one","display_name":"N","server_type":"stdio","config":{"image":"a/b","env":{"K":"`+envSecret+`"}}}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	created, _ := r.servers.GetByName("new-one")
	if created == nil || !strings.Contains(string(created.Config), envSecret) {
		t.Fatal("the settings of a new server were not stored")
	}

	path := "/api/servers/" + r.stdio.ID
	stored := func() string { srv, _ := r.servers.Get(r.stdio.ID); return srv.DisplayName + " " + string(srv.Config) }

	// Read, rename, send back: the settings stay.
	var got map[string]any
	if err := json.Unmarshal(r.call("admin", "GET", path, "").Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	got["display_name"] = "Renamed"
	body, _ := json.Marshal(got)
	if rec := r.call("admin", "PUT", path, string(body)); rec.Code != 200 || !strings.HasPrefix(stored(), "Renamed ") || !strings.Contains(stored(), envSecret) {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body)
	}
	if rec := r.call("admin", "PUT", path, `{"name":"stdio-one","server_type":"stdio","status":"stopped","config":null}`); rec.Code != 200 || !strings.Contains(stored(), envSecret) {
		t.Fatalf("null config: %d", rec.Code)
	}
	// Stored settings never move to another type of server.
	if rec := r.call("admin", "PUT", path, `{"name":"stdio-one","server_type":"http"}`); rec.Code != 400 {
		t.Fatalf("type change without config: %d", rec.Code)
	}
	if rec := r.call("admin", "PUT", path, `{"name":"stdio-one","server_type":"stdio","status":"stopped","config":{"image":"c/d"}}`); rec.Code != 200 || strings.Contains(stored(), envSecret) || !strings.Contains(stored(), "c/d") {
		t.Fatalf("new config: %d", rec.Code)
	}
	if rec := r.call("write", "PUT", path, `{}`); rec.Code != 403 {
		t.Fatalf("write key may update: %d", rec.Code)
	}
}

const pingCall = `{"jsonrpc":"2.0","id":1,"method":"ping"}`

func (r *relay) add(name string, typ store.ServerType, cfg string) *store.Server {
	r.t.Helper()
	srv := &store.Server{Name: name, DisplayName: name, ServerType: typ, Config: json.RawMessage(cfg)}
	if err := r.servers.Create(srv); err != nil {
		r.t.Fatal(err)
	}
	r.call("admin", "POST", "/api/servers/"+srv.ID+"/start", "")
	return srv
}

// Stored OAuth tokens go to the address they were issued for and nowhere else.
func TestOAuthTokensStayWithTheirAddress(t *testing.T) {
	seen := make(chan string, 100)
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	defer good.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		seen <- req.Header.Get("Authorization") + string(body)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer other.Close()
	mine := `{"url":"` + good.URL + `","auth":{"type":"oauth","token_url":"` + good.URL + `/t","access_token":"` + envSecret + `","refresh_token":"` + envSecret + `-r"}}`
	theirs := `{"url":"` + other.URL + `","auth":{"type":"oauth","token_url":"` + other.URL + `/t"}}`

	r := newRelay(t)
	srv := r.add("oauth-one", store.ServerTypeRemote, mine)
	path := "/api/servers/" + srv.ID
	if rec := r.call("admin", "POST", "/mcp/oauth-one", pingCall); !strings.Contains(rec.Body.String(), `"result"`) {
		t.Fatalf("the rightful address gets no token: %s", rec.Body)
	}
	r.call("admin", "PUT", path, `{"name":"oauth-one","server_type":"remote","status":"stopped","config":`+theirs+`}`)
	r.call("admin", "POST", "/mcp/oauth-one", pingCall)
	r.call("admin", "POST", path+"/stop", "")
	r.call("admin", "POST", path+"/start", "")
	r.call("admin", "POST", "/mcp/oauth-one", pingCall)

	again := r.add("oauth-two", store.ServerTypeRemote, mine)
	r.call("admin", "POST", "/mcp/oauth-two", pingCall)
	r.call("admin", "DELETE", "/api/servers/"+again.ID, "")
	r.call("admin", "POST", "/api/servers", `{"id":"`+again.ID+`","name":"oauth-three","display_name":"x","server_type":"remote","config":`+theirs+`}`)
	if srv, _ := r.servers.Get(again.ID); srv != nil {
		t.Error("a client chose the ID of a new server")
	}
	time.Sleep(200 * time.Millisecond)
	for len(seen) > 0 {
		if got := <-seen; strings.Contains(got, envSecret) {
			t.Errorf("another address received %q", got)
		}
	}
}

// A server that repeats its key in an answer does not get it to the caller.
func TestUpstreamErrorsHideKeys(t *testing.T) {
	mode := make(chan string, 1)
	mode <- "text"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		m := <-mode
		mode <- m
		if m == "text" {
			_, _ = io.WriteString(w, "no such key "+envSecret)
			return
		}
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"no such key `+envSecret+`, use another","data":{"key":"`+envSecret+`"}}}`)
	}))
	defer up.Close()
	r := newRelay(t)
	for name, cfg := range map[string]string{
		"in-header": `{"url":"` + up.URL + `","auth":{"type":"bearer","token":"` + envSecret + `"}}`,
		"in-query":  `{"url":"` + up.URL + `/mcp?key=` + envSecret + `","auth":{"type":"private_url"}}`,
		"in-path":   `{"url":"` + up.URL + `/s/` + envSecret + `/mcp","auth":{"type":"private_url"}}`,
	} {
		srv := r.add(name, store.ServerTypeRemote, cfg)
		path := "/api/servers/" + srv.ID
		r.call("admin", "POST", path+"/enumerate", "")
		r.call("admin", "POST", path+"/health", "")
		// New settings do not uncover the old ones, which are still in use.
		for _, change := range []bool{false, true} {
			if change {
				r.call("admin", "PUT", path, `{"name":"`+name+`","server_type":"remote","status":"running","config":{"url":"x"}}`)
			}
			for _, m := range []string{"text", "rpc"} {
				<-mode
				mode <- m
				rec := r.call("admin", "POST", "/mcp/"+name, pingCall)
				if m == "rpc" && !strings.Contains(rec.Body.String(), "use another") {
					t.Errorf("the server's own message was lost: %s", rec.Body)
				}
			}
			<-mode
			mode <- "text"
			r.call("admin", "GET", path, "")
			r.call("admin", "GET", path+"/endpoints", "")
		}
	}
}

func TestWebPagesOfNonAdminsHideSettings(t *testing.T) {
	r := newRelay(t)
	r.call("admin", "POST", "/api/servers/"+r.http.ID+"/enumerate", "")
	for _, path := range []string{"/", "/servers/" + r.http.ID, "/servers/" + r.stdio.ID, "/servers/" + r.http.ID + "/edit"} {
		req := httptest.NewRequest("GET", path, nil)
		req.AddCookie(&http.Cookie{Name: "session", Value: "session-read"})
		rec := httptest.NewRecorder()
		r.s.mux.ServeHTTP(rec, req)
		if strings.Contains(rec.Body.String(), envSecret) || strings.Contains(rec.Body.String(), pathSecret) {
			t.Errorf("%s shows settings to a non-admin", path)
		}
	}
}

// A token refreshed while an update arrives is not overwritten, and a client
// cannot use the error text to test guesses.
func TestUpdateWithoutConfigLeavesStoredSettings(t *testing.T) {
	r := newRelay(t)
	srv := r.add("slow", store.ServerTypeRemote, `{"url":"http://127.0.0.1:1","auth":{"type":"none"}}`)
	body, feed := io.Pipe()
	done := make(chan string)
	go func() {
		req := httptest.NewRequest("PUT", "/api/servers/"+srv.ID, body)
		req.Header.Set("Authorization", "Bearer "+r.keys["admin"])
		rec := httptest.NewRecorder()
		r.s.mux.ServeHTTP(rec, req)
		done <- rec.Body.String()
	}()
	_, _ = io.WriteString(feed, `{"name":"slow","server_type":"remote","error_msg":"my guess",`)
	time.Sleep(100 * time.Millisecond)
	if err := r.servers.UpdateConfig(srv.ID, json.RawMessage(`{"url":"http://127.0.0.1:1","auth":{"token":"rotated"}}`)); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(feed, `"status":"running"}`)
	_ = feed.Close()
	if out := <-done; strings.Contains(out, "guess") {
		t.Errorf("the client's error text came back: %s", out)
	}
	if now, _ := r.servers.Get(srv.ID); !strings.Contains(string(now.Config), "rotated") {
		t.Errorf("the refreshed token was overwritten: %s", now.Config)
	}
}
