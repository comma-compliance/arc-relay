package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/comma-compliance/arc-relay/internal/mcp"
	"github.com/comma-compliance/arc-relay/internal/store"
)

// addAnswering adds a running server that answers every call and counts them.
func (r *relay) addAnswering(name string) (*store.Server, chan string) {
	r.t.Helper()
	seen := make(chan string, 100)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		if strings.Contains(string(body), "tools/call") {
			seen <- string(body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	r.t.Cleanup(up.Close)
	return r.add(name, store.ServerTypeRemote, `{"url":"`+up.URL+`","auth":{"type":"none"}}`), seen
}

// The web UI offers "None (legacy tier-based access)" for a user. Such users
// keep calling tools up to their access level, on every server, and nothing else.
func TestUsersWithoutProfileKeepTierAccess(t *testing.T) {
	r := newRelay(t)
	db := r.s.oauthTokenStore.DB()
	tiers := store.NewAccessStore(db)
	srv, seen := r.addAnswering("answering")
	for _, tier := range []string{"read", "write", "admin"} {
		if err := tiers.SetTier(srv.ID, "tool", tier+"-tool", tier); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		level   string
		allowed map[string]bool
	}{
		{"read", map[string]bool{"read": true}},
		{"write", map[string]bool{"read": true, "write": true}},
		// An administrator level without the role counts as write.
		{"admin", map[string]bool{"read": true, "write": true}},
	} {
		user, err := r.s.users.CreateWithAccessLevel("legacy-"+tc.level, "password", "user", tc.level, nil)
		if err != nil {
			t.Fatal(err)
		}
		// Rows of an older version may still hold the administrator level.
		if _, err := db.Exec(`UPDATE users SET access_level = ? WHERE id = ?`, tc.level, user.ID); err != nil {
			t.Fatal(err)
		}
		key := "legacy-" + tc.level
		if r.keys[key], _, err = r.s.users.CreateAPIKey(user.ID, key, nil); err != nil {
			t.Fatal(err)
		}
		if rec := r.call(key, "POST", "/mcp/answering", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`); rec.Code != 200 {
			t.Errorf("%s initialize = %d %s", key, rec.Code, rec.Body)
		}
		for _, tier := range []string{"read", "write", "admin"} {
			for _, id := range []string{`"id":1,`, ``} {
				rec := r.call(key, "POST", "/mcp/answering", `{"jsonrpc":"2.0",`+id+`"method":"tools/call","params":{"name":"`+tier+`-tool"}}`)
				reached := len(seen) > 0
				for len(seen) > 0 {
					<-seen
				}
				// A tool call without an id never reaches the server.
				want := tc.allowed[tier] && id != ""
				if reached != want {
					t.Errorf("%s calls %s-tool (id %q): reached the server = %v, want %v (%d %s)", key, tier, id, reached, want, rec.Code, rec.Body)
				}
			}
		}
		// Tool access is all they have: no server metadata and no management.
		if rec := r.call(key, "GET", "/api/servers/"+srv.ID, ""); rec.Code != http.StatusNotFound {
			t.Errorf("%s reads the server = %d", key, rec.Code)
		}
		if rec := r.call(key, "POST", "/api/servers/"+srv.ID+"/stop", ""); rec.Code != http.StatusForbidden {
			t.Errorf("%s stops the server = %d", key, rec.Code)
		}
	}
}

// A profile allows endpoints by name. The name that is checked must be the one
// that the server behind the relay will act on.
func TestPermissionCheckReadsTheNameTheServerUses(t *testing.T) {
	r := newRelay(t)
	srv, seen := r.addAnswering("answering")
	user, err := r.s.users.ValidateAPIKey(r.keys["read"])
	if err != nil {
		t.Fatal(err)
	}
	if err := store.NewProfileStore(r.s.oauthTokenStore.DB()).SetPermission(*user.ProfileID, srv.ID, "tool", "permitted"); err != nil {
		t.Fatal(err)
	}
	call := func(params string) (int, *httptest.ResponseRecorder) {
		rec := r.call("read", "POST", "/mcp/answering", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":`+params+`}`)
		n := len(seen)
		for len(seen) > 0 {
			<-seen
		}
		return n, rec
	}
	if n, rec := call(`{"name":"permitted","arguments":{"name":"other"}}`); n != 1 {
		t.Fatalf("permitted call: %d %s", rec.Code, rec.Body)
	}
	refused := []string{
		`{"name":"other"}`,
		`{"name":"other","NAME":"permitted"}`,
		`{"name":"other","Name":5}`,
		`{"name":"other","name":"permitted"}`,
		`{"Name":"permitted"}`,
		`{"name":""}`,
		`{"name":["other"]}`,
		`{}`,
		`[]`,
		`null`,
	}
	for _, params := range refused {
		if n, rec := call(params); n != 0 || rec.Code != 200 || !strings.Contains(rec.Body.String(), "access denied") {
			t.Errorf("params %s reached the server %d times: %d %s", params, n, rec.Code, rec.Body)
		}
	}
}

// Completions give out values of a prompt, so they need its permission.
func TestCompletionNeedsThePermissionOfItsPrompt(t *testing.T) {
	for params, want := range map[string]struct {
		endpointType, name string
	}{
		`{"ref":{"type":"ref/prompt","name":"report"},"argument":{"name":"a","value":""}}`: {"prompt", "report"},
		`{"ref":{"type":"ref/resource","uri":"file:///{path}"}}`:                           {"", ""},
		`{"ref":{"type":"ref/prompt"}}`:                                                    {"prompt", ""},
		`{"ref":{"type":"ref/other","name":"report"}}`:                                     {"completion", ""},
		`{"ref":{"type":"ref/prompt","name":"a","Name":"b"}}`:                              {"prompt", ""},
		`{"ref":{"name":"a"}}`:                                                             {"completion", ""},
		`{"ref":{},"ref":{"type":"ref/prompt","name":"a"}}`:                                {"completion", ""},
		`{}`: {"completion", ""},
	} {
		if kind, name := permissionTarget("completion/complete", json.RawMessage(params)); kind != want.endpointType || name != want.name {
			t.Errorf("%s needs %q %q, want %q %q", params, kind, name, want.endpointType, want.name)
		}
	}

	r := newRelay(t)
	srv, _ := r.addAnswering("answering")
	user, err := r.s.users.ValidateAPIKey(r.keys["read"])
	if err != nil {
		t.Fatal(err)
	}
	if err := store.NewProfileStore(r.s.oauthTokenStore.DB()).SetPermission(*user.ProfileID, srv.ID, "prompt", "permitted"); err != nil {
		t.Fatal(err)
	}
	if rec := r.call("read", "POST", "/mcp/answering", `{"jsonrpc":"2.0","id":1,"method":"completion/complete","params":{"ref":{"type":"ref/resource","uri":"file:///{path}"}}}`); strings.Contains(rec.Body.String(), "access denied") {
		t.Errorf("completion for a resource template: %s", rec.Body)
	}
	for name, allowed := range map[string]bool{"permitted": true, "other": false} {
		rec := r.call("read", "POST", "/mcp/answering", `{"jsonrpc":"2.0","id":1,"method":"completion/complete","params":{"ref":{"type":"ref/prompt","name":"`+name+`"}}}`)
		if strings.Contains(rec.Body.String(), "access denied") == allowed {
			t.Errorf("completion for %s: %s", name, rec.Body)
		}
	}
}

// Most tool failures arrive as a result, not as a JSON-RPC error.
func TestToolErrorResultsHideKeys(t *testing.T) {
	const headerKey, listKey = "inner-key-0123456789", "json-key-0123456789"
	results := make(chan string, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		result := `{}`
		if strings.Contains(string(body), "tools/call") || strings.Contains(string(body), "tasks/result") {
			result = <-results
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":`+result+`}`)
	}))
	defer up.Close()
	r := newRelay(t)
	r.add("failing", store.ServerTypeRemote, `{"url":"`+up.URL+`","auth":{"type":"bearer","token":"`+envSecret+`"},
		"env":{"A":"Bearer `+headerKey+`","B":"{\"Authorization\":\"Bearer `+listKey+`\"}","C":"content","D":"resource","E":"assistant","F":"300000"}}`)
	method := "tools/call"
	call := func(result string) string {
		results <- result
		// call reports every answer that holds the key.
		return r.call("admin", "POST", "/mcp/failing", `{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":{"name":"x"}}`).Body.String()
	}
	out := call(`{"isError":true,"content":[{"type":"text","text":"refused ` + envSecret + `, try later"}],"structuredContent":{"code":12345678901234567890}}`)
	for _, kept := range []string{"refused [redacted], try later", `"isError":true`, "12345678901234567890"} {
		if !strings.Contains(out, kept) {
			t.Errorf("the tool's error lost %s: %s", kept, out)
		}
	}
	// A key inside a longer setting is found, and the result stays a valid one.
	out = call(`{"isError":true,"content":[{"type":"resource","annotations":{"audience":["assistant"]},"resource":{"uri":"a:b","text":"bad ` + headerKey + ` and ` + listKey + `"}}],"structuredContent":{"timeout":300000}}`)
	if strings.Contains(out, headerKey) || strings.Contains(out, listKey) {
		t.Errorf("a key inside a longer setting is shown: %s", out)
	}
	for _, kept := range []string{`"content":[`, `"type":"resource"`, `"audience":["assistant"]`, `"resource":{`, `"timeout":300000`} {
		if !strings.Contains(out, kept) {
			t.Errorf("the result lost %s: %s", kept, out)
		}
	}
	method = "tasks/result"
	call(`{"isError":true,"content":[{"type":"text","text":"refused ` + envSecret + `"}]}`)
	method = "tools/call"
	// A normal result passes unchanged.
	if out := call(`{"z":1,"content":[{"type":"text","text":"fine"}],"a":2}`); !strings.Contains(out, `{"z":1,"content":[{"type":"text","text":"fine"}],"a":2}`) {
		t.Errorf("a normal result was changed: %s", out)
	}
}

// The links of the error "URL elicitation required" must stay usable.
func TestElicitationLinksStayUsable(t *testing.T) {
	const link = "https://auth.example.com/connect?id=1"
	srv := &store.Server{ID: "x", Config: json.RawMessage(`{"env":{"BASE":"https://auth.example.com/connect","K":"` + envSecret + `"}}`)}
	r := newRelay(t)
	data := json.RawMessage(`{"elicitations":[{"url":"` + link + `"}]}`)
	got := r.s.cleanUpstreamError(&mcp.RPCError{Code: errCodeURLElicitation, Message: "sign in, not " + envSecret, Data: data}, srv, nil)
	if string(got.Data) != string(data) || strings.Contains(got.Message, envSecret) {
		t.Errorf("elicitation error: %s %s", got.Message, got.Data)
	}
	if got := r.s.cleanUpstreamError(&mcp.RPCError{Code: -1, Data: json.RawMessage(`"` + envSecret + `"`)}, srv, nil); strings.Contains(string(got.Data), envSecret) {
		t.Errorf("other error: %s", got.Data)
	}
}
