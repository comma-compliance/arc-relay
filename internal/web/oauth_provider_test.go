package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comma-compliance/arc-relay/internal/config"
	"github.com/comma-compliance/arc-relay/internal/middleware"
	"github.com/comma-compliance/arc-relay/internal/oauth"
	"github.com/comma-compliance/arc-relay/internal/store"
	"github.com/comma-compliance/arc-relay/internal/testutil"
)

const (
	testVerifier = "made-up-verifier-that-is-long-enough-for-pkce-0"
	testReturn   = "https://client.example/callback"
)

// webRelay is the web part of a relay with one signed-in admin.
type webRelay struct {
	t       *testing.T
	h       *Handlers
	mux     *http.ServeMux
	db      *store.DB
	user    *store.User
	session string
}

func newWebRelay(t *testing.T) *webRelay {
	t.Helper()
	db := testutil.OpenTestFileDB(t)
	crypto := store.NewConfigEncryptor("test-encryption-key")
	servers, users := store.NewServerStore(db, crypto), store.NewUserStore(db)
	sessions := store.NewSessionStore(db)
	mwStore := store.NewMiddlewareStore(db, crypto)
	cfg := &config.Config{}
	cfg.Server.BaseURL = "https://relay.example"
	h := NewHandlers(cfg, servers, users, nil, oauth.NewManager(servers, cfg.PublicBaseURL()), store.NewAccessStore(db),
		store.NewProfileStore(db), store.NewRequestLogStore(db), sessions, mwStore, middleware.NewRegistry(mwStore, nil),
		nil, store.NewInviteStore(db), store.NewOAuthTokenStore(db), nil, nil, nil)
	user, err := users.Create("alex", "made-up-password", "admin")
	if err != nil {
		t.Fatal(err)
	}
	w := &webRelay{t: t, h: h, mux: http.NewServeMux(), db: db, user: user, session: "made-up-session"}
	if err := sessions.Create(w.session, user.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	h.RegisterRoutes(w.mux)
	return w
}

func (w *webRelay) do(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	w.mux.ServeHTTP(rec, req)
	return rec
}

func (w *webRelay) get(path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: w.session})
	return w.do(req)
}

func (w *webRelay) form(path string, form url.Values) *httptest.ResponseRecorder {
	form.Set("csrf_token", w.h.csrfToken(w.session))
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "session", Value: w.session})
	return w.do(req)
}

func (w *webRelay) json(path string, body any) *httptest.ResponseRecorder {
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(b)))
	req.Header.Set("X-CSRF-Token", w.h.csrfToken(w.session))
	req.AddCookie(&http.Cookie{Name: "session", Value: w.session})
	return w.do(req)
}

func (w *webRelay) token(form url.Values) (int, map[string]any) {
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := w.do(req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// client stores a client directly, the way one registered with an older
// version is stored.
func (w *webRelay) client(redirectURI string) string {
	w.t.Helper()
	if err := w.h.oauthProv.clientStore.Create("client-1", "", "Example Client", "none", []string{redirectURI}); err != nil {
		w.t.Fatal(err)
	}
	return "client-1"
}

func authorizeParams(clientID, redirectURI string) url.Values {
	return url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirectURI}, "state": {"s1"},
		"code_challenge": {oauth.ComputeCodeChallenge(testVerifier)}, "code_challenge_method": {"S256"},
	}
}

// approve runs the approval and returns the code sent to the client.
func (w *webRelay) approve(form url.Values) string {
	w.t.Helper()
	form.Set("action", "approve")
	rec := w.form("/oauth/authorize", form)
	target, _ := url.Parse(strings.TrimPrefix(rec.Header().Get("Refresh"), "1;url="))
	if target == nil || target.Query().Get("code") == "" {
		w.t.Fatalf("no code in answer %d, Refresh %q", rec.Code, rec.Header().Get("Refresh"))
	}
	return target.Query().Get("code")
}

var redirectURITests = []struct {
	uri string
	ok  bool
}{
	{"https://client.example/callback", true},
	{"https://client.example:8443/cb?x=1", true},
	{"http://localhost:3118/callback", true},
	{"http://127.0.0.1:49152/callback", true},
	{"http://[::1]:49152/callback", true},
	{"cursor://anysphere.cursor-retrieval/oauth/callback", true},
	{"vscode://vscode.github-authentication/did-authenticate", true},
	{"com.example.app:/oauth2redirect", true},

	{"", false},
	{"/callback", false},
	{"//client.example/callback", false},
	{`\\client.example\callback`, false},
	{"http://client.example/callback", false},
	{"http://localhost.client.example/callback", false},
	{"https:/callback", false},
	{"https:client.example", false},
	{"https://localhost@client.example/callback", false},
	{"https://client.example/callback#part", false},
	{"https://client.example/call back", false},
	{"https://client.example/\ncallback", false},
	{"javascript:void(0)", false},
	{"JavaScript:void(0)", false},
	{" javascript:void(0)", false},
	{"java\tscript:void(0)", false},
	{"javascript://client.example/%0avoid(0)", false},
	{"data:text/html,hello", false},
	{"vbscript:x", false},
	{"file:///tmp/x", false},
	{"blob:https://client.example/1", false},
	{"view-source:https://client.example/", false},
	{"about:blank", false},
	{"intent://x#Intent;end", false},
}

func TestRegisterChecksRedirectURIs(t *testing.T) {
	w := newWebRelay(t)
	for _, tt := range redirectURITests {
		rec := w.json("/register", map[string]any{"client_name": "Example", "redirect_uris": []string{testReturn, tt.uri}})
		want := http.StatusBadRequest
		if tt.ok {
			want = http.StatusCreated
		}
		if rec.Code != want {
			t.Errorf("register %q: status %d, want %d", tt.uri, rec.Code, want)
		}
	}
}

// Clients registered with an older version can hold any address, so the
// consent page and the approval check it again.
func TestAuthorizeRefusesStoredBadRedirectURI(t *testing.T) {
	for _, uri := range []string{"javascript:void(0)", "//client.example/callback", "data:text/html,hello"} {
		w := newWebRelay(t)
		params := authorizeParams(w.client(uri), uri)
		page := w.get("/oauth/authorize?" + params.Encode()).Body.String()
		if strings.Contains(page, `value="approve"`) {
			t.Errorf("%q: consent page offers approval", uri)
		}
		for _, action := range []string{"approve", "deny"} {
			params.Set("action", action)
			rec := w.form("/oauth/authorize", params)
			if loc := rec.Header().Get("Location"); loc != "" {
				t.Errorf("%q: %s redirects to %q", uri, action, loc)
			}
			if body := rec.Body.String(); !strings.Contains(body, "Invalid redirect_uri") {
				t.Errorf("%q: %s is accepted", uri, action)
			}
		}
	}
}

func TestConsentPageShowsDestination(t *testing.T) {
	w := newWebRelay(t)
	page := w.get("/oauth/authorize?" + authorizeParams(w.client(testReturn), testReturn).Encode()).Body.String()
	if !strings.Contains(page, "<strong>client.example</strong>") {
		t.Error("consent page does not name the host that receives the sign-in")
	}
	if strings.Contains(page, "After you approve, Claude") {
		t.Error("consent page names Claude for any client")
	}
}

func TestApprovalPageHasNoScriptRedirect(t *testing.T) {
	w := newWebRelay(t)
	params := authorizeParams(w.client(testReturn), testReturn)
	params.Set("action", "approve")
	rec := w.form("/oauth/authorize", params)
	if !strings.HasPrefix(rec.Header().Get("Refresh"), "1;url="+testReturn+"?code=") {
		t.Errorf("Refresh = %q", rec.Header().Get("Refresh"))
	}
	if strings.Contains(rec.Body.String(), "location.replace") {
		t.Error("approval page navigates by script")
	}
}

func TestApprovalNeedsPKCE(t *testing.T) {
	for name, change := range map[string]func(url.Values){
		"no challenge":    func(v url.Values) { v.Del("code_challenge") },
		"short challenge": func(v url.Values) { v.Set("code_challenge", "abc") },
		"plain method":    func(v url.Values) { v.Set("code_challenge_method", "plain") },
		"no method":       func(v url.Values) { v.Del("code_challenge_method") },
	} {
		w := newWebRelay(t)
		params := authorizeParams(w.client(testReturn), testReturn)
		change(params)
		params.Set("action", "approve")
		rec := w.form("/oauth/authorize", params)
		if !strings.Contains(rec.Body.String(), "PKCE") || rec.Header().Get("Refresh") != "" {
			t.Errorf("%s: approval accepted", name)
		}
	}
}

func TestScopeIsAlwaysMCP(t *testing.T) {
	w := newWebRelay(t)
	params := authorizeParams(w.client(testReturn), testReturn)
	params.Set("scope", "admin everything")
	code := w.approve(params)
	status, out := w.token(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {"client-1"},
		"redirect_uri": {testReturn}, "code_verifier": {testVerifier}})
	if status != http.StatusOK || out["scope"] != "mcp" {
		t.Errorf("token answer %d with scope %v, want mcp", status, out["scope"])
	}
}

func (w *webRelay) refreshToken(clientID string) string {
	w.t.Helper()
	raw, err := w.h.mintRefreshToken(w.user.ID, clientID, "mcp", "")
	if err != nil {
		w.t.Fatal(err)
	}
	return raw
}

func TestRefreshTokenWorksOnce(t *testing.T) {
	w := newWebRelay(t)
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {w.client(testReturn)}}
	for round := 0; round < 20; round++ {
		form.Set("refresh_token", w.refreshToken("client-1"))
		body := form.Encode()
		var mu sync.Mutex
		var wg sync.WaitGroup
		start, good := make(chan struct{}), 0
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				values, _ := url.ParseQuery(body)
				if status, _ := w.token(values); status == http.StatusOK {
					mu.Lock()
					good++
					mu.Unlock()
				}
			}()
		}
		close(start)
		wg.Wait()
		if good != 1 {
			t.Fatalf("round %d: token redeemed %d times, want 1", round, good)
		}
	}
}

func TestRefreshChecksClient(t *testing.T) {
	w := newWebRelay(t)
	rec := w.json("/register", map[string]any{"redirect_uris": []string{testReturn}, "token_endpoint_auth_method": "client_secret_post"})
	var reg map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &reg)
	id, secret := reg["client_id"].(string), reg["client_secret"].(string)

	for name, tt := range map[string]struct {
		clientID, secret string
		want             int
	}{
		"right secret":           {id, secret, http.StatusOK},
		"wrong secret":           {id, "wrong", http.StatusUnauthorized},
		"no secret":              {id, "", http.StatusUnauthorized},
		"no client, no secret":   {"", "", http.StatusUnauthorized},
		"another client's token": {w.clientOnce(), "", http.StatusBadRequest},
	} {
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {w.refreshToken(id)}}
		if tt.clientID != "" {
			form.Set("client_id", tt.clientID)
		}
		if tt.secret != "" {
			form.Set("client_secret", tt.secret)
		}
		if status, _ := w.token(form); status != tt.want {
			t.Errorf("%s: status %d, want %d", name, status, tt.want)
		}
	}
}

func (w *webRelay) clientOnce() string {
	if w.h.oauthProv.clientStore.Get("client-1") == nil {
		w.client(testReturn)
	}
	return "client-1"
}

func TestMustChangePasswordComesFirst(t *testing.T) {
	w := newWebRelay(t)
	if err := w.h.users.SetMustChangePassword(w.user.ID, true); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/oauth/authorize?" + authorizeParams(w.client(testReturn), testReturn).Encode(), "/auth/device?code=ABCD-2345"} {
		if loc := w.get(path).Header().Get("Location"); loc != "/account/password" {
			t.Errorf("%s: Location = %q, want /account/password", path, loc)
		}
	}
}

func TestOpenEndpointsAreLimited(t *testing.T) {
	w := newWebRelay(t)
	for path, body := range map[string]string{
		"/register":        `{"redirect_uris":["https://client.example/callback"]}`,
		"/api/auth/device": ``,
	} {
		limited := func(addr string) bool {
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
			req.RemoteAddr = addr
			return w.do(req).Code == http.StatusTooManyRequests
		}
		if limited("203.0.113.5:1000") {
			t.Errorf("%s: first request is limited", path)
		}
		hit := false
		for i := 0; i < 200 && !hit; i++ {
			hit = limited("203.0.113.5:1000")
		}
		if !hit {
			t.Errorf("%s: 200 requests from one address are not limited", path)
		}
		if limited("203.0.113.6:1000") {
			t.Errorf("%s: another address is limited too", path)
		}
	}
}

func TestRegisterLimitsSize(t *testing.T) {
	w := newWebRelay(t)
	many := make([]string, 50)
	for i := range many {
		many[i] = testReturn
	}
	for name, body := range map[string]map[string]any{
		"many addresses": {"redirect_uris": many},
		"long address":   {"redirect_uris": []string{testReturn + strings.Repeat("a", 5000)}},
		"large body":     {"redirect_uris": []string{testReturn}, "extra": strings.Repeat("a", 1<<20)},
		"long name":      {"redirect_uris": []string{testReturn}, "client_name": strings.Repeat("a", 5000)},
	} {
		if rec := w.json("/register", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", name, rec.Code)
		}
	}
}

// The page says which tool servers the sign-in is for, and the tokens, also
// after a refresh, are for the same.
func TestSignInNamesItsServer(t *testing.T) {
	for resource, want := range map[string]string{
		"https://relay.example/mcp/files": "the MCP server <strong>files</strong>",
		"https://relay.example":           "<strong>all</strong> your MCP servers",
		"":                                "<strong>all</strong> your MCP servers",
	} {
		w := newWebRelay(t)
		params := authorizeParams(w.client(testReturn), testReturn)
		params.Set("resource", resource)
		if page := w.get("/oauth/authorize?" + params.Encode()).Body.String(); !strings.Contains(page, want) {
			t.Errorf("%q: the page does not say %q", resource, want)
		}
		_, out := w.token(url.Values{"grant_type": {"authorization_code"}, "code": {w.approve(params)}, "client_id": {"client-1"},
			"redirect_uri": {testReturn}, "code_verifier": {testVerifier}})
		for _, step := range []string{"first", "refreshed"} {
			raw, _ := out["access_token"].(string)
			user, got, err := w.h.oauthProv.tokenStore.Validate(raw)
			if err != nil || user == nil || got != resource {
				t.Errorf("%s token for %q is for %q, %v", step, resource, got, err)
			}
			refresh, _ := out["refresh_token"].(string)
			_, out = w.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {"client-1"}})
		}
	}
}

// A sign-in for another address is refused, on the page and at the approval.
func TestSignInForAnotherAddressIsRefused(t *testing.T) {
	w := newWebRelay(t)
	params := authorizeParams(w.client(testReturn), testReturn)
	params.Set("resource", "https://other.example/mcp/files")
	if page := w.get("/oauth/authorize?" + params.Encode()).Body.String(); !strings.Contains(page, "for another address") || strings.Contains(page, `value="approve"`) {
		t.Error("the page offers the approval")
	}
	params.Set("action", "approve")
	if rec := w.form("/oauth/authorize", params); rec.Header().Get("Refresh") != "" || !strings.Contains(rec.Body.String(), "for another address") {
		t.Errorf("approved, Refresh %q", rec.Header().Get("Refresh"))
	}
}

// A client that uses its sign-in on another server gets invalid_grant at the
// refresh, which makes it ask for a new sign-in. The first sign-in stays usable.
func TestRefreshForAnotherServerAsksForNewSignIn(t *testing.T) {
	const files, mail = "https://relay.example/mcp/files", "https://relay.example/mcp/mail"
	for _, tt := range []struct {
		approved, requested string
		ok                  bool
	}{
		{files, files, true},
		{files, files + "/", true},
		{files, "", true},
		{files, mail, false},
		{files, "https://relay.example", false},
		{files, "https://other.example/mcp/files", false},
		{"", mail, true},
		{"https://relay.example", mail, true},
		{"https://other.example/mcp/files", "", false}, // approved by an older version
	} {
		w := newWebRelay(t)
		raw, err := w.h.mintRefreshToken(w.user.ID, w.client(testReturn), "mcp", tt.approved)
		if err != nil {
			t.Fatal(err)
		}
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {raw}, "client_id": {"client-1"}}
		if tt.requested != "" {
			form.Set("resource", tt.requested)
		}
		status, out := w.token(form)
		if (status == http.StatusOK) != tt.ok || (!tt.ok && out["error"] != "invalid_grant") {
			t.Errorf("%q for %q = %d %v, want ok %v", tt.approved, tt.requested, status, out["error"], tt.ok)
		}
		if used := w.h.oauthProv.refreshStore.Get(raw) == nil; used != tt.ok {
			t.Errorf("%q for %q: refresh token used up = %v", tt.approved, tt.requested, used)
		}
		if tt.ok {
			access, _ := out["access_token"].(string)
			if _, got, _ := w.h.oauthProv.tokenStore.Validate(access); got != tt.approved {
				t.Errorf("%q for %q gives a token for %q", tt.approved, tt.requested, got)
			}
		}
	}
}
