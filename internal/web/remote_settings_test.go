package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/comma-compliance/arc-relay/internal/oauth"
	"github.com/comma-compliance/arc-relay/internal/store"
	"github.com/comma-compliance/arc-relay/internal/testutil"
)

func TestEditKeepsOAuthTokensOnlyForSameAuthority(t *testing.T) {
	for _, change := range []string{"display-name", "server-url", "token-url", "client-id", "auth-type"} {
		t.Run(change, func(t *testing.T) {
			h, _, user := newTestHandlers(t)
			h.servers = store.NewServerStore(testutil.OpenTestDB(t), store.NewConfigEncryptor(""))
			srv := &store.Server{Name: "invented", DisplayName: "Invented", ServerType: store.ServerTypeRemote,
				Config: json.RawMessage(`{"url":"https://server.example/mcp","auth":{"type":"oauth","client_id":"client","auth_url":"https://issuer.example/auth","token_url":"https://issuer.example/token","access_token":"invented-access","refresh_token":"invented-refresh"}}`)}
			if err := h.servers.Create(srv); err != nil {
				t.Fatal(err)
			}
			form := url.Values{"name": {"invented"}, "display_name": {"Renamed"}, "server_type": {"remote"}, "remote_url": {"https://server.example/mcp"}, "remote_auth_type": {"oauth"}, "oauth_client_id": {"client"}, "oauth_auth_url": {"https://issuer.example/auth"}, "oauth_token_url": {"https://issuer.example/token"}}
			switch change {
			case "server-url":
				form.Set("remote_url", "https://other.example/mcp")
			case "token-url":
				form.Set("oauth_token_url", "https://other.example/token")
			case "client-id":
				form.Set("oauth_client_id", "other")
			case "auth-type":
				form.Set("remote_auth_type", "none")
			}
			req := httptest.NewRequest("POST", "/servers/"+srv.ID+"/edit", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(setUser(req.Context(), user))
			rec := httptest.NewRecorder()
			h.handleServerEdit(rec, req, srv.ID)
			if rec.Code != http.StatusFound {
				t.Fatalf("edit = %d", rec.Code)
			}
			now, err := h.servers.Get(srv.ID)
			if err != nil {
				t.Fatal(err)
			}
			kept := strings.Contains(string(now.Config), "invented-access") || strings.Contains(string(now.Config), "invented-refresh")
			if kept != (change == "display-name") {
				t.Fatalf("%s kept credentials: %v", change, kept)
			}
		})
	}
}

// The form keeps the note that a token address was discovered. An address
// typed over it counts as entered.
func TestEditKeepsDiscoveredTokenAddress(t *testing.T) {
	w := newWebRelay(t)
	srv := &store.Server{Name: "invented", DisplayName: "Invented", ServerType: store.ServerTypeRemote,
		Config: json.RawMessage(`{"url":"https://server.example/mcp","auth":{"type":"oauth","client_id":"client","auth_url":"https://issuer.example/auth","token_url":"https://issuer.example/token","discovered_token_url":"https://issuer.example/token"}}`)}
	if err := w.h.servers.Create(srv); err != nil {
		t.Fatal(err)
	}
	path := "/servers/" + srv.ID + "/edit"
	if page := w.get(path).Body.String(); !strings.Contains(page, `name="oauth_discovered_token_url" value="https://issuer.example/token"`) {
		t.Fatal("the page does not carry the discovered address")
	}
	for tokenURL, want := range map[string]bool{"https://issuer.example/token": true, "https://sign-in.internal.example/token": false} {
		form := url.Values{"name": {"invented"}, "display_name": {"Renamed"}, "server_type": {"remote"}, "remote_url": {"https://server.example/mcp"}, "remote_auth_type": {"oauth"}, "oauth_client_id": {"other-client"}, "oauth_auth_url": {"https://issuer.example/auth"}, "oauth_token_url": {tokenURL}, "oauth_discovered_token_url": {"https://issuer.example/token"}}
		if rec := w.form(path, form); rec.Code != http.StatusFound {
			t.Fatalf("edit = %d", rec.Code)
		}
		now, err := w.h.servers.Get(srv.ID)
		if err != nil {
			t.Fatal(err)
		}
		var cfg store.RemoteConfig
		if err := json.Unmarshal(now.Config, &cfg); err != nil {
			t.Fatal(err)
		}
		if got := cfg.Auth.TokenURLDiscovered(); got != want {
			t.Errorf("%s discovered = %v, want %v", tokenURL, got, want)
		}
	}
}

func TestPartialDiscoveryKeepsTokenAddressOrigin(t *testing.T) {
	disc := &oauth.OAuthDiscovery{AuthURL: "https://new.example/auth", TokenURL: "https://new.example/token"}
	for _, tt := range []struct {
		name, tokenURL, noted, want string
		discovered                  bool
	}{
		{"new server", "", "", "https://new.example/token", true},
		{"discovered before", "https://old.example/token", "https://old.example/token", "https://old.example/token", true},
		{"entered by an administrator", "https://10.0.0.8/token", "", "https://10.0.0.8/token", false},
	} {
		auth := store.RemoteAuth{TokenURL: tt.tokenURL, DiscoveredTokenURL: tt.noted}
		fillDiscovered(&auth, disc)
		if auth.AuthURL != disc.AuthURL || auth.TokenURL != tt.want || auth.TokenURLDiscovered() != tt.discovered {
			t.Errorf("%s: %+v, discovered %v", tt.name, auth, auth.TokenURLDiscovered())
		}
	}
}
