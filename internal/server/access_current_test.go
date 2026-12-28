package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comma-compliance/arc-relay/internal/store"
)

func bearerCall(r *relay, token, method, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(`not-json`))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	r.s.mux.ServeHTTP(rec, req)
	return rec
}

func TestManagementUsesCurrentRole(t *testing.T) {
	r := newRelay(t)
	user, err := r.s.users.ValidateAPIKey(r.keys["admin"])
	if err != nil {
		t.Fatal(err)
	}
	if err := r.s.users.UpdateRole(user.ID, "user"); err != nil {
		t.Fatal(err)
	}
	// Old installations may still hold the previous access level.
	db := r.s.oauthTokenStore.DB()
	if _, err := db.Exec(`UPDATE users SET access_level = 'admin' WHERE id = ?`, user.ID); err != nil {
		t.Fatal(err)
	}
	for _, action := range []struct{ method, path string }{
		{"POST", "/api/servers"}, {"PUT", "/api/servers/" + r.stdio.ID},
		{"DELETE", "/api/servers/" + r.stdio.ID},
		{"POST", "/api/servers/" + r.stdio.ID + "/start"},
		{"POST", "/api/servers/" + r.stdio.ID + "/stop"},
		{"POST", "/api/servers/" + r.stdio.ID + "/enumerate"},
		{"POST", "/api/servers/" + r.stdio.ID + "/optimize"},
		{"POST", "/api/servers/" + r.stdio.ID + "/optimize-toggle"},
	} {
		rec := bearerCall(r, r.keys["admin"], action.method, action.path)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s %s = %d, want 403", action.method, action.path, rec.Code)
		}
	}
	// The same browser session must use the new role too.
	req := httptest.NewRequest("GET", "/servers/new", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: "session-admin"})
	rec := httptest.NewRecorder()
	r.s.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("old browser session = %d", rec.Code)
	}
}

func TestExistingCredentialsFollowAccessChanges(t *testing.T) {
	for _, credential := range []string{"api", "oauth"} {
		for _, change := range []string{"permission", "profile", "remove-profile", "delete-profile", "delete-user", "revoke"} {
			t.Run(credential+"/"+change, func(t *testing.T) {
				r := newRelay(t)
				db := r.s.oauthTokenStore.DB()
				user, err := r.s.users.ValidateAPIKey(r.keys["read"])
				if err != nil {
					t.Fatal(err)
				}
				token, key, err := r.s.users.CreateAPIKey(user.ID, "explicit", user.ProfileID)
				if err != nil {
					t.Fatal(err)
				}
				hash := sha256.Sum256([]byte("invented-oauth-token"))
				if credential == "oauth" {
					token = "invented-oauth-token"
					if err := r.s.oauthTokenStore.Create(hex.EncodeToString(hash[:]), user.ID, "test-client", "", "", time.Now().Add(time.Hour)); err != nil {
						t.Fatal(err)
					}
				}
				path := "/mcp/" + r.http.Name
				// The tool has the default tier "write" and the user the level
				// "read", so only the profile allows this call. The server is
				// down: "proxy error" shows that the call was let through.
				call := func() *httptest.ResponseRecorder {
					req := httptest.NewRequest("POST", path, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"any"}}`))
					req.Header.Set("Authorization", "Bearer "+token)
					rec := httptest.NewRecorder()
					r.s.mux.ServeHTTP(rec, req)
					return rec
				}
				if rec := call(); !strings.Contains(rec.Body.String(), "proxy error") {
					t.Fatalf("allowed request = %d %s", rec.Code, rec.Body)
				}
				profiles := store.NewProfileStore(db)
				switch change {
				case "permission":
					err = profiles.RemovePermission(*user.ProfileID, r.http.ID, "tool", "any")
				case "profile":
					p, createErr := profiles.Create("empty", "")
					if createErr != nil {
						t.Fatal(createErr)
					}
					err = r.s.users.UpdateProfile(user.ID, &p.ID)
				case "remove-profile":
					err = r.s.users.UpdateProfile(user.ID, nil)
				case "delete-profile":
					err = profiles.Delete(*user.ProfileID)
				case "delete-user":
					err = r.s.users.Delete(user.ID)
				case "revoke":
					if credential == "api" {
						err = r.s.users.RevokeAPIKey(key.ID)
					} else {
						_, err = db.Exec(`DELETE FROM oauth_tokens WHERE token_hash = ?`, hex.EncodeToString(hash[:]))
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				rec := call()
				if rec.Code != http.StatusNotFound && rec.Code != http.StatusUnauthorized && !strings.Contains(rec.Body.String(), "access denied") {
					t.Errorf("next request = %d %s, want it refused", rec.Code, rec.Body)
				}
			})
		}
	}
}

func TestEndpointPermissionAppliesToNotifications(t *testing.T) {
	r := newRelay(t)
	user, err := r.s.users.ValidateAPIKey(r.keys["read"])
	if err != nil {
		t.Fatal(err)
	}
	profiles := store.NewProfileStore(r.s.oauthTokenStore.DB())
	// Keep server membership while removing just one tool permission.
	if err := profiles.SetPermission(*user.ProfileID, r.http.ID, "tool", "still-permitted"); err != nil {
		t.Fatal(err)
	}
	if err := profiles.RemovePermission(*user.ProfileID, r.http.ID, "tool", "any"); err != nil {
		t.Fatal(err)
	}
	// Without an id the call is refused for its shape, before the permission.
	for id, want := range map[string]string{`"id":7,`: "access denied", ``: "must include an id"} {
		req := httptest.NewRequest("POST", "/mcp/"+r.http.Name, strings.NewReader(`{"jsonrpc":"2.0",`+id+`"method":"tools/call","params":{"name":"any"}}`))
		req.Header.Set("Authorization", "Bearer "+r.keys["read"])
		rec := httptest.NewRecorder()
		r.s.mux.ServeHTTP(rec, req)
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("removed endpoint reached upstream: %d %s", rec.Code, rec.Body)
		}
	}
}
