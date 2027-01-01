package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"testing"
	"time"
)

const toolCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"made-up"}}`

// signIn stores an access token for the administrator, as an approved sign-in
// does, and makes it usable as a level of r.call.
func (r *relay) signIn(level, resource string) {
	r.t.Helper()
	admin, err := r.s.users.ValidateAPIKey(r.keys["admin"])
	if err != nil || admin == nil {
		r.t.Fatal(admin, err)
	}
	raw := "made-up-token-" + level
	sum := sha256.Sum256([]byte(raw))
	if err := r.s.oauthTokenStore.Create(hex.EncodeToString(sum[:]), admin.ID, "made-up-client", "mcp", resource, time.Now().Add(time.Hour)); err != nil {
		r.t.Fatal(err)
	}
	r.keys[level] = raw
}

// A sign-in approved for one tool server works on that server only.
func TestSignInStaysWithItsServer(t *testing.T) {
	r := newRelay(t)
	base := r.s.cfg.PublicBaseURL()
	_, one := r.addAnswering("files")
	_, two := r.addAnswering("files-two")
	r.signIn("files", base+"/mcp/files")
	r.signIn("everything", "")
	r.signIn("relay", base)
	r.signIn("foreign", "https://other.example/mcp/files")
	for _, tt := range []struct {
		level, path string
		want        int
	}{
		{"files", "/mcp/files", http.StatusOK},
		{"files", "/mcp/files-two", http.StatusUnauthorized},
		{"files", "/mcp/no-such-server", http.StatusUnauthorized},
		{"files", "/mcp/files/", http.StatusOK},
		{"everything", "/mcp/files-two", http.StatusOK},
		{"relay", "/mcp/files-two", http.StatusOK},
		{"foreign", "/mcp/files", http.StatusUnauthorized}, // approved by an older version
		{"admin", "/mcp/files-two", http.StatusOK},
	} {
		beforeOne, beforeTwo := len(one), len(two)
		rec := r.call(tt.level, "POST", tt.path, toolCall)
		if rec.Code != tt.want {
			t.Errorf("%s on %s = %d, want %d", tt.level, tt.path, rec.Code, tt.want)
		}
		ok, isTwo := tt.want == http.StatusOK, tt.path == "/mcp/files-two"
		if gotOne, gotTwo := len(one) > beforeOne, len(two) > beforeTwo; gotOne != (ok && !isTwo) || gotTwo != (ok && isTwo) {
			t.Errorf("%s on %s reached files: %v, files-two: %v", tt.level, tt.path, gotOne, gotTwo)
		}
	}
}

// However the address is written, the sign-in for one server never reaches
// the other.
func TestSignInStaysWithItsServerForOddPaths(t *testing.T) {
	r := newRelay(t)
	r.addAnswering("files")
	_, two := r.addAnswering("files-two")
	r.signIn("files", r.s.cfg.PublicBaseURL()+"/mcp/files")
	for _, path := range []string{
		"/mcp//files-two", "//mcp/files-two", "/mcp/files/../files-two", "/mcp/files/%2e%2e/files-two",
		"/mcp/files%2F..%2Ffiles-two", "/mcp/%66iles-two", "/mcp/files-two/", "/mcp/files-two%2Ffiles", "/mcp/files%2Dtwo",
	} {
		if rec := r.call("files", "POST", path, toolCall); len(two) != 0 {
			t.Fatalf("%s = %d reached the other server", path, rec.Code)
		}
	}
}

func TestResourceCoversBaseAddressWithPath(t *testing.T) {
	const base = "https://relay.example/tools"
	for path, want := range map[string]bool{"/mcp/files": true, "/mcp/files/x": true, "/mcp/files-two": false, "/mcp/": false} {
		if got := resourceCovers(base, base+"/mcp/files", path); got != want {
			t.Errorf("%s covered = %v, want %v", path, got, want)
		}
	}
}
