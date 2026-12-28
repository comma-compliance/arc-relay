package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/comma-compliance/arc-relay/internal/store"
	"github.com/comma-compliance/arc-relay/internal/testutil"
)

// TestLoginLimiterIgnoresSpoofedXFF is the regression test for the
// X-Forwarded-For bypass: with no trusted proxies configured, a client that
// sets or rotates the header must be blocked exactly like one that does not.
func TestLoginLimiterIgnoresSpoofedXFF(t *testing.T) {
	db := testutil.OpenTestDB(t)
	users := store.NewUserStore(db)
	if _, err := users.Create("admin", "correct-horse", "admin"); err != nil {
		t.Fatalf("creating user: %v", err)
	}

	tests := []struct {
		name string
		xff  func(i int) string
	}{
		{"no header", func(int) string { return "" }},
		{"rotating header", func(i int) string { return fmt.Sprintf("198.51.100.%d", i) }},
		{"fixed header", func(int) string { return "198.51.100.7" }},
		{"proxy-appended header", func(i int) string { return fmt.Sprintf("198.51.100.%d, 203.0.113.9", i) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := &Handlers{users: users, loginLimiter: newLoginRateLimiter()}
			blocked := 0
			for i := 0; i < 10; i++ {
				form := url.Values{"username": {"admin"}, "password": {"wrong"}}
				req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.RemoteAddr = "203.0.113.9:40000"
				if v := tt.xff(i); v != "" {
					req.Header.Set("X-Forwarded-For", v)
				}
				rec := httptest.NewRecorder()
				h.handleLogin(rec, req)
				if strings.Contains(rec.Body.String(), "Too many login attempts") {
					blocked++
				}
			}
			if blocked != 5 {
				t.Errorf("blocked %d/10 attempts, want 5/10", blocked)
			}
		})
	}
}
