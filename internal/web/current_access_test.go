package web

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestOAuthCallbackRequiresCurrentAdministrator(t *testing.T) {
	h, sessions, user := newTestHandlers(t)
	if err := sessions.Create("existing-session", user.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	handler := h.requireAuth(h.handleOAuthCallback)
	call := func() int {
		req := httptest.NewRequest("GET", "/oauth/callback", nil)
		req.AddCookie(&http.Cookie{Name: "session", Value: "existing-session"})
		rec := httptest.NewRecorder()
		handler(rec, req)
		return rec.Code
	}
	if got := call(); got != http.StatusBadRequest {
		t.Fatalf("admin callback without parameters = %d", got)
	}
	if err := h.users.UpdateRole(user.ID, "user"); err != nil {
		t.Fatal(err)
	}
	if got := call(); got != http.StatusForbidden {
		t.Fatalf("demoted callback = %d", got)
	}
	if err := h.users.Delete(user.ID); err != nil {
		t.Fatal(err)
	}
	if got := call(); got != http.StatusFound {
		t.Fatalf("deleted callback = %d", got)
	}
}
