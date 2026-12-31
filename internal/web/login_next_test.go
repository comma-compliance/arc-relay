package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestLoginNextStaysOnThisHost(t *testing.T) {
	tests := []struct {
		next string
		ok   bool
	}{
		{"/servers/abc?tab=logs", true},
		{"/authorize?redirect_uri=https%3A%2F%2Fclient.example%2Fcb&state=a", true},
		{"/authorize?redirect_uri=https://client.example/cb", true},
		{"", false},
		{"servers", false},
		{"//other.example", false},
		{`/\other.example`, false},
		{`\/other.example`, false},
		{"/\t/other.example", false},
		{"/\n/other.example", false},
		{"https://other.example/", false},
		{"javascript:void(0)", false},
	}
	for _, tt := range tests {
		w := newWebRelay(t)
		want := "/"
		if tt.ok {
			want = tt.next
		}
		form := url.Values{"username": {"alex"}, "password": {"made-up-password"}, "next": {tt.next}}
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if got := w.do(req).Header().Get("Location"); got != want {
			t.Errorf("next %q: sent to %q, want %q", tt.next, got, want)
		}
		page := w.do(httptest.NewRequest(http.MethodGet, "/login?next="+url.QueryEscape(tt.next), nil)).Body.String()
		if got := strings.Contains(page, `name="next"`); got != tt.ok {
			t.Errorf("next %q: in the login form = %v, want %v", tt.next, got, tt.ok)
		}
	}
}
