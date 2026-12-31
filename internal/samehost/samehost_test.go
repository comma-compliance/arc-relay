package samehost

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckRedirect(t *testing.T) {
	tests := []struct {
		from, to string
		ok       bool
	}{
		{"https://tools.example/mcp", "https://tools.example/mcp/", true},
		{"http://tools.example/mcp", "https://tools.example/mcp", true},
		{"http://localhost:8000/mcp", "http://localhost:8000/mcp/", true},
		{"https://tools.example/mcp", "https://tools.example:443/mcp/", true},
		{"https://tools.example/mcp", "http://tools.example/mcp", false},
		{"http://localhost:8000/mcp", "http://localhost:9000/mcp", false},
		{"http://localhost:8000/mcp", "https://localhost/mcp", false},
		{"http://tools.example/mcp", "https://tools.example:8443/mcp", false},
		{"https://tools.example/mcp", "https://other.example/mcp", false},
		{"https://tools.example/mcp", "http://10.0.0.8/", false},
	}
	for _, tt := range tests {
		req, via := httptest.NewRequest("POST", tt.to, nil), httptest.NewRequest("POST", tt.from, nil)
		if err := CheckRedirect(req, []*http.Request{via}); (err == nil) != tt.ok {
			t.Errorf("%s to %s: %v", tt.from, tt.to, err)
		}
	}
}

func TestClientDoesNotReachAnotherHost(t *testing.T) {
	reached := false
	inside := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer inside.Close()
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, strings.Replace(inside.URL, "127.0.0.1", "localhost", 1), http.StatusTemporaryRedirect)
	}))
	defer outside.Close()

	client := &http.Client{CheckRedirect: CheckRedirect}
	resp, err := client.Post(outside.URL, "application/json", strings.NewReader("{}"))
	if err == nil {
		_ = resp.Body.Close()
	}
	if err == nil || reached {
		t.Errorf("redirect followed: err %v, reached %v", err, reached)
	}
}
