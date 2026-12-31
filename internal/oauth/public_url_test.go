package oauth

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/comma-compliance/arc-relay/internal/store"
)

func TestCheckPublicURL(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		wantErr bool
		errMsg  string
	}{
		// Scheme checks (no DNS needed)
		{name: "http rejected", url: "http://example.com", wantErr: true, errMsg: "only https"},
		{name: "ftp rejected", url: "ftp://example.com", wantErr: true, errMsg: "only https"},
		{name: "no scheme", url: "example.com", wantErr: true, errMsg: "only https"},
		{name: "empty string", url: "", wantErr: true, errMsg: "only https"},
		{name: "no host", url: "https://", wantErr: true, errMsg: "invalid URL"},

		// Literal private IPs (no DNS needed)
		{name: "loopback IPv4", url: "https://127.0.0.1/path", wantErr: true, errMsg: "private/loopback"},
		{name: "loopback IPv6", url: "https://[::1]/path", wantErr: true, errMsg: "private/loopback"},
		{name: "private 10.x", url: "https://10.0.0.1/path", wantErr: true, errMsg: "private/loopback"},
		{name: "private 172.16.x", url: "https://172.16.0.1/path", wantErr: true, errMsg: "private/loopback"},
		{name: "private 192.168.x", url: "https://192.168.1.1/path", wantErr: true, errMsg: "private/loopback"},
		{name: "link-local", url: "https://169.254.169.254/latest", wantErr: true, errMsg: "private/loopback"},
		{name: "unspecified", url: "https://0.0.0.0/path", wantErr: true, errMsg: "private/loopback"},

		// Literal public IP (no DNS needed)
		{name: "public IP allowed", url: "https://8.8.8.8/path", wantErr: false},

		// Hostname resolving to loopback
		{name: "localhost hostname", url: "https://localhost/path", wantErr: true},

		// Unresolvable hostname
		{name: "unresolvable host", url: "https://this-host-does-not-exist-xyzzy.invalid/path", wantErr: true, errMsg: "cannot resolve"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckPublicURL(tt.url)
			if tt.wantErr && err == nil {
				t.Errorf("expected error for %q, got nil", tt.url)
			}
			if !tt.wantErr && err != nil {
				t.Errorf("unexpected error for %q: %v", tt.url, err)
			}
			if tt.errMsg != "" && err != nil {
				if !strings.Contains(err.Error(), tt.errMsg) {
					t.Errorf("error %q does not contain %q", err.Error(), tt.errMsg)
				}
			}
		})
	}
}

func TestIsPrivateIP(t *testing.T) {
	tests := []struct {
		ip      string
		private bool
	}{
		{"127.0.0.1", true},
		{"10.0.0.1", true},
		{"172.16.0.1", true},
		{"192.168.1.1", true},
		{"169.254.169.254", true},
		{"0.0.0.0", true},
		{"::1", true},
		{"::ffff:10.0.0.1", true},
		{"fd00::1", true},
		{"0.1.2.3", true},
		{"100.64.0.1", true},
		{"224.0.0.1", true},
		{"255.255.255.255", true},
		{"64:ff9b::a00:1", true},
		{"2606:4700:4700::1111", false},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
	}

	for _, tt := range tests {
		t.Run(tt.ip, func(t *testing.T) {
			ip := net.ParseIP(tt.ip)
			if ip == nil {
				t.Fatalf("could not parse IP %q", tt.ip)
			}
			got := isPrivateIP(ip)
			if got != tt.private {
				t.Errorf("isPrivateIP(%s) = %v, want %v", tt.ip, got, tt.private)
			}
		})
	}
}

// A tool server answers discovery itself, so it must not be able to name an
// address inside the relay's network as its token endpoint.
func TestDiscoveryRefusesInternalEndpoints(t *testing.T) {
	old := discoveryClient
	discoveryClient = http.DefaultClient
	defer func() { discoveryClient = old }()
	for _, tokenURL := range []string{"https://10.0.0.8/token", "http://8.8.8.8/token", "https://127.0.0.1/token"} {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, `{"authorization_endpoint":"https://8.8.8.8/authorize","token_endpoint":%q}`, tokenURL)
		}))
		if got, err := DiscoverOAuth(t.Context(), up.URL); got != nil || err != nil {
			t.Errorf("%s accepted: %v, %v", tokenURL, got, err)
		}
		up.Close()
	}
}

// Keys go to an internal token address only if an administrator entered it. A
// discovered name was public when it was checked, but it can change later.
func TestDiscoveredTokenAddressStaysPublic(t *testing.T) {
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = io.WriteString(w, `{"access_token":"NEW","refresh_token":"R2","expires_in":3600}`)
	}))
	defer up.Close()
	for _, tt := range []struct {
		name, extra string
		want        bool
	}{
		{"entered by an administrator", "", true},
		{"entered after discovery", `,"discovered_token_url":"https://old.example/token","registration_endpoint":"https://old.example/register"`, true},
		{"discovered", `,"discovered_token_url":"` + up.URL + `"`, false},
		{"from an older version, with registration", `,"registration_endpoint":"https://old.example/register"`, true},
	} {
		auth := `"type":"oauth","client_id":"c","auth_url":"https://a.example/a","token_url":"` + up.URL + `"` + tt.extra
		_, m, srv := setup(t, "k", `{"url":"https://s.example/mcp","auth":{`+auth+`,"access_token":"OLD","refresh_token":"R1","token_expiry":"2020-01-01T00:00:00Z"}}`)
		calls.Store(0)
		_, refreshErr := m.GetAccessToken(t.Context(), srv.ID, "https://s.example/mcp")
		var parsed store.RemoteAuth
		if err := json.Unmarshal([]byte("{"+auth+"}"), &parsed); err != nil {
			t.Fatal(err)
		}
		_, codeErr := m.exchangeCode(t.Context(), parsed, "code", "verifier", "https://relay.example/cb")
		want := int32(0)
		if tt.want {
			want = 2
		}
		if (refreshErr == nil) != tt.want || (codeErr == nil) != tt.want || calls.Load() != want {
			t.Errorf("%s: refresh %v, code %v, %d calls", tt.name, refreshErr, codeErr, calls.Load())
		}
	}
}
