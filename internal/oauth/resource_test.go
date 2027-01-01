package oauth

import "testing"

func TestResourceServer(t *testing.T) {
	const relay = "https://relay.example"
	for _, tt := range []struct {
		base, resource, want string
		ok                   bool
	}{
		{relay, "", "", true},
		{relay, "https://relay.example", "", true},
		{relay, "https://relay.example/", "", true},
		{relay, "https://relay.example/mcp/", "", true},
		{relay, "https://relay.example/mcp/files", "files", true},
		{relay, "https://relay.example/mcp/files/", "files", true},
		{relay, "HTTPS://Relay.Example:443/mcp/files", "files", true},
		{relay + "/", "https://relay.example/mcp/files", "files", true},
		{relay + "/tools", "https://relay.example/tools/mcp/files", "files", true},
		{"http://localhost:8080", "http://127.0.0.1:8080/mcp/files", "files", true},
		{"http://localhost:8080", "http://[::1]:8080/mcp/files", "files", true},

		{relay, "https://other.example/mcp/files", "", false},
		{relay, "https://relay.example.other.example/mcp/files", "", false},
		{relay, "https://relay.example@other.example/mcp/files", "", false},
		{relay, "https://someone@relay.example/mcp/files", "", false},
		{relay, "https://relay.example:8443/mcp/files", "", false},
		{relay, "http://relay.example/mcp/files", "", false},
		{relay, "http://relay.example:443/mcp/files", "", false},
		{relay, "//relay.example/mcp/files", "", false},
		{relay, "/mcp/files", "", false},
		{relay, "files", "", false},
		{relay, "https://relay.example/mcp//files", "", false},
		{relay, "https://relay.example/mcpfiles", "", false},
		{relay, "https://relay.example/api/servers", "", false},
		{relay + "/tools", "https://relay.example/mcp/files", "", false},
		{relay + "/tools", "https://relay.example/toolsmcp/files", "", false},
		{"http://localhost:8080", "http://127.0.0.1:9090/mcp/files", "", false},
	} {
		got, err := ResourceServer(tt.base, tt.resource)
		if got != tt.want || (err == nil) != tt.ok {
			t.Errorf("ResourceServer(%q, %q) = %q, %v, want %q, ok %v", tt.base, tt.resource, got, err, tt.want, tt.ok)
		}
	}
}
