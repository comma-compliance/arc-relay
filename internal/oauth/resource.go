package oauth

import (
	"errors"
	"net"
	"net/url"
	"strings"
)

// ErrForeignResource means that a sign-in was asked for an address that is not
// a tool server of this relay.
var ErrForeignResource = errors.New("resource is not an address of this relay")

// ResourceServer returns the name of the tool server that a resource parameter
// (RFC 8707) names. The name is empty when the sign-in is for the whole relay:
// there is no resource, as with older clients, or it is the relay itself.
//
// A resource at another host must be refused and not ignored: the client sends
// the token to that host, and the token would work here.
func ResourceServer(baseURL, resource string) (string, error) {
	if resource == "" {
		return "", nil
	}
	base, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil {
		return "", ErrForeignResource
	}
	u, err := url.Parse(resource)
	if err != nil || u.User != nil || !strings.EqualFold(u.Scheme, base.Scheme) || origin(u) != origin(base) {
		return "", ErrForeignResource
	}
	path, ok := strings.CutPrefix(u.Path, base.Path)
	if !ok {
		return "", ErrForeignResource
	}
	if path == "" || path == "/" || path == "/mcp" || path == "/mcp/" {
		return "", nil
	}
	if name := ServerFromPath(path); name != "" {
		return name, nil
	}
	return "", ErrForeignResource
}

// ServerFromPath returns the server name in a path of the MCP proxy, or "".
func ServerFromPath(path string) string {
	rest, ok := strings.CutPrefix(path, "/mcp/")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rest, "/")
	return name
}

// origin returns host and port in one form. The names of this computer count
// as the same host, because clients use them interchangeably.
func origin(u *url.URL) string {
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if host == "127.0.0.1" || host == "::1" {
		host = "localhost"
	}
	if port == "" {
		port = "80"
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		}
	}
	return net.JoinHostPort(host, port)
}
