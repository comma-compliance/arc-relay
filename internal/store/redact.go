package store

import (
	"bytes"
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

const redacted = "[redacted]"

// minSecretLen keeps short values such as "true" or "info" from blanking out
// ordinary words in an error text.
const minSecretLen = 6

var urlPattern = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>\\` + "`" + `]+`)

// plainConfigKeys are settings that say what kind of server this is. Every
// other text in a config is treated as private.
var plainConfigKeys = map[string]bool{
	"image": true, "runtime": true, "package": true, "version": true,
	"git_ref": true, "type": true, "header_name": true, "scopes": true,
	"token_expiry": true,
}

// hostPattern is a plain host with an optional port. Anything else in that
// place, for example half a password, is not shown.
var hostPattern = regexp.MustCompile(`^([A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]*)?$`)

// ScrubURLs cuts every URL in text down to scheme and host. The user info, path
// and query of a server address can hold a password or a key.
func ScrubURLs(text string) string {
	return urlPattern.ReplaceAllStringFunc(text, func(raw string) string {
		scheme, rest, _ := strings.Cut(raw, "://")
		host, tail := rest, ""
		if end := strings.IndexAny(rest, "/?#"); end >= 0 {
			host = rest[:end]
			if tail = "/"; rest[end:] != "/" {
				tail = "/..."
			}
		}
		if at := strings.LastIndex(host, "@"); at >= 0 {
			host = host[at+1:]
		}
		// Redact may already have replaced what follows the host.
		if plain, cut := strings.CutSuffix(host, redacted); cut && plain != "" {
			host, tail = plain, "/..."
		}
		if !hostPattern.MatchString(host) {
			host = redacted
		}
		return scheme + "://" + host + tail
	})
}

// Public returns a copy without the stored settings, for everyone who is not
// signed in to the web UI as an admin.
func (srv *Server) Public() *Server {
	public := *srv
	public.Config = nil
	public.ErrorMsg = PublicError(srv.ErrorMsg)
	public.HealthError = PublicError(srv.HealthError)
	return &public
}

// ownErrors are complete error texts the relay writes itself, without anything
// from a server's settings or from its answers.
var ownErrors = regexp.MustCompile(`^(ping failed: )?((backend|remote server) returned status [0-9]{3}` +
	`|backend not found|no backend available|server not running|no response to ping` +
	`|OAuth not yet authorized — click Authorize on the server detail page)$`)

// PublicError turns an internal error text into one that may leave the relay.
// Such a text can repeat a key in many forms, so nothing of it is passed on:
// the caller gets the relay's own words. The full text is on the admin pages.
func PublicError(text string) string {
	if text == "" || ownErrors.MatchString(text) {
		return text
	}
	reason := "the call failed"
	for _, known := range []struct{ part, reason string }{
		{"is already running", "the server is already running"},
		{"settings changed", "the server's settings changed, it must be restarted"},
		{"belong to another address", "the server's settings changed, it must be restarted"},
		{" config: ", "the server's stored settings are not valid"},
		{"context canceled", "the call was cancelled"},
		{"deadline exceeded", "the server did not answer in time"},
		{"connection refused", "the server refuses the connection"},
		{"no such host", "the server's name is unknown"},
		{"no OAuth tokens", "the server needs a new OAuth authorization"},
		{"no refresh token", "the server needs a new OAuth authorization"},
		{"token refresh failed", "the server needs a new OAuth authorization"},
		{"OAuth not yet authorized", "the server needs a new OAuth authorization"},
		{"stdout stream ended", "the server's process has ended"},
		{"no response found in SSE stream", "the server sent no answer"},
		{"parsing JSON response", "the server's answer is not valid"},
		{"parsing SSE data", "the server's answer is not valid"},
	} {
		if strings.Contains(text, known.part) {
			reason = known.reason
			break
		}
	}
	return reason + " (an admin finds the details in the Arc Relay web UI)"
}

// Redact blanks out the server's stored settings in a text the server itself
// wrote for its caller. It finds the usual forms of a value, not every possible
// one, so the relay's own errors go through PublicError instead.
func (srv *Server) Redact(text string) string {
	if text == "" {
		return ""
	}
	return srv.masker()(text)
}

// RedactJSON does the same for every text and number inside a JSON value.
func (srv *Server) RedactJSON(raw json.RawMessage) json.RawMessage {
	return redactJSON(raw, func(value any) any { return maskValue(value, srv.masker()) })
}

// RedactResult does the same for an MCP result, which must stay a valid one: it
// leaves the names of fields, numbers and the words of the protocol alone.
func (srv *Server) RedactResult(raw json.RawMessage) json.RawMessage {
	return redactJSON(raw, func(value any) any { return maskTexts(value, srv.masker(), true) })
}

// protocolFields hold fixed words of the MCP protocol, except in
// structuredContent, which is the tool's own.
var protocolFields = map[string]bool{"type": true, "role": true, "audience": true, "mimeType": true}

func maskTexts(value any, mask func(string) string, protocol bool) any {
	switch v := value.(type) {
	case string:
		return mask(v)
	case []any:
		for i := range v {
			v[i] = maskTexts(v[i], mask, protocol)
		}
	case map[string]any:
		for k, child := range v {
			if !protocol || !protocolFields[k] {
				v[k] = maskTexts(child, mask, protocol && k != "structuredContent")
			}
		}
	}
	return value
}

func redactJSON(raw json.RawMessage, maskAll func(any) any) json.RawMessage {
	if len(raw) == 0 {
		return raw
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if decoder.Decode(&value) != nil {
		return nil
	}
	clean, err := json.Marshal(maskAll(value))
	if err != nil {
		return nil
	}
	return clean
}

func maskValue(value any, mask func(string) string) any {
	switch v := value.(type) {
	case string:
		return mask(v)
	case json.Number:
		if masked := mask(v.String()); masked != v.String() {
			return masked
		}
	case []any:
		for i := range v {
			v[i] = maskValue(v[i], mask)
		}
	case map[string]any:
		clean := make(map[string]any, len(v))
		for k, child := range v {
			clean[mask(k)] = maskValue(child, mask)
		}
		return clean
	}
	return value
}

// keyPattern finds what can be a key inside a longer setting, for example in
// "Bearer <key>", in a JSON text with headers or in "password=<key>". Only parts
// with a digit and of some length count, so that ordinary words stay readable.
var keyPattern = regexp.MustCompile(`[A-Za-z0-9_.~+/-]+`)

const minKeyLen = 12

// namedKeyPattern finds a value that its setting calls a key, in any form.
var namedKeyPattern = regexp.MustCompile(`(?i)(?:bearer|basic|token|password|passwd|pwd|secret|key)["']?(?:\s*[:=]\s*|\s+)["']?([^\s"',;&]+)`)

// userInfo is the part of a URL that names a user, with or without a password.
var userInfo = regexp.MustCompile(`(?i)(\b[a-z][a-z0-9+.-]*://)[^\s"'<>/?#]*@`)

func (srv *Server) masker() func(string) string {
	var cfg any
	if len(srv.Config) > 0 && json.Unmarshal(srv.Config, &cfg) != nil {
		// The settings are unreadable, so they cannot be looked for.
		return func(string) string { return redacted }
	}
	found := map[string]bool{}
	collectPrivate(cfg, "", found)
	values := make([]string, 0, len(found))
	for v := range found {
		values = append(values, v)
	}
	// Longest first, so that no value is cut in half by a shorter one.
	sort.Slice(values, func(i, j int) bool { return len(values[i]) > len(values[j]) })
	return func(text string) string {
		for _, v := range values {
			text = strings.ReplaceAll(text, v, redacted)
		}
		return userInfo.ReplaceAllString(text, "${1}"+redacted+"@")
	}
}

// Addresses of the OAuth provider. Their paths are public knowledge.
var providerURLs = map[string]bool{
	"auth_url": true, "token_url": true, "registration_endpoint": true, "registered_redirect_uri": true,
}

func collectPrivate(node any, key string, found map[string]bool) {
	switch v := node.(type) {
	case map[string]any:
		for k, child := range v {
			if key == "env" {
				k = "" // the name of a variable never makes its value public
			}
			collectPrivate(child, k, found)
		}
	case []any:
		for _, child := range v {
			collectPrivate(child, key, found)
		}
	case string:
		if plainConfigKeys[key] {
			return
		}
		var inner any
		if strings.HasPrefix(strings.TrimSpace(v), "{") && json.Unmarshal([]byte(v), &inner) == nil {
			collectPrivate(inner, "", found) // a setting that holds JSON, such as headers
		}
		for _, line := range strings.Split(v, "\n") {
			line = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), "\\"))
			if u, err := url.Parse(line); err == nil && u.Host != "" {
				addAddress(u, !providerURLs[key], found)
				continue
			}
			addPrivate(line, found)
			for _, match := range namedKeyPattern.FindAllStringSubmatch(line, -1) {
				addPrivate(match[1], found)
			}
			for _, part := range keyPattern.FindAllString(line, -1) {
				if len(part) >= minKeyLen && strings.ContainsAny(part, "0123456789") {
					addPrivate(part, found)
				}
			}
			switch key {
			case "dockerfile": // a build error shows the line without its instruction
				_, args, _ := strings.Cut(line, " ")
				addPrivate(strings.TrimSpace(args), found)
			case "command", "entrypoint": // --api-key=value
				_, value, _ := strings.Cut(line, "=")
				addPrivate(value, found)
			}
		}
	}
}

// addAddress hides everything in a URL but its host, as a whole and in parts, in
// the spelling of the URL and decoded.
func addAddress(u *url.URL, withPath bool, found map[string]bool) {
	if u.User != nil {
		addPrivate(u.User.Username(), found)
		password, _ := u.User.Password()
		addPrivate(password, found)
		for _, part := range strings.SplitN(u.User.String(), ":", 2) {
			addPrivate(part, found)
		}
	}
	addPrivate(u.RawQuery, found)
	for _, pair := range strings.FieldsFunc(u.RawQuery, func(r rune) bool { return r == '&' || r == ';' }) {
		_, value, _ := strings.Cut(pair, "=")
		addPrivate(value, found)
		if plain, err := url.QueryUnescape(value); err == nil {
			addPrivate(plain, found)
		}
	}
	addPrivate(u.Fragment, found)
	if !withPath {
		return
	}
	for _, path := range []string{u.EscapedPath(), u.Path} {
		addPrivate(path, found)
		for _, segment := range strings.Split(path, "/") {
			if !plainWord.MatchString(segment) {
				addPrivate(segment, found)
			}
		}
	}
}

// plainWord is an ordinary path segment such as "register". Masking it would
// blank out normal words, and the whole path is masked anyway.
var plainWord = regexp.MustCompile(`^[a-z]{1,14}$`)

// htmlUnescape undoes the extra escaping that only Go's JSON encoder applies.
var htmlUnescape = strings.NewReplacer(`\u0026`, "&", `\u003c`, "<", `\u003e`, ">")

func addPrivate(value string, found map[string]bool) {
	if len(value) < minSecretLen {
		return
	}
	forms := []string{value, url.QueryEscape(value), url.PathEscape(value)}
	if quoted, err := json.Marshal(value); err == nil {
		escaped := strings.TrimSuffix(strings.TrimPrefix(string(quoted), `"`), `"`)
		plain := htmlUnescape.Replace(escaped)
		forms = append(forms, escaped, plain, strings.ReplaceAll(plain, "/", `\/`))
	}
	for _, f := range forms {
		found[f] = true
	}
}
