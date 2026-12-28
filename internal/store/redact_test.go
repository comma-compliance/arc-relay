package store

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestScrubURLs(t *testing.T) {
	for in, want := range map[string]string{
		`Post "http://10.0.0.1:9583/private_abc?x=1": refused`: `Post "http://10.0.0.1:9583/...": refused`,
		"see https://example.com and http://example.com/":      "see https://example.com and http://example.com/",
		"https://user:pw@example.com/a":                        "https://example.com/...",
		"https://user:pa/ss@example.com/a":                     "https://[redacted]/...",
		"https://example.com/@scope/pkg":                       "https://example.com/...",
		"http://[::1]:80/key":                                  "http://[::1]:80/...",
		"https://example.com?key=abc":                          "https://example.com/...",
		"HTTPS://EXAMPLE.COM/KEY":                              "HTTPS://EXAMPLE.COM/...",
		"no address here":                                      "no address here",
	} {
		if got := ScrubURLs(in); got != want {
			t.Errorf("ScrubURLs(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRedact(t *testing.T) {
	srv := &Server{Config: json.RawMessage(`{
		"image":"example/tool:latest","env":{"image":"env-secret-1","B":"s3cr\"et value","SHORT":"true"},
		"command":["run","--api-key=cmdsecret99","multi\nsecondline"],
		"build":{"dockerfile":"FROM alpine\nRUN fetch --token buildsecret","git_url":"https://oauth2:gitsecret@git.example/x/repo.git"},
		"url":"https://h.example/path-secret/mcp","auth":{"type":"bearer","token":"tok/en+secret","nested":[{"x":"deepsecret"}]}}`)}
	text := `image example/tool:latest is true: env-secret-1 s3cr"et value s3cr\"et value cmdsecret99 secondline ` +
		`fetch --token buildsecret gitsecret /path-secret/mcp tok/en+secret tok%2Fen%2Bsecret deepsecret`
	got := srv.Redact(text)
	for _, secret := range []string{"env-secret-1", "s3cr", "cmdsecret99", "secondline", "buildsecret", "gitsecret", "path-secret", "secret", "tok/en", "tok%2F"} {
		if strings.Contains(got, secret) {
			t.Errorf("%q is still in %q", secret, got)
		}
	}
	if !strings.HasPrefix(got, "image example/tool:latest is true: ") {
		t.Errorf("harmless words were lost: %q", got)
	}
	if got := (&Server{Config: json.RawMessage("not json")}).Redact("boom"); got != "[redacted]" {
		t.Errorf("unreadable settings: %q", got)
	}
	if got := (&Server{}).Redact("boom"); got != "boom" {
		t.Errorf("no settings: %q", got)
	}
}

func TestPublicErrorUsesOnlyOwnWords(t *testing.T) {
	for in, want := range map[string]string{
		"":                            "",
		"backend returned status 502": "backend returned status 502",
		"ping failed: backend returned status 502":           "ping failed: backend returned status 502",
		"Post \"http://h/secret\": dial: connection refused": "the server refuses the connection",
		"parsing JSON response: bad (body: secret)":          "the server's answer is not valid",
		"secret":                              "the call failed",
		"backend returned status 502 secret":  "the call failed",
		"backend returned status 502\nsecret": "the call failed",
	} {
		if got := PublicError(in); !strings.HasPrefix(got, want) || strings.Contains(got, "secret") || in == want && got != want {
			t.Errorf("PublicError(%q) = %q, want %q", in, got, want)
		}
	}
}

// Whatever encodes a server as JSON, the settings stay out.
func TestServerJSONHasNoConfig(t *testing.T) {
	out, err := json.Marshal(&Server{Name: "x", Config: json.RawMessage(`{"token":"hidden-token"}`)})
	if err != nil || strings.Contains(string(out), "hidden-token") || strings.Contains(string(out), `"config"`) {
		t.Fatalf("%s, %v", out, err)
	}
}

func TestRedactFormsOfAnAddress(t *testing.T) {
	for _, tc := range []struct{ config, text, secret string }{
		{`{"env":{"R":"https://ghp_USERTOKEN123@github.com/o/r.git"}}`, "cannot clone https://ghp_USERTOKEN123@github.com/o/r.git", "USERTOKEN"},
		{`{"env":{"D":"postgres://app:p%40ssw0rdSECRET@db:5432/x"}}`, "no postgres://app:p%40ssw0rdSECRET@db:5432/x or p@ssw0rdSECRET", "ssw0rd"},
		{`{"url":"https://h/mcp?key=ab%2FcdSECRET%3D"}`, "bad key=ab%2FcdSECRET%3D&x=1 ab/cdSECRET=", "SECRET"},
		{`{"url":"https://h/s/Path-SECRET-01/mcp"}`, "unknown Path-SECRET-01", "SECRET"},
	} {
		if got := (&Server{Config: json.RawMessage(tc.config)}).Redact(tc.text); strings.Contains(got, tc.secret) {
			t.Errorf("%q is still in %q", tc.secret, got)
		}
	}
	oauth := &Server{Config: json.RawMessage(`{"url":"https://m.example/server/messages","auth":{"auth_url":"https://a.example/authorize","registration_endpoint":"https://a.example/register"}}`)}
	if text := "server error: please authorize first, then register"; oauth.Redact(text) != text {
		t.Errorf("ordinary words were lost: %q", oauth.Redact(text))
	}
}

func TestRedactJSON(t *testing.T) {
	srv := &Server{Config: json.RawMessage(`{"env":{"ACCOUNT":"1234567"},"auth":{"token":"tok/enSECRET&x"}}`)}
	got := string(srv.RedactJSON(json.RawMessage(`{"a":"tok\/enSECRET\u0026x","b":["\u0074ok/enSECRET&x"],"account":1234567,"retry_after":30}`)))
	want := `{"a":"[redacted]","account":"[redacted]","b":["[redacted]"]`
	if strings.Contains(got, "SECRET") || !strings.Contains(got, `"retry_after":30`) || !strings.HasPrefix(got, want) {
		t.Errorf("got %s", got)
	}
	if out := srv.RedactJSON(nil); out != nil {
		t.Errorf("no data became %s", out)
	}
}

func TestRedactFindsKeysInsideLongerSettings(t *testing.T) {
	config, err := json.Marshal(map[string]any{"env": map[string]string{
		"DSN":     "host=db user=app password=Winter2024x sslmode=disable",
		"DSN2":    "host=db password=Correct!Horse#Battery9",
		"AUTH":    "Authorization: Bearer abcdefGHIJKLmnopqrstUVWX",
		"HEADERS": `{"Authorization":"Bearer first-key-000111","X-Other":"plainlettersonly"}`,
		"ACCOUNT": `{"private_key":"BEGIN\nMIIEinventedline\nEND"}`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Config: config}
	for _, key := range []string{"Winter2024x", "Correct!Horse#Battery9", "abcdefGHIJKLmnopqrstUVWX", "first-key-000111", "plainlettersonly", "MIIEinventedline"} {
		if got := srv.Redact("the key " + key + " was refused"); got != "the key [redacted] was refused" {
			t.Errorf("%s: %s", key, got)
		}
	}
	const plain = "the user app cannot sign in with this password, disable the token or use another host"
	if got := srv.Redact(plain); got != plain {
		t.Errorf("ordinary words are masked: %s", got)
	}
}

func TestRedactResultMasksStructuredContentAsAWhole(t *testing.T) {
	srv := &Server{Config: json.RawMessage(`{"env":{"A":"svc_reporting","B":"assistant"}}`)}
	got := string(srv.RedactResult(json.RawMessage(`{"content":[{"type":"text","text":"svc_reporting","annotations":{"audience":["assistant"]}}],"structuredContent":{"role":"svc_reporting","type":{"message":"bad svc_reporting"}}}`)))
	want := `{"content":[{"annotations":{"audience":["assistant"]},"text":"[redacted]","type":"text"}],"structuredContent":{"role":"[redacted]","type":{"message":"bad [redacted]"}}}`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}
