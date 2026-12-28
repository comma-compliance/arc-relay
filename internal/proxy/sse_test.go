package proxy

import (
	"strings"
	"testing"
)

func TestParseSSEResponse(t *testing.T) {
	const (
		progress = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":1}}\n\n"
		request  = "data: {\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"elicitation/create\",\"params\":{}}\n\n"
		answer   = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}\n\n"
		failure  = "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-1,\"message\":\"no\"}}\n\n"
	)
	for name, tc := range map[string]struct{ in, result, errMsg string }{
		"response only":                 {in: answer, result: `{"ok":true}`},
		"progress, then response":       {in: progress + progress + answer, result: `{"ok":true}`},
		"server request, then response": {in: request + answer, result: `{"ok":true}`},
		"ping comment, other event":     {in: ": ping\n\nevent: ping\ndata: x\n\n" + answer, result: `{"ok":true}`},
		"error response":                {in: progress + failure},
		"no closing empty line":         {in: progress + strings.TrimSuffix(answer, "\n\n"), result: `{"ok":true}`},
		"notifications only":            {in: progress, errMsg: "no response found"},
		"empty stream":                  {in: "", errMsg: "no response found"},
		"not JSON":                      {in: "data: {oops\n\n", errMsg: "parsing SSE data"},
	} {
		t.Run(name, func(t *testing.T) {
			resp, err := parseSSEResponse(strings.NewReader(tc.in))
			if tc.errMsg != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errMsg) {
					t.Fatalf("error = %v, want %q", err, tc.errMsg)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.result == "" {
				if resp.Error == nil {
					t.Fatal("the error response was lost")
				}
				return
			}
			if string(resp.Result) != tc.result {
				t.Fatalf("result = %s, want %s", resp.Result, tc.result)
			}
		})
	}
}
