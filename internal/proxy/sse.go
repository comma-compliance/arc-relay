package proxy

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/comma-compliance/arc-relay/internal/mcp"
)

// parseHTTPResponse reads an MCP response from an HTTP response body,
// handling both plain JSON and SSE (text/event-stream) formats.
func parseHTTPResponse(httpResp *http.Response) (*mcp.Response, error) {
	contentType := httpResp.Header.Get("Content-Type")

	if strings.HasPrefix(contentType, "text/event-stream") {
		return parseSSEResponse(httpResp.Body)
	}

	// Plain JSON
	body, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response body: %w", err)
	}

	var resp mcp.Response
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parsing JSON response: %w (body: %s)", err, truncate(body, 200))
	}
	return &resp, nil
}

// parseSSEResponse reads the JSON-RPC response from an SSE stream. A server may
// send progress and log notifications, or requests of its own, on the same
// stream before the response, so every message that carries a method is skipped.
func parseSSEResponse(r io.Reader) (*mcp.Response, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 10*1024*1024) // 10MB max line length
	var dataLines []string
	var eventType string

	// flush ends the current event and returns its response, if it holds one.
	flush := func() (*mcp.Response, error) {
		data, event := strings.Join(dataLines, "\n"), eventType
		dataLines, eventType = nil, ""
		if data == "" || (event != "" && event != "message") {
			return nil, nil
		}
		var msg struct {
			Method *string `json:"method"`
		}
		var resp mcp.Response
		err := json.Unmarshal([]byte(data), &msg)
		if err == nil && msg.Method != nil {
			return nil, nil
		}
		if err == nil {
			err = json.Unmarshal([]byte(data), &resp)
		}
		if err != nil {
			return nil, fmt.Errorf("parsing SSE data as JSON-RPC: %w (data: %s)", err, truncate([]byte(data), 200))
		}
		return &resp, nil
	}

	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, "event:"):
			eventType = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:"):
			dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		case line == "":
			if resp, err := flush(); resp != nil || err != nil {
				return resp, err
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("reading SSE stream: %w", err)
	}

	// The stream may end without the closing empty line.
	if resp, err := flush(); resp != nil || err != nil {
		return resp, err
	}
	return nil, fmt.Errorf("no response found in SSE stream")
}

func truncate(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	return string(b[:n]) + "..."
}
