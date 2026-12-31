// Package samehost keeps outgoing requests at the host they were meant for.
package samehost

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// CheckRedirect is for http.Client.CheckRedirect. It follows a redirect only on
// the same host and never from https to http. A tool server, a token endpoint or
// an archive could otherwise point the relay at an address inside its own
// network, or have it send a key to another host: Go removes Authorization on
// the way to another host, but no other header and no body.
func CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("too many redirects")
	}
	from := via[0].URL
	if !strings.EqualFold(req.URL.Hostname(), from.Hostname()) {
		return fmt.Errorf("redirect to another host refused (%s) - configure the final address", req.URL.Host)
	}
	if from.Scheme == "https" && req.URL.Scheme != "https" {
		return errors.New("redirect from https to http refused")
	}
	return nil
}
