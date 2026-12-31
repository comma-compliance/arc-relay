// Package samehost keeps outgoing requests at the host they were meant for.
package samehost

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// CheckRedirect is for http.Client.CheckRedirect. It follows a redirect only on
// the same host and port, or from http to https on the default ports. A tool
// server, a token endpoint or an archive could otherwise point the relay at an
// address inside its own network, or have it send a key to another host: Go
// removes Authorization on the way to another host, but no other header and no
// body.
func CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("too many redirects")
	}
	from := via[0].URL
	if from.Scheme == "https" && req.URL.Scheme != "https" {
		return errors.New("redirect from https to http refused")
	}
	upgrade := from.Scheme == "http" && port(from) == "80" && req.URL.Scheme == "https" && port(req.URL) == "443"
	// Another port of the same machine is another service.
	if !strings.EqualFold(req.URL.Hostname(), from.Hostname()) || (port(req.URL) != port(from) && !upgrade) {
		return fmt.Errorf("redirect to another host or port refused (%s) - configure the final address", req.URL.Host)
	}
	return nil
}

func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}
