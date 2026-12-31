package web

import (
	"net/http"
	"sync"
	"time"
)

const (
	openWindow = 15 * time.Minute
	// Limits per address and openWindow for endpoints that work without
	// sign-in and store something on every call. They are generous because
	// everybody behind a proxy that is not in trusted_proxies shares one
	// address.
	maxRegistrations = 60
	maxDeviceStarts  = 60
	// maxOpenBody bounds the request body on endpoints that work without
	// sign-in.
	maxOpenBody = 64 << 10
)

type windowCount struct {
	n     int
	start time.Time
}

// windowLimiter allows max calls per key in each window. A nil limiter allows
// everything.
type windowLimiter struct {
	mu        sync.Mutex
	counts    map[string]*windowCount
	max       int
	lastPrune time.Time
}

func newWindowLimiter(limit int) *windowLimiter {
	return &windowLimiter{counts: make(map[string]*windowCount), max: limit}
}

func (l *windowLimiter) allow(key string) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	c, ok := l.counts[key]
	if !ok && len(l.counts) >= loginMaxTracked {
		// As in loginRateLimiter: drop expired keys, at most once per
		// loginPruneEvery, and count new keys together when still full.
		if now.Sub(l.lastPrune) >= loginPruneEvery {
			l.lastPrune = now
			for k, v := range l.counts {
				if now.Sub(v.start) >= openWindow {
					delete(l.counts, k)
				}
			}
		}
		if len(l.counts) >= loginMaxTracked {
			key = loginOverflowKey
			c, ok = l.counts[key]
		}
	}
	if !ok || now.Sub(c.start) >= openWindow {
		c = &windowCount{start: now}
		l.counts[key] = c
	}
	if c.n >= l.max {
		return false
	}
	c.n++
	return true
}

// allowOpen applies l to the address that sent r.
func (h *Handlers) allowOpen(l *windowLimiter, r *http.Request) bool {
	return l.allow(rateLimitKey(clientIP(r, h.trustedProxies)))
}

// openHandler bounds the body of a handler that works without sign-in.
func openHandler(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxOpenBody)
		next(w, r)
	}
}
