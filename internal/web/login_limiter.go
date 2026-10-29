package web

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/comma-compliance/arc-relay/internal/safego"
)

const (
	loginWindow      = 15 * time.Minute
	loginMaxAttempts = 5
	// loginMaxTracked bounds the limiter map. When it is full, expired
	// entries are pruned and then new keys share loginOverflowKey.
	loginMaxTracked = 10000
	// loginOverflowKey is shared by every new key once the map is full. It
	// is not a valid IP or prefix, so it cannot collide with a real key.
	loginOverflowKey = "overflow"
	// loginPruneEvery limits how often a full map is pruned on the request path.
	loginPruneEvery = 30 * time.Second
)

// clientIP returns the address of the client that sent r.
//
// X-Forwarded-For is honoured only when the TCP peer is a trusted proxy. The
// header is then walked right to left, skipping trusted proxies, and the first
// untrusted hop is the client: everything to its left was supplied by that
// client and cannot be trusted. With no trusted proxies configured the header
// is ignored entirely.
func clientIP(r *http.Request, trusted []netip.Prefix) string {
	peer, ok := parseAddr(r.RemoteAddr)
	if !ok {
		return r.RemoteAddr
	}
	if !isTrusted(peer, trusted) {
		return peer.String()
	}

	var hops []string
	for _, h := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(h, ",")...)
	}
	client := peer
	for i := len(hops) - 1; i >= 0; i-- {
		hop, ok := parseAddr(strings.TrimSpace(hops[i]))
		if !ok {
			// A trusted proxy handed us garbage; the nearest hop we can
			// vouch for is the best key available.
			break
		}
		client = hop
		if !isTrusted(hop, trusted) {
			break
		}
	}
	return client.String()
}

// parseAddr parses an IP with or without a port.
func parseAddr(s string) (netip.Addr, bool) {
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap().WithZone(""), true
}

func isTrusted(a netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// rateLimitKey groups IPv6 clients by /64, since a single host usually
// controls a whole /64 and could otherwise rotate through it.
func rateLimitKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is6() {
		return ip
	}
	p, _ := a.Prefix(64)
	return p.String()
}

type loginRateLimiter struct {
	mu         sync.Mutex
	attempts   map[string][]time.Time
	maxTracked int
	lastPrune  time.Time
}

func newLoginRateLimiter() *loginRateLimiter {
	rl := &loginRateLimiter{attempts: make(map[string][]time.Time), maxTracked: loginMaxTracked}
	go rl.cleanup()
	return rl
}

// reserve checks the limit and, if allowed, counts this attempt in one step,
// before the password is checked. Checking and recording separately let
// concurrent attempts all pass the check while the count was still low.
// It returns the reservation, whose key is the overflow key when the map is
// full; pass it to refund after a successful login.
func (rl *loginRateLimiter) reserve(key string) (loginReservation, bool) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	key = rl.resolveLocked(key)
	if recent, ok := rl.attempts[key]; ok {
		filtered := pruneAttempts(recent, time.Now().Add(-loginWindow))
		rl.attempts[key] = filtered
		if len(filtered) >= loginMaxAttempts {
			return loginReservation{key: key}, false
		}
	}
	return loginReservation{key: key, at: rl.recordLocked(key)}, true
}

// loginReservation identifies one counted attempt, so refund removes that
// attempt and not a later failure from the same key.
type loginReservation struct {
	key string
	at  time.Time
}

// refund removes one reserved attempt, so successful logins do not count
// against the limit. The key is not re-resolved: the map may have gained
// room since the attempt was counted in overflow.
func (rl *loginRateLimiter) refund(res loginReservation) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	attempts := rl.attempts[res.key]
	for i, t := range attempts {
		if t.Equal(res.at) {
			attempts = append(attempts[:i], attempts[i+1:]...)
			break
		}
	}
	if len(attempts) == 0 {
		delete(rl.attempts, res.key)
	} else {
		rl.attempts[res.key] = attempts
	}
}

func (rl *loginRateLimiter) record(key string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.recordLocked(key)
}

func (rl *loginRateLimiter) recordLocked(key string) time.Time {
	key = rl.resolveLocked(key)
	now := time.Now()
	rl.attempts[key] = append(rl.attempts[key], now)
	return now
}

// resolveLocked returns the key to count an attempt against. Once the map
// is full of keys with live attempts, new keys share loginOverflowKey
// instead of evicting a live key: evicting would let an attacker rotating
// through more than maxTracked addresses reset every key before it hit the
// limit.
func (rl *loginRateLimiter) resolveLocked(key string) string {
	if _, ok := rl.attempts[key]; ok || len(rl.attempts) < rl.maxTracked {
		return key
	}
	// Pruning walks the whole map under the lock, so do it at most once per
	// loginPruneEvery rather than on every request that lands in overflow.
	if time.Since(rl.lastPrune) >= loginPruneEvery {
		rl.pruneLocked()
		if len(rl.attempts) < rl.maxTracked {
			return key
		}
	}
	return loginOverflowKey
}

func (rl *loginRateLimiter) cleanup() {
	defer safego.Recover("login rate limiter cleanup")
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		rl.mu.Lock()
		rl.pruneLocked()
		rl.mu.Unlock()
	}
}

func (rl *loginRateLimiter) pruneLocked() {
	rl.lastPrune = time.Now()
	cutoff := rl.lastPrune.Add(-loginWindow)
	for key, attempts := range rl.attempts {
		filtered := pruneAttempts(attempts, cutoff)
		if len(filtered) == 0 {
			delete(rl.attempts, key)
		} else {
			rl.attempts[key] = filtered
		}
	}
}

func pruneAttempts(attempts []time.Time, cutoff time.Time) []time.Time {
	filtered := attempts[:0]
	for _, t := range attempts {
		if t.After(cutoff) {
			filtered = append(filtered, t)
		}
	}
	return filtered
}
