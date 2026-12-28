package web

import (
	"fmt"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientIP(t *testing.T) {
	proxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")}

	tests := []struct {
		name    string
		remote  string
		xff     []string
		trusted []netip.Prefix
		want    string
	}{
		{"no proxies, no header", "203.0.113.9:1234", nil, nil, "203.0.113.9"},
		{"no proxies, header ignored", "203.0.113.9:1234", []string{"198.51.100.7"}, nil, "203.0.113.9"},
		{"untrusted peer, header ignored", "203.0.113.9:1234", []string{"198.51.100.7"}, proxies, "203.0.113.9"},
		{"trusted peer, single hop", "10.0.0.2:1234", []string{"203.0.113.9"}, proxies, "203.0.113.9"},
		{"trusted peer, spoofed prefix ignored", "10.0.0.2:1234", []string{"198.51.100.7, 203.0.113.9"}, proxies, "203.0.113.9"},
		{"chained trusted proxies skipped", "10.0.0.2:1234", []string{"198.51.100.7, 203.0.113.9, 10.0.0.5"}, proxies, "203.0.113.9"},
		{"multiple header lines", "10.0.0.2:1234", []string{"198.51.100.7", "203.0.113.9"}, proxies, "203.0.113.9"},
		{"trusted peer, no header", "10.0.0.2:1234", nil, proxies, "10.0.0.2"},
		{"garbage hop falls back to nearest trusted", "10.0.0.2:1234", []string{"203.0.113.9, not-an-ip"}, proxies, "10.0.0.2"},
		{"all hops trusted uses leftmost", "10.0.0.2:1234", []string{"10.0.0.7, 10.0.0.5"}, proxies, "10.0.0.7"},
		{"ipv6 peer", "[2001:db8::1]:1234", []string{"198.51.100.7"}, proxies, "2001:db8::1"},
		{"ipv4-mapped peer unmapped", "[::ffff:10.0.0.2]:1234", []string{"203.0.113.9"}, proxies, "203.0.113.9"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/login", nil)
			req.RemoteAddr = tt.remote
			for _, v := range tt.xff {
				req.Header.Add("X-Forwarded-For", v)
			}
			if got := clientIP(req, tt.trusted); got != tt.want {
				t.Errorf("clientIP = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRateLimitKey(t *testing.T) {
	tests := []struct{ in, want string }{
		{"203.0.113.9", "203.0.113.9"},
		{"2001:db8:1:2:aaaa::1", "2001:db8:1:2::/64"},
		{"2001:db8:1:2:bbbb::9", "2001:db8:1:2::/64"},
	}
	for _, tt := range tests {
		if got := rateLimitKey(tt.in); got != tt.want {
			t.Errorf("rateLimitKey(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestLoginLimiterBounded(t *testing.T) {
	rl := &loginRateLimiter{attempts: make(map[string][]time.Time), maxTracked: 3}

	for i := 0; i < 3; i++ {
		rl.reserve(fmt.Sprintf("192.0.2.%d", i))
	}
	// New keys past the cap share one bucket, so rotating through more
	// addresses than the cap still hits the limit.
	allowed := 0
	for i := 3; i < 100; i++ {
		if _, ok := rl.reserve(fmt.Sprintf("192.0.2.%d", i)); ok {
			allowed++
		}
	}
	if allowed != loginMaxAttempts {
		t.Errorf("%d rotated attempts allowed past the cap, want %d", allowed, loginMaxAttempts)
	}
	if len(rl.attempts) > 4 {
		t.Fatalf("limiter tracks %d keys, want at most cap+1", len(rl.attempts))
	}

	// Keys tracked before the cap filled keep their own counts.
	for i := 0; i < 3; i++ {
		if _, ok := rl.attempts[fmt.Sprintf("192.0.2.%d", i)]; !ok {
			t.Errorf("live key 192.0.2.%d was evicted", i)
		}
	}
	for i := 0; i < loginMaxAttempts; i++ {
		rl.record("192.0.2.0")
	}
	if _, ok := rl.reserve("192.0.2.0"); ok {
		t.Error("key over the limit was allowed")
	}

	// Once tracked keys expire, a new key gets its own entry again. The
	// overflow bucket counts toward the cap, so two must expire.
	rl.attempts["192.0.2.1"] = []time.Time{time.Now().Add(-2 * loginWindow)}
	rl.attempts["192.0.2.2"] = []time.Time{time.Now().Add(-2 * loginWindow)}
	rl.lastPrune = time.Time{}
	rl.reserve("198.51.100.1")
	if _, ok := rl.attempts["198.51.100.1"]; !ok {
		t.Error("new key not tracked after an expired key was pruned")
	}
}

// Concurrent attempts from one key must not all pass the check before any
// of them is counted.
func TestLoginLimiterReserveIsAtomic(t *testing.T) {
	rl := &loginRateLimiter{attempts: make(map[string][]time.Time), maxTracked: loginMaxTracked}
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok := rl.reserve("192.0.2.1"); ok {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := allowed.Load(); got != loginMaxAttempts {
		t.Fatalf("%d concurrent attempts allowed, want %d", got, loginMaxAttempts)
	}
}

func TestLoginLimiterRefund(t *testing.T) {
	rl := &loginRateLimiter{attempts: make(map[string][]time.Time), maxTracked: loginMaxTracked}
	// Successful logins are refunded and never use up the limit.
	for i := 0; i < loginMaxAttempts*2; i++ {
		res, ok := rl.reserve("192.0.2.1")
		if !ok {
			t.Fatalf("attempt %d blocked after refunds", i+1)
		}
		rl.refund(res)
	}
	if _, ok := rl.attempts["192.0.2.1"]; ok {
		t.Error("fully refunded key still tracked")
	}
}

// A login counted in overflow must be refunded from overflow even if the map
// has gained room by the time the password check finishes.
func TestLoginLimiterRefundUsesReservedKey(t *testing.T) {
	rl := &loginRateLimiter{attempts: make(map[string][]time.Time), maxTracked: 1}
	rl.reserve("192.0.2.1")
	res, ok := rl.reserve("192.0.2.2")
	if !ok || res.key != loginOverflowKey {
		t.Fatalf("reserve = %q, %v; want overflow, true", res.key, ok)
	}
	delete(rl.attempts, "192.0.2.1")
	rl.refund(res)
	if n := len(rl.attempts[loginOverflowKey]); n != 0 {
		t.Errorf("overflow still holds %d attempts after refund", n)
	}
}

// A successful login refunds its own reservation, not a later failure from
// the same key that was counted while the password check ran.
func TestLoginLimiterRefundRemovesOwnAttempt(t *testing.T) {
	rl := &loginRateLimiter{attempts: make(map[string][]time.Time), maxTracked: loginMaxTracked}
	success, _ := rl.reserve("192.0.2.1")
	time.Sleep(time.Millisecond)
	failure, _ := rl.reserve("192.0.2.1")
	rl.refund(success)
	got := rl.attempts["192.0.2.1"]
	if len(got) != 1 || !got[0].Equal(failure.at) {
		t.Errorf("attempts after refund = %v, want only the failure at %v", got, failure.at)
	}
}
