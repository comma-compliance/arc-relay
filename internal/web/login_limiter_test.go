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

	for i := 0; i < 10; i++ {
		rl.reserve(fmt.Sprintf("192.0.2.%d", i))
	}
	if len(rl.attempts) > 3 {
		t.Fatalf("limiter tracks %d keys, want at most 3", len(rl.attempts))
	}
	if _, ok := rl.attempts["192.0.2.9"]; !ok {
		t.Error("most recent key was evicted")
	}

	// A key that is already tracked keeps accumulating and gets blocked.
	for i := 0; i < loginMaxAttempts; i++ {
		rl.record("192.0.2.9")
	}
	if rl.reserve("192.0.2.9") {
		t.Error("key over the limit was allowed")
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
			if rl.reserve("192.0.2.1") {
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
		if !rl.reserve("192.0.2.1") {
			t.Fatalf("attempt %d blocked after refunds", i+1)
		}
		rl.refund("192.0.2.1")
	}
	if _, ok := rl.attempts["192.0.2.1"]; ok {
		t.Error("fully refunded key still tracked")
	}
}
