package core

import (
	"bytes"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestMiddleDestinationsKeepSignedDCs(t *testing.T) {
	input := []byte("# example\ndefault 2;\nproxy_for 2 192.0.2.1:8888;\nproxy_for -2 192.0.2.2:443 ; # media\nproxy_for -2 192.0.2.2:443;\n")
	got := parseMiddleDestinations(input, true)
	for dc, endpoint := range map[int16]string{2: "192.0.2.1:8888", -2: "192.0.2.2:443"} {
		if !slices.Equal(got[dc], []netip.AddrPort{netip.MustParseAddrPort(endpoint)}) {
			t.Fatalf("DC %d: unexpected route %v", dc, got[dc])
		}
	}
	for _, input := range []string{
		"proxy_for 2 hostname.example:443;", "proxy_for 2 127.0.0.1:8888;", "proxy_for 2 10.1.1.1:443;",
		"proxy_for 2 192.0.2.1:0;", "proxy_for 2 192.0.2.1:8888", "proxy_for 2 [2001:db8::1]:443;",
	} {
		if got := parseMiddleDestinations([]byte(input), true); got != nil {
			t.Fatalf("invalid route %q: parsed as %v", input, got)
		}
	}
	if got := parseMiddleDestinations([]byte("proxy_for -2 [2001:db8::1]:443;"), false); len(got[-2]) != 1 {
		t.Fatalf("IPv6 route failed: %v", got)
	}
}

func TestMiddleConfigFallsBackAndPrefersHealthyRoutes(t *testing.T) {
	config := middleConfig{refreshAt: time.Now().Add(time.Hour)}
	addresses, secret := config.candidates(-4)
	if len(addresses) < 2 || len(secret) != middleKeySize {
		t.Fatalf("fallback route or key missing: %d addresses and key size %d", len(addresses), len(secret))
	}
	preferred := addresses[len(addresses)-1]
	config.record(preferred, true)
	addresses, next := config.candidates(-4)
	if addresses[0] != preferred || !bytes.Equal(secret, next) {
		t.Fatalf("working route not preferred: %v", addresses)
	}
	config.record(preferred, false)
	addresses, _ = config.candidates(-4)
	if slices.Contains(addresses, preferred) {
		t.Fatalf("route still eligible during cooldown: %v", addresses)
	}
	byDC, _ := config.candidates(-203)
	if len(byDC) == 0 {
		t.Fatal("fallback has no route for DC -203")
	}
}
