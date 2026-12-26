package inbound

import (
	"net"
	"net/netip"
	"slices"
	"testing"
)

func TestPrefixListsOwnTheirStorage(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func([]netip.Prefix)
		get  func() []netip.Prefix
	}{
		{"allowed", SetAllowedIPs, AllowedIPs},
		{"disallowed", SetDisAllowedIPs, DisAllowedIPs},
		{"skip-auth", SetSkipAuthPrefixes, SkipAuthPrefixes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer tc.set(tc.get())
			want := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")}
			input := slices.Clone(want)
			tc.set(input)
			input[0] = netip.Prefix{}
			got := tc.get()
			if !slices.Equal(got, want) {
				t.Fatalf("input mutation changed the live configuration: %v", got)
			}
			got[1] = netip.Prefix{}
			if !slices.Equal(tc.get(), want) {
				t.Fatal("getter exposed the live configuration")
			}
			tc.set(nil)
			if tc.get() != nil {
				t.Fatal("setting nil did not clear the list")
			}
		})
	}
}

func TestRemoteAddressFilter(t *testing.T) {
	allowed, disallowed, skipAuth := AddressPrefixes()
	defer UpdateAddressPrefixes(&allowed, &disallowed, &skipAuth)
	SetAllowedIPs([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")})
	SetDisAllowedIPs([]netip.Prefix{netip.MustParsePrefix("192.0.2.8/32")})
	SetSkipAuthPrefixes([]netip.Prefix{netip.MustParsePrefix("2001:db8:1::/48")})
	for _, tc := range []struct {
		ip                string
		allowed, skipAuth bool
	}{
		{"192.0.2.1", true, false},
		{"::ffff:192.0.2.8", false, false},
		{"198.51.100.1", false, false},
		{"2001:db8:1::1", true, true},
		{"2001:db8:2::1", true, false},
	} {
		addr := &net.TCPAddr{IP: net.ParseIP(tc.ip), Port: 9000}
		gotAllowed, gotSkip := CheckRemoteAddr(addr)
		if gotAllowed != tc.allowed || gotSkip != tc.skipAuth ||
			IsRemoteAddrDisAllowed(addr) != tc.allowed || SkipAuthRemoteAddr(addr) != tc.skipAuth ||
			SkipAuthRemoteAddress(addr.String()) != tc.skipAuth {
			t.Errorf("%s: allowed=%v skipAuth=%v", tc.ip, gotAllowed, gotSkip)
		}
	}
	if ok, skip := CheckRemoteAddr(nil); ok || skip {
		t.Fatal("accepted an invalid address")
	}
}

func TestConcurrentAddressPrefixReload(t *testing.T) {
	allowed, disallowed, skipAuth := AddressPrefixes()
	defer UpdateAddressPrefixes(&allowed, &disallowed, &skipAuth)
	a := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	b := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	addr := &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 9000}
	UpdateAddressPrefixes(&a, &b, &a)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 1000 {
			UpdateAddressPrefixes(&b, &a, &b)
			UpdateAddressPrefixes(&a, &b, &a)
		}
	}()
	for range 1000 {
		// Both configurations either admit and exempt this address or
		// reject it. An admission without an exemption mixes generations.
		if ok, skip := CheckRemoteAddr(addr); ok != skip {
			t.Error("listener combined different configurations")
			break
		}
		allow, deny, skip := AddressPrefixes()
		if !slices.Equal(allow, skip) || slices.Equal(allow, deny) {
			t.Error("configuration reader combined different generations")
			break
		}
	}
	<-done
}
