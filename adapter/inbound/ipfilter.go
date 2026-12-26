package inbound

import (
	"net"
	"net/netip"
	"slices"
	"sync"

	"github.com/metacubex/mihomo/common/atomic"
	C "github.com/metacubex/mihomo/constant"
)

// A listener can survive a reload. Publish the three lists together so an
// accepted connection cannot combine rules from different configurations.
type addressPrefixes struct {
	allowed, disallowed, skipAuth []netip.Prefix
}

var (
	activePrefixes atomic.TypedValue[addressPrefixes]
	prefixesMu     sync.Mutex // Serialize read-modify-write updates from PATCH and reload.
)

// UpdateAddressPrefixes preserves omitted fields. A pointer to a nil or
// empty slice explicitly clears that field, including on a full reload.
func UpdateAddressPrefixes(allowed, disallowed, skipAuth *[]netip.Prefix) {
	if allowed == nil && disallowed == nil && skipAuth == nil {
		return
	}
	prefixesMu.Lock()
	defer prefixesMu.Unlock()
	next := activePrefixes.Load()
	if allowed != nil {
		next.allowed = slices.Clone(*allowed)
	}
	if disallowed != nil {
		next.disallowed = slices.Clone(*disallowed)
	}
	if skipAuth != nil {
		next.skipAuth = slices.Clone(*skipAuth)
	}
	activePrefixes.Store(next)
}

// AddressPrefixes returns an independent copy for configuration readers.
func AddressPrefixes() (allowed, disallowed, skipAuth []netip.Prefix) {
	p := activePrefixes.Load()
	return slices.Clone(p.allowed), slices.Clone(p.disallowed), slices.Clone(p.skipAuth)
}

func SetAllowedIPs(prefixes []netip.Prefix) {
	UpdateAddressPrefixes(&prefixes, nil, nil)
}

func SetDisAllowedIPs(prefixes []netip.Prefix) {
	UpdateAddressPrefixes(nil, &prefixes, nil)
}

func AllowedIPs() []netip.Prefix {
	return slices.Clone(activePrefixes.Load().allowed)
}

func DisAllowedIPs() []netip.Prefix {
	return slices.Clone(activePrefixes.Load().disallowed)
}

func IsRemoteAddrDisAllowed(addr net.Addr) bool {
	allowed, _ := CheckRemoteAddr(addr)
	return allowed
}

// CheckRemoteAddr evaluates admission and the authentication exemption
// against one immutable snapshot, without locking the accept loop.
func CheckRemoteAddr(addr net.Addr) (allowed, skipAuth bool) {
	var m C.Metadata
	if err := m.SetRemoteAddr(addr); err != nil {
		return false, false
	}
	ip := m.AddrPort().Addr()
	p := activePrefixes.Load()
	if !prefixesContains(p.allowed, ip) || prefixesContains(p.disallowed, ip) {
		return false, false
	}
	return true, prefixesContains(p.skipAuth, ip)
}
