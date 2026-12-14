package config

import (
	"net/netip"
	"regexp"
	"strings"

	C "github.com/metacubex/mihomo/constant"
)

// Imported MITM scopes may contain partial first labels, unlike the
// ordinary domain trie. Match the suffix exactly, without crossing dots.
type mitmLabelGlob struct{ prefix, suffix, domain string }

var mitmPartialHost = regexp.MustCompile(`^([a-z0-9_-]*)\*([a-z0-9_-]*)[.]([a-z0-9_][a-z0-9_-]*(?:[.][a-z0-9_][a-z0-9_-]*)+)$`)

func (m mitmLabelGlob) MatchDomain(host string) bool {
	label, domain, ok := strings.Cut(host, ".")
	return ok && domain == m.domain && len(label) >= len(m.prefix)+len(m.suffix) &&
		strings.HasPrefix(label, m.prefix) && strings.HasSuffix(label, m.suffix)
}

type mitmIPv6 map[netip.Addr]bool

func (m mitmIPv6) MatchDomain(host string) bool {
	if !strings.Contains(host, ":") {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && m[ip]
}

func splitMitmHosts(domains []string) ([]string, []C.DomainMatcher) {
	var regular []string
	var special []C.DomainMatcher
	var ips mitmIPv6
	for _, host := range domains {
		if strings.Contains(host, ":") {
			if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
				if ips == nil {
					ips = make(mitmIPv6)
					special = append(special, ips)
				}
				ips[ip] = true
				continue
			}
		}
		if strings.Contains(host, "*") && !strings.HasPrefix(host, "*.") {
			if parts := mitmPartialHost.FindStringSubmatch(strings.ToLower(host)); parts != nil {
				special = append(special, mitmLabelGlob{parts[1], parts[2], parts[3]})
				continue
			}
		}
		regular = append(regular, host)
	}
	return regular, special
}
