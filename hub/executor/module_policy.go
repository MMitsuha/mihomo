package executor

import (
	"encoding/json"
	"slices"

	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/component/profile/cachefile"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"
)

type groupSelection struct {
	Now   string   `json:"now"`
	All   []string `json:"all"`
	Type  string   `json:"type"`
	Kinds []string `json:"kinds"`
}

func memberKind(node C.Proxy) string {
	if _, ok := node.Adapter().(outboundgroup.ProxyGroup); ok {
		return "group"
	}
	switch node.Type() {
	case C.Direct, C.Reject, C.RejectDrop, C.Pass, C.Compatible, C.Dns:
		return "buildin"
	default:
		return "node"
	}
}

func policyJSON(value any) string {
	data, err := json.Marshal(value)
	if err != nil || len(data) > 256<<10 {
		return "null"
	}
	return string(data)
}

// Follow the active selection rather than assuming a GLOBAL entry has an
// available proxy. Empty groups, loops and a direct/reject fallback do not
// qualify for a script-initiated switch to global mode.
func globalExit(proxy C.Proxy) bool {
	for depth := 0; depth < 16 && proxy != nil; depth++ {
		group, ok := proxy.Adapter().(outboundgroup.ProxyGroup)
		if !ok {
			return memberKind(proxy) == "node"
		}
		now := group.Now()
		if now == "" {
			return false
		}
		proxy = nil
		for _, node := range group.Proxies() {
			if node.Name() == now {
				proxy = node
				break
			}
		}
	}
	return false
}

func moduleControl(grants map[string]bool, proxies map[string]C.Proxy, rules []C.Rule, ipv6 bool) func(string, string, string) string {
	var final string
	for _, rule := range rules {
		if rule.RuleType() == C.MATCH {
			final = rule.Adapter()
			break
		}
	}
	return func(id, operation, value string) string {
		if !grants[id] {
			return "null"
		}
		switch operation {
		case "mode":
			return policyJSON(tunnel.Mode().String())
		case "set-mode":
			m, ok := tunnel.ModeMapping[value]
			if !ok || m == tunnel.Global && !globalExit(proxies["GLOBAL"]) {
				return "false"
			}
			tunnel.SetMode(m)
			return "true"
		case "network":
			return policyJSON(map[string]any{"type": value, "ipv6": ipv6, "available": value != "unavailable"})
		case "config":
			names := []string{}
			size := 0
			for name, p := range proxies {
				if _, ok := p.Adapter().(outboundgroup.ProxyGroup); ok && name != "GLOBAL" {
					size += len(name) + 3
					if size > 256<<10 {
						return "null"
					}
					names = append(names, name)
				}
			}
			slices.Sort(names)
			builtins := []string{}
			for _, name := range []string{"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"} {
				if proxies[name] != nil {
					builtins = append(builtins, name)
				}
			}
			modeID := map[tunnel.TunnelMode]int{tunnel.Direct: 0, tunnel.Rule: 1, tunnel.Global: 2}
			data := map[string]any{"all_policy_groups": names, "all_buildin_nodes": builtins, "running_model": modeID[tunnel.Mode()]}
			if final != "" {
				data["final"] = final
			}
			if p := proxies["GLOBAL"]; p != nil {
				if g, ok := p.Adapter().(outboundgroup.ProxyGroup); ok {
					data["global_proxy"] = g.Now()
				}
			}
			return policyJSON(data)
		default:
			return "null"
		}
	}
}

// Expose names only, never the full controller response (servers and credentials).
func modulePolicy(grants map[string]bool, proxies map[string]C.Proxy) func(string, string, string) string {
	return func(id, group, target string) string {
		if !grants[id] {
			return "null"
		}
		if target != "" {
			p := proxies[group]
			if p == nil {
				return "false"
			}
			selector, ok := p.Adapter().(outboundgroup.SelectAble)
			if !ok || selector.Set(target) != nil {
				return "false"
			}
			cachefile.Cache().SetSelected(group, target)
			return "true"
		}
		result := make(map[string]groupSelection)
		size := 0
		for name, p := range proxies {
			if group != "" && name != group {
				continue
			}
			g, ok := p.Adapter().(outboundgroup.ProxyGroup)
			if !ok {
				continue
			}
			item := groupSelection{Now: g.Now(), All: []string{}, Type: p.Type().String(), Kinds: []string{}}
			size += len(name) + len(item.Now) + 64
			if size > 256<<10 {
				return "null"
			}
			for _, node := range g.Proxies() {
				size += len(node.Name()) + 16
				if size > 256<<10 {
					return "null"
				}
				item.All = append(item.All, node.Name())
				item.Kinds = append(item.Kinds, memberKind(node))
			}
			if group != "" {
				return policyJSON(item)
			}
			result[name] = item
		}
		if group != "" {
			return "null"
		}
		return policyJSON(result)
	}
}
