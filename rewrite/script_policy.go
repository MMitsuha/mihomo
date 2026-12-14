package rewrite

import (
	"context"
	_ "embed"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"time"

	quickjs "github.com/go-quickjs/go-quickjs"
	"github.com/metacubex/mihomo/component/resolver"
)

//go:embed script_policy.js
var policyBridge string

var scriptPolicy struct {
	sync.RWMutex
	run     func(moduleID, group, target string) string
	control func(moduleID, operation, value string) string
	network string
}

func SetScriptPolicy(run func(moduleID, group, target string) string) {
	SetScriptControls(run, nil)
}

// Replace both grant sets together. A reload must also revoke access for VMs
// started under the previous configuration.
func SetScriptControls(run, control func(string, string, string) string) {
	scriptPolicy.Lock()
	defer scriptPolicy.Unlock()
	scriptPolicy.run = run
	scriptPolicy.control = control
}

// SetScriptNetworkType only accepts interface classes, never SSIDs or addresses.
func SetScriptNetworkType(kind string) {
	switch kind {
	case "wifi", "cellular", "wired", "other":
	default:
		kind = "unavailable"
	}
	scriptPolicy.Lock()
	scriptPolicy.network = kind
	scriptPolicy.Unlock()
}

func installScriptPolicy(ctx context.Context, vm *quickjs.Runtime, network *scriptNetwork) error {
	moduleID := network.moduleID
	if moduleID == "" {
		return nil
	}
	install, err := vm.EvalContext(ctx, policyBridge)
	if err != nil {
		return err
	}
	count := 0
	_, err = install.CallContext(ctx, func(api, group, target quickjs.Value) string {
		if ctx.Err() != nil || count >= 32 || !api.IsString() || !group.IsString() || !target.IsString() {
			return "null"
		}
		count++
		g, t := group.String(), target.String()
		if len(g) > 1024 || len(t) > 1024 || (g == "" && t != "") {
			return "null"
		}
		scriptPolicy.RLock()
		defer scriptPolicy.RUnlock()
		switch api.String() {
		case "group":
			if scriptPolicy.run != nil {
				return scriptPolicy.run(moduleID, g, t)
			}
		case "control":
			if scriptPolicy.control != nil {
				if g == "network" {
					t = scriptPolicy.network
					if t == "" {
						t = "unavailable"
					}
				}
				return scriptPolicy.control(moduleID, g, t)
			}
		}
		return "null"
	}, network.resolveHost)
	return err
}

// DNS shares the HTTP budget and host list, and never accepts a custom
// resolver. Only ordinary A/AAAA answers cross the script boundary.
func (n *scriptNetwork) resolveHost(host, timeout string) string {
	ms, err := strconv.Atoi(timeout)
	if err != nil || ms < 1 || ms > 30000 || len(host) > 253 || host == "" {
		return `"INVALID_ARGUMENT"`
	}
	permitted := false
	for _, allowed := range n.hosts {
		if strings.EqualFold(allowed, host) {
			permitted = true
			break
		}
	}
	if !permitted {
		return `"HOST_NOT_ALLOWED"`
	}
	if n.requests.Add(1) > 8 {
		return `"TOO_MANY_REQUESTS"`
	}
	ctx, cancel := context.WithTimeout(n.ctx, time.Duration(ms)*time.Millisecond)
	defer cancel()
	ips, err := resolver.LookupIP(ctx, host)
	if ctx.Err() != nil {
		return `"TIMEOUT"`
	}
	if err != nil || len(ips) == 0 {
		return `"QUERY_FAILED"`
	}
	answers := make([]map[string]any, 0, min(64, len(ips)))
	for _, ip := range ips[:cap(answers)] {
		ip = ip.Unmap()
		kind := "A"
		if ip.Is6() {
			kind = "AAAA"
		}
		answers = append(answers, map[string]any{"name": host, "value": ip.String(), "type": kind, "ttl": 0})
	}
	data, _ := json.Marshal(answers)
	return string(data)
}
