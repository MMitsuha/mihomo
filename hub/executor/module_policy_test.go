package executor

import (
	"testing"

	"github.com/metacubex/mihomo/adapter/outboundgroup"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/rewrite"
	"github.com/metacubex/mihomo/tunnel"
)

type controlNode struct {
	C.Proxy
	name  string
	kind  C.AdapterType
	group *controlGroup
}

func (n *controlNode) Name() string        { return n.name }
func (n *controlNode) Type() C.AdapterType { return n.kind }
func (n *controlNode) Adapter() C.ProxyAdapter {
	if n.group != nil {
		return n.group
	}
	return nil
}

type controlGroup struct {
	outboundgroup.ProxyGroup
	selected string
	members  []C.Proxy
}

func (g *controlGroup) Now() string        { return g.selected }
func (g *controlGroup) Proxies() []C.Proxy { return g.members }

func TestModuleSystemControl(t *testing.T) {
	defer tunnel.SetMode(tunnel.Mode())
	tunnel.SetMode(tunnel.Rule)
	node := &controlNode{name: "Demo", kind: C.Http}
	direct := &controlNode{name: "DIRECT", kind: C.Direct}
	group := &controlNode{name: "Selected", kind: C.Selector, group: &controlGroup{selected: "Demo", members: []C.Proxy{node, direct}}}
	global := &controlNode{name: "GLOBAL", kind: C.Selector, group: &controlGroup{selected: "Selected", members: []C.Proxy{group}}}
	proxies := map[string]C.Proxy{"Selected": group, "GLOBAL": global, "DIRECT": direct}
	grants := map[string]bool{"active": true}
	rewrite.SetScriptControls(modulePolicy(grants, proxies), moduleControl(grants, proxies, nil, true))
	defer rewrite.SetScriptPolicy(nil)
	rewrite.SetScriptNetworkType("wifi")
	defer rewrite.SetScriptNetworkType("unavailable")
	run := func(module, family, source, want string) {
		t.Helper()
		script := rewrite.CompatScript(source, "", family, true)
		got, err := rewrite.RunModuleScriptTask(t.Context(), script, "manual", "", nil, module)
		if err != nil || got != want {
			t.Errorf("%s: %s: got %q err=%v, want %q", family, source, got, err, want)
		}
	}
	run("denied", "surge", `$done([$network,proxycat.mode(),$surge.setOutboundMode("direct"),proxycat.groups()])`, `[null,null,false,{}]`)
	run("active", "surge", `$done([$network.type,$network.ipv6,$surge.outboundMode(),$surge.selectGroupDetails("Selected").now])`, `["wifi",true,"rule","Demo"]`)
	run("active", "loon", `const cfg=JSON.parse($config.getConfig());$done([cfg.running_model,cfg.all_policy_groups,cfg.all_buildin_nodes,cfg.global_proxy])`, `[1,["Selected"],["DIRECT"],"Selected"]`)
	run("active", "loon", `$config.getSubPolicies("Selected",s=>$done(JSON.parse(s)))`, `[{"name":"Demo","type":"node"},{"name":"DIRECT","type":"buildin"}]`)
	run("active", "qx", `$configuration.sendMessage({action:"get_policy_state"}).then($done)`, `{"ret":{"Selected":["Selected","Demo"]}}`)
	run("active", "qx", `$configuration.sendMessage({action:"get_customized_policy",content:"Selected"}).then($done)`, `{"ret":{"Selected":{"candidates":["Demo","DIRECT"],"type":"static"}}}`)
	run("active", "qx", `$configuration.sendMessage({action:"get_running_mode"}).then($done)`, `{"ret":{"running_mode":"filter"}}`)
	run("active", "qx", `$configuration.sendMessage({action:"set_running_mode",content:{running_mode:"all_proxy"}}).then($done)`, `{"ret":{"running_mode":"all_proxy"}}`)
	if tunnel.Mode() != tunnel.Global {
		t.Fatal("script did not set global mode")
	}
	run("active", "loon", `$done([$config.setRunningModel(0),$config.setRunningModel(-1),proxycat.mode()])`, `[true,false,"direct"]`)
	group.group.selected = "DIRECT"
	run("active", "surge", `$done([$surge.setOutboundMode("global"),$surge.outboundMode()])`, `[false,"direct"]`)
	rewrite.SetScriptNetworkType("sensitive-interface-name")
	run("active", "loon", `$done($network.type)`, `unavailable`)
	rewrite.SetScriptPolicy(nil)
	run("active", "surge", `$done([$network,proxycat.mode(),$surge.setOutboundMode("rule"),proxycat.groups()])`, `[null,null,false,{}]`)
	if tunnel.Mode() != tunnel.Direct {
		t.Fatal("revoked grant still able to switch mode")
	}
}
