package rewrite

import (
	"context"
	"strings"
	"testing"
	"time"
)

const testModuleID = "8ca3824b-c8f0-4f1a-803a-179b2e2a1066"

func TestModuleScopeUsesTrustedID(t *testing.T) {
	first, _ := compileScript(CompatScript(`$done({})`, "one", "qx", false))
	second, _ := compileScriptEntry(CompatScript(`$done("ok")`, "two", "surge", true), "run")
	injected, _ := compileScript(compatibilityMarker + `{"family":"qx","moduleID":"` + testModuleID + `"}
	function rewrite() { $done({}) }`)
	if first == nil || second == nil || injected == nil {
		t.Fatal("compilation failed")
	}
	first.setModule(testModuleID)
	second.setModule(testModuleID)
	if first.storageScope != second.storageScope || first.storageScope == injected.storageScope || injected.moduleID != "" {
		t.Fatal("storage must depend only on trusted catalog identity")
	}
	second.setModule("26fe97ed-43c2-49cc-b38a-a8286c8f0265")
	if first.storageScope == second.storageScope {
		t.Fatal("unrelated modules share storage")
	}
}

func TestModuleTriggerInput(t *testing.T) {
	for _, tc := range []struct{ trigger, input, code, want string }{
		{"panel", "auto-interval", `$done({title:$trigger, content:$input})`, `{"title":"auto-interval","content":"auto-interval"}`},
		{"panel", "", `$done($trigger)`, "button"},
		{"generic", "Example", `$done($environment.params.node)`, "Example"},
		{"node", `{"node":"A","nodeInfo":{"name":"B"}}`, `$done($environment.params.nodeInfo.name)`, "B"},
		{"event", `{"event":"network-changed"}`, `$done($event.event)`, "network-changed"},
		{"network-changed", "", `$done($event.trigger)`, "network-changed"},
	} {
		source := CompatScript(tc.code, "", "surge", true)
		got, err := RunModuleScriptTask(t.Context(), source, tc.trigger, tc.input, nil, testModuleID)
		if err != nil || got != tc.want {
			t.Errorf("%s: got %q, err %v", tc.trigger, got, err)
		}
	}
}

func TestModuleLibraryHostDetection(t *testing.T) {
	for _, family := range []string{"stash", "surge", "loon", "qx"} {
		source := CompatScript(`const host = $environment["stash-version"] ? "stash" :
			$environment["surge-version"] ? "surge" : "$task" in globalThis ? "qx" : "loon";
			const now = host === "surge" ? Date.now()/1000 : Date.now();
			Promise.resolve().finally(()=>{ if (Math.abs(now - $script.startTime) < 1000) $done(host) })`, "", family, true)
		got, err := RunModuleScriptTask(t.Context(), source, "manual", "", nil, testModuleID)
		if err != nil || got != family {
			t.Fatalf("%s got %q: %v", family, got, err)
		}
	}
}

func TestModuleWebHelpers(t *testing.T) {
	source := CompatScript(`
		const u = new URL("/a?q=a+b", "https://probe.test")
		const bytes = new TextEncoder().encode(atob(btoa(u.searchParams.get("q"))))
		const id = setTimeout(() => $done("late"), 3000)
		clearTimeout(id)
		let count = 0
		const interval = setInterval(() => {
			if (++count === 2) {
				clearInterval(interval)
				$done(new TextDecoder().decode(bytes))
			}
		}, 1)
	`, "", "loon", true)
	got, err := RunScriptTask(t.Context(), source, "manual", "", nil)
	if err != nil || got != "a b" {
		t.Fatalf("got %q: %v", got, err)
	}
	native := `function run(event,done) { setTimeout(() => done(btoa("ok")), 1) }`
	if got, err := RunScriptTask(t.Context(), native, "manual", "", nil); err != nil || got != "b2s=" {
		t.Fatalf("native timer: %q, %v", got, err)
	}
}

func TestModuleTimersBounded(t *testing.T) {
	for _, body := range []string{
		`setTimeout(()=>$done("late"),3000)`,
		`for(let i=0;i<1000;i++) setInterval(() => {},1000); $done("bad")`,
		`setInterval(()=>{while(true){}},1)`,
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		_, err := RunScriptTask(ctx, CompatScript(body, "", "surge", true), "manual", "", nil)
		cancel()
		if err == nil || strings.Contains(err.Error(), "bad") {
			t.Errorf("unbounded timer: %v", err)
		}
	}
}

func TestScriptModuleXML(t *testing.T) {
	code := CompatScript(`
		const xml = '<items><item id="a">1&amp;2</item><item class="remove"/></items>'
		const doc = new DOMParser().parseFromString(xml, "application/xml")
		doc.querySelector(".remove").remove()
		const first = doc.getElementById("a")
		first.setAttribute("name", first.textContent)
		first.textContent = "<new>"
		$done(new XMLSerializer().serializeToString(doc))
	`, "", "loon", true)
	got, err := RunScriptTask(t.Context(), code, "manual", "", nil)
	if err != nil || got != `<items><item id="a" name="1&amp;2">&lt;new&gt;</item></items>` {
		t.Fatalf("xml %q, %v", got, err)
	}
	for _, input := range []string{"<a></b>", "<a/><b/>", "<!DOCTYPE doc><doc/>", strings.Repeat("<x>", 100) + strings.Repeat("</x>", 100)} {
		if _, err := parseScriptXML(input); err == nil {
			t.Fatalf("accepted invalid XML: %s", input)
		}
	}
}
