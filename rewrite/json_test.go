package rewrite

import (
	"strings"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

func jqForTest(t *testing.T, expression string) *jsonRule {
	t.Helper()
	r, err := ParseRewrite(RawMitmRule{Url: "/", Action: C.MitmResponseJSON, New: expression})
	if err != nil {
		t.Fatalf("parse %s: %v", expression, err)
	}
	return r.(*jsonRule)
}

func TestJQProgram(t *testing.T) {
	const input = `{"items":[{"id":3,"tag":"sport"},{"id":1,"tag":"sponsor"},{"id":2,"tag":"sport"}]}`
	for _, tc := range []struct{ expr, want string }{
		{`def visible($tag): .tag == $tag; [.items[] | select(visible("sport")) | .id] | sort`, `[2,3]`},
		{`reduce .items[] as $item ({}; .[$item.tag] += $item.id)`, `{"sponsor":1,"sport":5}`},
		{`[foreach .items[] as $item (0; . + $item.id; . * 10)]`, `[30,40,60]`},
		{`[.items[] | {key:("id_\(.id)"),value:.tag}] | from_entries`, `{"id_1":"sponsor","id_2":"sport","id_3":"sport"}`},
		{`try (.items | error("blocked")) catch {message:.}`, `{"message":"blocked"}`},
		{`[range(1;5) | . * .] | add`, `30`},
		{`[[1,2],[3]] | transpose`, `[[1,3],[2,null]]`},
		{`.items | map(.tag) | join("-")`, `"sport-sponsor-sport"`},
		{`[limit(3; repeat(7))]`, `[7,7,7]`},
		{`"sport" as $t | [.items[] | select(.tag|test($t)) | .id]`, `[3,2]`},
		{`.items | group_by(.tag) | map({id: .[0].tag, count:length})`, `[{"count":1,"id":"sponsor"},{"count":2,"id":"sport"}]`},
		{`.items | map(.tag | gsub("^s";"S")) | unique`, `["Sponsor","Sport"]`},
		{`.items[0].id *= .items[2].id | .items[0].id`, `6`},
		{`.items[0].tag | @base64 | @base64d`, `"sport"`},
		{`[paths(scalars)] | length`, `6`},
		{`def walkIDs: .. | objects | select(has("id")) | .id; [walkIDs]`, `[3,1,2]`},
		{`setpath(["x",1];"a") | .x`, `[null,"a"]`},
		{`.[ "items" ] | map(.id) as [$a,$b,$c] | [$c,$b,$a]`, `[2,1,3]`},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			result, ok := jqForTest(t, tc.expr).transform([]byte(input))
			if !ok || string(result) != tc.want {
				t.Fatalf("got %s (%v), want %s", result, ok, tc.want)
			}
		})
	}
}

func TestJQProgramRejectsHostIO(t *testing.T) {
	for _, expr := range []string{`import "p" as p; p::a`, `include "x"; .`, `env`, `$ENV`, `input`, `inputs`, `def get: env; get`, `"\($ENV)"`, `[.foo] as [$x] | $ENV`, `[.[] | debug]`, `"host" | modulemeta`, `stderr`} {
		if _, err := ParseRewrite(RawMitmRule{Url: "/", Action: C.MitmRequestJSON, New: expr}); err == nil {
			t.Errorf("accepted %s", expr)
		}
	}
}

func TestJQRuntimeLimits(t *testing.T) {
	for _, expr := range []string{
		`reduce range(40) as $i ("xx"; . + .)`,
		`reduce range(40) as $i (2; . * .)`,
		`[range(1;10000) | "x" * 65536]`,
		`"abc" * .count`,
		`.count as $x | .[$x] = true`,
		`setpath([.count];"a")`,
		`[range(1;1024)] | join("x" * 2048)`,
		`[[range(1024)]] + [range(80) | []] | transpose`,
		`[repeat(1)]`,
		`try ("x" * .count) catch "unsafe"`,
		`("x" * 4096) as $s | add(range(4096) | $s)`,
		`[.items[] | . + 1], "second"`,
	} {
		t.Run(expr, func(t *testing.T) {
			r := jqForTest(t, expr)
			if got, ok := r.transform([]byte(`{"count":50000000,"items":[1,2]}`)); ok || len(got) != 0 {
				t.Fatalf("unsafe result emitted, %d bytes", len(got))
			}
		})
	}
	if _, ok := jqForTest(t, `"safe"`).transform([]byte(strings.Repeat("[", 130) + "1" + strings.Repeat("]", 130))); ok {
		t.Fatal("deep input accepted")
	}
}
