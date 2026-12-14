package rewrite

import (
	"strings"
	"testing"
)

func TestModuleHTML(t *testing.T) {
	for _, tc := range []struct{ name, source, want string }{
		{"style and attributes", `
			const doc = parse('<main><a href="/" style="background: url(x;y); color: red" data-item-id="7">x</a></main>')
			const a = doc.links.item(0)
			a.style.backgroundColor = "white"
			a.style.removeProperty("color")
			a.style.setProperty("display","block","important")
			$done([a.style.background, a.style.getPropertyPriority("display"), a.style.backgroundColor,
				a.style.length,Object.keys(a.dataset),a.dataset.itemId])
		`, `["url(x;y)","important","white",3,["itemId"],"7"]`},
		{"inert document", `
			const doc = parse('<!doctype html><title>A &amp; B</title><p>Hello<br>world<script>throw "inert"</script><img src="x">')
			doc.querySelector("img").remove()
			$done([doc.title, doc.documentElement.tagName, doc.body.innerHTML])
		`, `["A & B","HTML","<p>Hello<br>world<script>throw \"inert\"</script></p>"]`},
		{"selectors", `
			const doc = parse('<ul id="links"><li class="skip">X<li><a data-id="promo-1">A</a><li><a data-id="other">B</a></ul>')
			const ul = doc.body.firstElementChild
			const a = doc.querySelector('body ul#links > li:not(.skip):nth-child(2) [data-id^="PROMO-" i]')
			$done([a.closest('li').textContent, a.matches('a[data-id]'), ul.querySelectorAll(':scope > li:has(a), #missing').length,
				doc.querySelector('.skip + li ~ li:last-child').textContent])
		`, `["A",true,2,"B"]`},
		{"fragment context", `
			const doc = parse('<table></table>')
			const table = doc.querySelector("table")
			table.innerHTML = '<tr><td>A &amp; B</td></tr>'
			const td = doc.getElementsByTagName('td').item(0)
			td.insertAdjacentHTML("afterend", "<td>C")
			td.classList.add("one", "two")
			td.classList.toggle("one")
			td.dataset.price = "1"
			td.textContent += ' <new>'
			$done(table.outerHTML)
		`, `<table><tbody><tr><td class="two" data-price="1">A &amp; B &lt;new&gt;</td><td>C</td></tr></tbody></table>`},
		{"move clone replace", `
			const doc = parse("<main><b>old</b></main>")
			const main = doc.querySelector('main')
			const b = main.firstChild
			const frag = doc.createDocumentFragment()
			const i = doc.createElement("i")
			i.append("hello")
			frag.append(i, b.cloneNode(true))
			b.replaceWith(frag)
			i.nextElementSibling.outerHTML = '<strong>OK</strong>'
			main.prepend(i.nextElementSibling)
			$done([main.outerHTML, b.isConnected, frag.childNodes.length])
		`, `["<main><strong>OK</strong><i>hello</i></main>",false,0]`},
		{"foreign markup", `
			const doc = parse('<svg viewBox="0 0 1 1"><path/></svg>')
			const svg = doc.querySelector("svg")
			$done([svg.namespaceURI, svg.firstChild.tagName, svg.getAttribute('viewBox')])
		`, `["http://www.w3.org/2000/svg","path","0 0 1 1"]`},
		{"bounded input", `
			let failed = 0
			for (const s of ['x'.repeat(257*1024), '<div>'.repeat(90), '<br>'.repeat(9000)]) {
				try { parse(s) } catch { failed++ }
			}
			$done(String(failed))
		`, "3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code := CompatScript(`const parse = s => new DOMParser().parseFromString(s, "text/html");`+tc.source, "", "surge", true)
			got, err := RunScriptTask(t.Context(), code, "manual", "", nil)
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestModuleHTMLRequestBody(t *testing.T) {
	p, err := compileScript(CompatScript(`
		const doc = new DOMParser().parseFromString($response.body, 'text/html')
		for (const node of doc.querySelectorAll('aside, [hidden]')) node.remove()
		$done({body:new XMLSerializer().serializeToString(doc)})
	`, "", "loon", false))
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.run(scriptMessage{URL: "https://example.test/", Status: 200, BodyBytes: []byte("<!doctype html><p>good</p><aside>drop</aside><div hidden>also drop</div>")})
	if err != nil || !strings.Contains(string(result.BodyBytes), "<body><p>good</p></body>") {
		t.Fatalf("body %s, %v", result.BodyBytes, err)
	}
}
