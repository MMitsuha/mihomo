(function compile(input, depth = 0) {
	const text = String(input).trim()
	const fail = () => { throw new SyntaxError("Invalid or unsupported selector") }
	if (!text || text.length > 4096 || depth > 12) fail()
	let pos = 0
	function take(expr) {
		expr.lastIndex = pos
		const m = expr.exec(text)
		if (m) pos = expr.lastIndex
		return m?.[0] ?? ""
	}
	function space() { return take(/\s+/y) }
	function unescape(s) {
		return s.replace(/\\([a-f\d]{1,6}\s?|.)/gi, (_, value) =>
			/^[a-f\d]/i.test(value) ? String.fromCodePoint(parseInt(value,16)) : value)
	}
	function name() {
		const word = take(/(?:[\w\-\u0080-\uFFFF]|\\(?:[a-f\d]{1,6}\s?|.))+/iy)
		if (!word) fail()
		return unescape(word)
	}
	function attribute() {
		space()
		const key = name()
		space()
		if (take(/\]/y)) return n => n.hasAttribute(key)
		const op = take(/[~|^$*]?=/y)
		if (!op) fail()
		space()
		const quoted = take(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/y)
		let wanted = quoted ? unescape(quoted.slice(1,-1)) : name()
		space()
		const ignoreCase = take(/[is]/iy).toLowerCase() === "i"
		if (ignoreCase) wanted = wanted.toLowerCase()
		space()
		if (!take(/\]/y)) fail()
		return n => {
			let value = n.getAttribute(key)
			if (value === null) return false
			if (ignoreCase) value = value.toLowerCase()
			switch (op) {
			case "=": return value === wanted
			case "~=": return wanted !== "" && value.split(/\s+/).includes(wanted)
			case "|=": return value === wanted || value.startsWith(wanted + "-")
			case "^=": return wanted !== "" && value.startsWith(wanted)
			case "$=": return wanted !== "" && value.endsWith(wanted)
			case "*=": return wanted !== "" && value.includes(wanted)
			}
		}
	}
	function argument() {
		if (!take(/\(/y)) fail()
		const start = pos
		let level = 1, quote
		while (pos < text.length) {
			const ch = text[pos++]
			if (ch === "\\") pos++
			else if (quote) { if (ch === quote) quote = null }
			else if (ch === "'" || ch === '"') quote = ch
			else if (ch === "(") level++
			else if (ch === ")" && --level === 0) return text.slice(start,pos-1).trim()
		}
		fail()
	}
	function pseudo() {
		const key = name().toLowerCase()
		switch (key) {
		case "scope": return (n,s) => n === s
		case "root": return n => n === n.ownerDocument.documentElement
		case "empty": return n => !n.childNodes.some(c => c.nodeType === 1 || (c.nodeType === 3 && c.data))
		case "checked": return n => n.hasAttribute("checked") || n.hasAttribute("selected")
		case "disabled": case "required": case "selected": return n => n.hasAttribute(key)
		case "enabled": return n => !n.hasAttribute("disabled")
		case "link": case "any-link": return n => /^(a|area|link)$/.test(n.localName) && n.hasAttribute("href")
		case "not": case "where": case "is": {
			const test = compile(argument(),depth+1)
			return (n,s) => test(n,s) !== (key === "not")
		}
		case "has": {
			const arg = argument()
			const relative = /^[>+~]/.test(arg)
			const test = compile((relative ? ":scope " : "") + arg,depth+1)
			return n => !!(/^[+~]/.test(arg) ? n.parentNode : n)?._find(c => test(c,n))
		}
		}
		if (!/^(?:first|last|only|nth|nth-last)-(?:child|of-type)$/.test(key)) fail()
		const formula = key.startsWith("nth") ? argument().toLowerCase().replace(/\s+/g,"") : "1"
		const expr = formula === "even" ? "2n" : formula === "odd" ? "2n+1" : formula
		const match = /^([+-]?\d*)n([+-]\d+)?$/.exec(expr)
		if (!match && !/^[+-]?\d+$/.test(expr)) fail()
		const a = match ? Number(/^[+-]?$/.test(match[1]) ? match[1]+"1" : match[1]) : 0
		const b = match ? Number(match[2] || 0) : Number(expr)
		return n => {
			let nodes = n.parentNode?.children ?? [n]
			if (key.endsWith("of-type")) nodes = nodes.filter(c => c.tagName === n.tagName)
			if (key.startsWith("only")) return nodes.length === 1
			const i = nodes.indexOf(n)
			const delta = (key.includes("last") ? nodes.length-i : i+1) - b
			return a === 0 ? delta === 0 : delta%a === 0 && delta/a >= 0
		}
	}
	function compound() {
		const tests = []
		const start = pos
		if (!take(/\*/y) && /[\w\u0080-\uffff\\-]/.test(text[pos] ?? "")) {
			const tag = name()
			tests.push(n => n.localName === (n._html ? tag.toLowerCase() : tag))
		}
		for (;;) {
			if (take(/#/y)) { const id = name(); tests.push(n => n.id === id) }
			else if (take(/\./y)) { const token = name(); tests.push(n => n.classList.contains(token)) }
			else if (take(/\[/y)) tests.push(attribute())
			else if (take(/:/y)) tests.push(pseudo())
			else break
		}
		if (start === pos) fail()
		return (n,s) => n != null && tests.every(test => test(n,s))
	}
	const groups = []
	do {
		space()
		const parts = [compound()], ops = []
		while (pos < text.length) {
			const gap = space()
			if (pos === text.length || text[pos] === ",") break
			const op = take(/[>+~]/y) || (gap && " ")
			if (!op || parts.length >= 64) fail()
			space()
			ops.push(op)
			parts.push(compound())
		}
		// Match right to left so that ancestry and sibling tests apply to the
		// candidate itself, not just to one of the original query's descendants.
		groups.push(function matches(n,scope,index = parts.length-1) {
			if (!parts[index](n,scope)) return false
			if (index === 0) return true
			const op = ops[index-1]
			if (op === ">") return matches(n.parentElement,scope,index-1)
			if (op === "+") return matches(n.previousElementSibling,scope,index-1)
			const step = op === " " ? "parentElement" : "previousElementSibling"
			for (let p = n[step]; p; p = p[step]) if (matches(p,scope,index-1)) return true
			return false
		})
	} while (take(/,/y))
	return (n,s) => groups.some(test => test(n,s))
})
