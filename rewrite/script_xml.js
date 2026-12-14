compile => (parseXML, parseHTML) => {
	const htmlNS = "http://www.w3.org/1999/xhtml"
	const namespaces = {"": htmlNS, svg: "http://www.w3.org/2000/svg", math: "http://www.w3.org/1998/Math/MathML"}
	const voidTags = new Set("area base br col embed hr img input link meta param source track wbr".split(" "))
	const rawTags = new Set("script style xmp iframe noembed noframes plaintext".split(" "))
	const checkName = name => {
		name = String(name)
		if (!name || /[\s\0>"'<=/]/.test(name)) throw Error("Invalid name")
		return name
	}
	const tokens = value => String(value).trim().split(/\s+/).filter(Boolean)
	const hyphenate = s => s.replace(/[A-Z]/g,c => "-" + c.toLowerCase())
	// Avoid splitting data URLs and quoted CSS content at embedded semicolons.
	function declarations(css) {
		const map = new Map()
		let start = 0, quote, depth = 0
		for (let i=0; i<=css.length; i++) {
			const ch = css[i] ?? ";"
			if (ch === "\\") i++
			else if (quote) { if (ch === quote) quote = null }
			else if (ch === "'" || ch === '"') quote = ch
			else if (ch === "(") depth++
			else if (ch === ")" && depth) depth--
			else if (!depth && ch === ";") {
				const part = css.slice(start,i), colon = part.indexOf(":")
				if (colon > 0) map.set(part.slice(0,colon).trim(),part.slice(colon+1).trim())
				start = i+1
			}
		}
		return map
	}
	function inlineStyle(node) {
		const read = () => declarations(node.getAttribute("style") ?? "")
		const important = /\s*!important\s*$/i
		return new Proxy({
			get cssText() { return node.getAttribute("style") ?? "" },
			set cssText(value) { node.setAttribute("style",value) },
			get length() { return read().size },
			getPropertyValue(key) { return read().get(key)?.replace(important,"") ?? "" },
			getPropertyPriority(key) { return important.test(read().get(key)) ? "important" : "" },
			setProperty(key,value,priority) {
				const map = read()
				if (value == null || value === "") map.delete(key)
				else map.set(key,String(value)+(priority === "important" ? " !important" : ""))
				this.cssText = [...map].map(([k,v]) => k+": "+v+";").join(" ")
			},
			removeProperty(key) {
				const before = this.getPropertyValue(key)
				this.setProperty(key,"")
				return before
			}
		},{
			get: (o,k) => k in o || typeof k !== "string" ? o[k] : o.getPropertyValue(hyphenate(k)),
			set(o,k,value) {
				if (k === "cssText") o.cssText = value
				else o.setProperty(hyphenate(k),value)
				return true
			}
		})
	}
	class NodeList extends Array {
		item(i) { return this[i] ?? null }
		namedItem(key) { return this.find(n => n.id === key || n.getAttribute("name") === key) ?? null }
	}
	class Node {
		constructor(doc, type, name, data = "") {
			this.ownerDocument = doc
			this.nodeType = type
			this.nodeName = name
			this.data = data
			this.parentNode = null
			this.childNodes = new NodeList()
		}
		get _doc() { return this.nodeType === 9 ? this : this.ownerDocument }
		get parentElement() { return this.parentNode?.nodeType === 1 ? this.parentNode : null }
		get children() { return this.childNodes.filter(n => n.nodeType === 1) }
		get firstChild() { return this.childNodes[0] ?? null }
		get lastChild() { return this.childNodes.at(-1) ?? null }
		get firstElementChild() { return this.children[0] ?? null }
		get lastElementChild() { return this.children.at(-1) ?? null }
		get childElementCount() { return this.children.length }
		get isConnected() { return this.getRootNode().nodeType === 9 }
		getRootNode() { let n = this; while (n.parentNode) n = n.parentNode; return n }
		hasChildNodes() { return this.childNodes.length !== 0 }
		contains(node) { for (let p = node; p; p = p.parentNode) if (p === this) return true; return false }
		_sibling(offset, element) {
			const list = this.parentNode?.childNodes
			if (!list) return null
			let i = list.indexOf(this)
			while (list[i += offset]) if (!element || list[i].nodeType === 1) return list[i]
			return null
		}
		get nextSibling() { return this._sibling(1,false) }
		get previousSibling() { return this._sibling(-1,false) }
		get nextElementSibling() { return this._sibling(1,true) }
		get previousElementSibling() { return this._sibling(-1,true) }
		get nodeValue() { return [3,7,8].includes(this.nodeType) ? this.data : null }
		set nodeValue(v) { if (this.nodeValue !== null) this.data = String(v ?? "") }
		get textContent() {
			if (this.nodeType === 9 || this.nodeType === 10) return null
			if (this.nodeValue !== null) return this.data
			return this.childNodes.filter(n => n.nodeType === 1 || n.nodeType === 3).map(n => n.textContent).join("")
		}
		set textContent(v) {
			if (this.nodeValue !== null) this.nodeValue = v
			else if (this.nodeType === 1 || this.nodeType === 11) {
				this.replaceChildren()
				if (v != null && v !== "") this.append(String(v))
			}
		}
		insertBefore(node,ref) {
			if (!(node instanceof Node) || node.nodeType === 9 || node.contains(this)) throw Error("Invalid tree insertion")
			if (ref != null && ref.parentNode !== this) throw Error("Invalid reference")
			if (node === ref) return node
			if (node.nodeType === 11) {
				for (const child of [...node.childNodes]) this.insertBefore(child,ref)
			} else {
				node.remove()
				if (node.ownerDocument !== this._doc) this._doc.adoptNode(node)
				node.parentNode = this
				if (ref == null) this.childNodes.push(node)
				else this.childNodes.splice(this.childNodes.indexOf(ref),0,node)
			}
			return node
		}
		appendChild(node) { return this.insertBefore(node,null) }
		removeChild(node) {
			if (!node || node.parentNode !== this) throw Error("Not a child")
			this.childNodes.splice(this.childNodes.indexOf(node),1)
			node.parentNode = null
			return node
		}
		replaceChild(node,old) {
			if (node !== old) { this.insertBefore(node,old); this.removeChild(old) }
			return old
		}
		remove() { this.parentNode?.removeChild(this) }
		_insert(ref,args) {
			for (const n of args) this.insertBefore(n instanceof Node ? n : this._doc.createTextNode(n),ref)
		}
		append(...args) { this._insert(null,args) }
		prepend(...args) { this._insert(this.firstChild,args) }
		before(...args) { this.parentNode?._insert(this,args) }
		after(...args) { this.parentNode?._insert(this.nextSibling,args) }
		replaceWith(...args) { this.before(...args); if (!args.includes(this)) this.remove() }
		replaceChildren(...args) {
			for (const n of this.childNodes) n.parentNode = null
			this.childNodes.length = 0
			this.append(...args)
		}
		cloneNode(deep = false) {
			const n = this.nodeType === 9 ? new Document(this.contentType) :
				this.nodeType === 1 ? this._doc.createElementNS(this.namespaceURI,this.localName) :
				new Node(this._doc,this.nodeType,this.nodeName,this.data)
			if (this.nodeType === 1) Object.assign(n.attributes,this.attributes)
			if (deep) for (const child of this.childNodes) n.appendChild(child.cloneNode(true))
			return n
		}
		_find(test, result) {
			for (const child of this.childNodes) if (child.nodeType === 1) {
				if (test(child)) {
					if (!result) return child
					result.push(child)
				}
				const found = child._find(test,result)
				if (found) return found
			}
			return null
		}
		_all(test) { const list = new NodeList(); this._find(test,list); return list }
		querySelectorAll(s) { const test = compile(s); return this._all(n => test(n,this.documentElement ?? this)) }
		querySelector(s) { const test = compile(s); return this._find(n => test(n,this.documentElement ?? this)) }
		getElementsByTagName(name) { return this._all(n => name === "*" || n.localName === n._key(name)) }
		getElementsByClassName(names) { const list = tokens(names); return this._all(n => list.length && list.every(c => n.classList.contains(c))) }
		getElementById(id) { return this._find(n => n.id === String(id)) }
	}
	for (const [key,num] of Object.entries({ELEMENT_NODE:1,TEXT_NODE:3,PROCESSING_INSTRUCTION_NODE:7,COMMENT_NODE:8,DOCUMENT_NODE:9,DOCUMENT_TYPE_NODE:10,DOCUMENT_FRAGMENT_NODE:11})) {
		Node[key] = Node.prototype[key] = num
	}
	class Element extends Node {
		constructor(doc,name,ns) {
			const html = doc._html && ns === htmlNS
			super(doc,1,html ? name.toUpperCase() : name)
			this.namespaceURI = ns
			this.localName = name
			this._html = html
			this.attributes = Object.create(null)
		}
		get tagName() { return this.nodeName }
		get style() { return inlineStyle(this) }
		set style(v) { this.setAttribute("style",v) }
		get innerText() { return this.textContent }
		set innerText(s) { this.textContent = s }
		_key(k) { return this._html ? String(k).toLowerCase() : String(k) }
		getAttribute(name) { return this.attributes[this._key(name)] ?? null }
		getAttributeNames() { return Object.keys(this.attributes) }
		setAttribute(name,value) { this.attributes[this._key(checkName(name))] = String(value) }
		removeAttribute(name) { delete this.attributes[this._key(name)] }
		hasAttribute(name) { return Object.hasOwn(this.attributes,this._key(name)) }
		hasAttributes() { return this.getAttributeNames().length > 0 }
		toggleAttribute(name,force = !this.hasAttribute(name)) {
			if (!force) this.removeAttribute(name)
			else if (!this.hasAttribute(name)) this.setAttribute(name,"")
			return !!force
		}
		get classList() {
			const node = this
			const list = () => [...new Set(tokens(node.className))]
			return {
				contains: c => list().includes(c),
				add: (...cs) => { node.className = [...new Set([...list(),...cs])].join(" ") },
				remove: (...cs) => { node.className = list().filter(c => !cs.includes(c)).join(" ") },
				toggle(c,force = !this.contains(c)) { if (force) this.add(c); else this.remove(c); return !!force },
				replace(a,b) { if (!this.contains(a)) return false; node.className = list().map(c => c === a ? b : c).join(" "); return true },
				get value() { return node.className },
				get length() { return list().length },
				item: i => list()[i] ?? null,
				toString: () => node.className,
				[Symbol.iterator]: () => list()[Symbol.iterator]()
			}
		}
		get dataset() {
			const key = k => "data-" + hyphenate(k)
			return new Proxy(Object.create(null),{
				get: (_,k) => typeof k === "string" ? this.getAttribute(key(k)) ?? undefined : undefined,
				ownKeys: () => this.getAttributeNames().filter(k=>k.startsWith("data-")).map(k=>k.slice(5).replace(/-([a-z])/g,(_,letter)=>letter.toUpperCase())),
				getOwnPropertyDescriptor: (_,k) => this.hasAttribute(key(k)) ? {configurable:true,enumerable:true} : undefined,
				set: (_,k,v) => { this.setAttribute(key(k),v); return true },
				deleteProperty: (_,k) => { this.removeAttribute(key(k)); return true }
			})
		}
		matches(s) { return compile(s)(this,this) }
		closest(s) {
			const test = compile(s)
			for (let n=this; n; n=n.parentElement) if (test(n,this)) return n
			return null
		}
		get innerHTML() { return this.childNodes.map(serialize).join("") }
		set innerHTML(markup) { this.replaceChildren(fragment(this,markup)) }
		get outerHTML() { return serialize(this) }
		set outerHTML(markup) {
			if (this.parentNode && !this.parentElement) throw Error("Invalid outerHTML context")
			if (this.parentElement) this.replaceWith(fragment(this.parentElement,markup))
		}
		_adjacent(where,make) {
			switch (where.toLowerCase()) {
			case "beforebegin": if (this.parentElement) this.before(make(this.parentElement)); break
			case "afterbegin": this.prepend(make(this)); break
			case "beforeend": this.append(make(this)); break
			case "afterend": if (this.parentElement) this.after(make(this.parentElement)); break
			default: throw new SyntaxError("Invalid position")
			}
		}
		insertAdjacentHTML(where,s) { this._adjacent(where,n => fragment(n,s)) }
		insertAdjacentText(where,s) { this._adjacent(where,() => String(s)) }
		insertAdjacentElement(where,n) { this._adjacent(where,() => n); return n }
	}
	for (const name of ["className","id","src","href","alt","title","name","value","type","rel","content","target","action","placeholder"]) {
		const key = name === "className" ? "class" : name
		Object.defineProperty(Element.prototype,name,{
			get() { return this.getAttribute(key) ?? "" },
			set(value) { this.setAttribute(key,value) }
		})
	}
	class Document extends Node {
		constructor(mime) {
			super(null,9,"#document")
			this.contentType = mime
			this._html = mime === "text/html"
		}
		get documentElement() { return this.firstElementChild }
		get doctype() { return this.childNodes.find(n => n.nodeType === 10) ?? null }
		get head() { return this.querySelector("head") }
		get body() { return this.querySelector("body, frameset") }
		get title() { return this.querySelector("title")?.textContent ?? "" }
		get images() { return this.getElementsByTagName("img") }
		get scripts() { return this.getElementsByTagName("script") }
		get forms() { return this.getElementsByTagName("form") }
		get links() { return this.querySelectorAll("a[href],area[href]") }
		getElementsByName(name) { return this._all(n => n.getAttribute("name") === String(name)) }
		set title(value) {
			const el = this.querySelector("title") ?? this.createElement("title")
			if (!el.parentNode) this.head?.append(el)
			el.textContent = value
		}
		createElement(name) {
			name = checkName(name)
			return this.createElementNS(this._html ? htmlNS : null,this._html ? name.toLowerCase() : name)
		}
		createElementNS(ns,name) { return new Element(this,checkName(name),ns) }
		createTextNode(data) { return new Node(this,3,"#text",String(data)) }
		createComment(data) { return new Node(this,8,"#comment",String(data)) }
		createDocumentFragment() { return new Node(this,11,"#document-fragment") }
		adoptNode(node) {
			node.remove()
			const visit = n => { n.ownerDocument = this; n.childNodes.forEach(visit) }
			visit(node)
			return node
		}
		importNode(node,deep) { return this.adoptNode(node.cloneNode(deep)) }
	}
	function build(parent,events) {
		const doc = parent._doc
		for (const [type,name,...attrs] of JSON.parse(events)) {
			switch (type) {
			case "html": case "element": {
				const ns = type === "html" ? namespaces[attrs.shift()] : null
				parent = parent.appendChild(new Element(doc,name,ns))
				// The tree builder may retain duplicate attributes; the first wins.
				for (let i=0; i<attrs.length; i+=2) parent.attributes[attrs[i]] ??= attrs[i+1]
				break
			}
			case "end": parent = parent.parentNode; break
			case "text": parent.appendChild(doc.createTextNode(name)); break
			case "comment": parent.appendChild(doc.createComment(name)); break
			case "doctype": parent.appendChild(new Node(doc,10,name)); break
			case "instruction": parent.appendChild(new Node(doc,7,name,attrs[0])); break
			}
		}
		return parent
	}
	function fragment(context,markup) {
		const doc = context._doc, frag = doc.createDocumentFragment()
		if (doc._html) {
			const ns = context.namespaceURI === namespaces.svg ? "svg" : context.namespaceURI === namespaces.math ? "math" : ""
			return build(frag,parseHTML(String(markup),context.localName,ns))
		}
		const wrapper = build(frag,parseXML("<root>"+markup+"</root>")).firstChild
		frag.replaceChildren(...wrapper.childNodes)
		return frag
	}
	function escape(s,html) {
		const text = s.replaceAll("&","&amp;").replaceAll("<","&lt;").replaceAll(">","&gt;")
		return html ? text.replaceAll("\u00a0","&nbsp;") : text
	}
	function serialize(node) {
		const html = node._doc._html
		switch (node.nodeType) {
		case 3: return node.parentNode?._html && rawTags.has(node.parentNode.localName) ? node.data : escape(node.data,html)
		case 8: return "<!--"+node.data+"-->"
		case 7: return "<?"+node.nodeName+" "+node.data+"?>"
		case 10: return "<!DOCTYPE "+node.nodeName+">"
		case 9: case 11: return node.childNodes.map(serialize).join("")
		}
		let start = "<"+node.localName
		for (const [key,value] of Object.entries(node.attributes))
			start += " "+key+'="'+escape(value,html).replaceAll('"',"&quot;")+'"'
		if (node._html && voidTags.has(node.localName)) return start+">"
		if (!html && !node.childNodes.length) return start+"/>"
		return start+">"+node.innerHTML+"</"+node.localName+">"
	}
	class DOMParser {
		parseFromString(input,mime) {
			const doc = new Document(mime)
			if (doc._html) return build(doc,parseHTML(String(input),"",""))
			if (!["application/xml","text/xml","application/xhtml+xml","image/svg+xml"].includes(mime))
				throw new TypeError("Expected HTML or XML")
			return build(doc,parseXML(String(input)))
		}
	}
	class XMLSerializer {
		serializeToString(node) { return serialize(node) }
	}
	Object.assign(globalThis,{DOMParser,XMLSerializer,Node,NodeList,Document,Element})
}
