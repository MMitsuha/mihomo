(exposeFetch, gzip) => {
	const browserFetch = globalThis.fetch
	const encode = new TextEncoder(), decode = new TextDecoder()
	const bytes = input => input instanceof ArrayBuffer ? new Uint8Array(input) :
		ArrayBuffer.isView(input) ? new Uint8Array(input.buffer, input.byteOffset, input.byteLength) :
		typeof input === "string" ? encode.encode(input) : null
	const transform = (value, unzip) => {
		try { return gzip(bytes(value), unzip) } catch { return null }
	}
	globalThis.$utils = {
		gzip: value => transform(value, false),
		ungzip: value => transform(value, true)
	}
	let requests = 0
	// Bound pending work before the Go fetch loop can start a goroutine.
	const fetch = async (input, init = {}) => {
		if (++requests > 8) throw new TypeError("Request limit")
		const req = new Request(input, init)
		const policies = [init.policy, init.node, init.opts?.policy].filter(v => v != null)
		if (policies.some(v => typeof v !== "string" || !v.trim() || v !== policies[0]))
			throw new TypeError("Invalid proxy policy")
		const options = {
			policy: policies[0] ?? "",
			redirect: init.redirect ?? input?.redirect ?? "follow",
			cookies: (init.credentials ?? input?.credentials) !== "omit"
		}
		req.headers.set("X-Proxycat-Script-Options", JSON.stringify(options))
		return browserFetch(req.url, {
			method: req.method, signal: req.signal, headers: req.headers,
			body: req.body === null ? undefined : await req.arrayBuffer()
		})
	}
	if (exposeFetch) globalThis.fetch = fetch
	else delete globalThis.fetch
	return async (options, method, cookies = false) => {
		const headers = new Headers()
		for (const [key, value] of Object.entries(options.headers ?? {})) {
			for (const line of (Array.isArray(value) ? value : [value])) headers.append(key, line)
		}
		const follow = options["auto-redirect"] ?? options.opts?.redirection ?? true
		const useCookies = options["auto-cookie"] ?? options.opts?.["auto-cookie"] ?? cookies
		const result = await fetch(options.url, {
			method: method || options.method, headers, body: options.bodyBytes ?? options.body,
			signal: options.signal, policy: options.policy, node: options.node, opts: options.opts,
			redirect: follow ? "follow" : "manual", credentials: useCookies ? "include" : "omit"
		})
		const fields = Object.create(null)
		for (const [name, value] of result.headers) {
			const key = name.replace(/(^|-)[a-z]/g, v => v.toUpperCase())
			fields[key] = name === "set-cookie" ? result.headers.getSetCookie() : [value]
		}
		const bodyBytes = await result.arrayBuffer()
		return {status: result.status, url: result.url, headers: fields, body: decode.decode(new Uint8Array(bodyBytes)), bodyBytes}
	}
}
