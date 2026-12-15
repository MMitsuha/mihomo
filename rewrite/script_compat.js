// Script globals live for one invocation. All I/O still goes through the
// original host callbacks and is charged to the same execution deadline.
(entry, send, family, argument, binary, objectArgument) => event => new Promise((resolve, reject) => {
	const qx = family === "qx" || family === "quantumultx"
	// Libraries detect their host by checking which globals exist.
	if (qx || family === "loon") delete globalThis.$surge
	if (family !== "loon") delete globalThis.$config
	if (family !== "loon") delete globalThis.$dns
	if (!qx) delete globalThis.$configuration
	const job = "trigger" in event
	const request = !job && "method" in event
	let completed = false

	function flatHeaders(headers) {
		// Many client scripts call headers.hasOwnProperty directly. Define
		// data properties without invoking the legacy __proto__ setter.
		return Object.fromEntries(Object.entries(headers ?? {}).map(([key, lines]) => [key, lines.join(", ")]))
	}

	function listHeaders(headers, original = {}) {
		const fields = Object.create(null)
		for (const [key, value] of Object.entries(headers)) {
			// Preserve repeated fields (notably Set-Cookie) on round trips.
			const previous = Object.hasOwn(original, key) && original[key]
			if (previous && previous.join(", ") === value) fields[key] = previous
			else fields[key] = Array.isArray(value) ? value : [value]
		}
		return fields
	}

	function message(m) {
		const out = {url: m.url, headers: flatHeaders(m.headers)}
		if (m.method) out.method = m.method
		if (m.status) out.status = out.statusCode = m.status
		if (m.bodyBytes) {
			const bytes = m.bodyBytes.slice()
			out.body = binary && !qx ? bytes : m.body
			out.bodyBytes = qx ? bytes.buffer : bytes
		}
		return out
	}

	function status(value) {
		if (typeof value === "number") return value
		const match = /^(?:HTTP\/[\d.]+\s+)?(\d{3})(?:\s|$)/i.exec(value)
		if (!match) throw Error("Invalid HTTP status")
		return Number(match[1])
	}

	function result(value) {
		if (job) return typeof value === "string" ? value : value == null ? "" : JSON.stringify(value)
		if (value == null) return event
		if (typeof value !== "object") throw Error("Expected a message")
		const local = request && ("response" in value || "status" in value || "statusCode" in value)
		const patch = local && "response" in value ? value.response : value
		const out = local ? {} : event
		if (patch.headers !== undefined) out.headers = listHeaders(patch.headers, out.headers)
		if (request && !local) {
			if (patch.url !== undefined) out.url = patch.url
			if (patch.method !== undefined) out.method = patch.method
		} else if (patch.status != null || patch.statusCode != null) {
			out.status = status(patch.status ?? patch.statusCode)
		}
		if (typeof patch.body === "string" && !(binary && patch.bodyBytes != null)) {
			out.body = patch.body
		} else if (patch.bodyBytes != null || patch.body != null) {
			const bytes = patch.body instanceof Uint8Array ? patch.body : patch.bodyBytes ?? patch.body
			out.bodyBytes = bytes instanceof ArrayBuffer ? new Uint8Array(bytes) : bytes
		}
		return local ? proxycat.respond(out) : out
	}

	globalThis.$done = value => {
		if (completed) throw Error("Already completed")
		completed = true
		try {
			const output = result(value)
			// Let a synchronous exception abort this completion.
			Promise.resolve().then(() => resolve(output))
		} catch (error) { reject(error) }
	}
	globalThis.$argument = objectArgument ? JSON.parse(argument) : argument
	const params = Object.create(null)
	if (job) {
		const {trigger, input} = event
		globalThis.$input = input
		globalThis.$trigger = trigger === "panel" ? (input === "auto-interval" ? input : "button") : trigger
		if (trigger === "generic" || trigger === "node" || trigger === "event" || trigger === "network-changed") {
			let context
			try { context = JSON.parse(input) } catch {}
			if (trigger === "generic" || trigger === "node") {
				params.node = context?.node ?? input
				params.nodeInfo = context?.nodeInfo ?? {}
			} else {
				event.event = context?.event ?? (input || trigger)
				if (event.event === "notification" && context?.notification) {
					event.notification = context.notification
					globalThis.$notificationData = context.notification
				}
			}
		}
		globalThis.$event = event
	} else {
		globalThis.$request = message(request ? event : event.request ?? {url: event.url})
		if (!request) globalThis.$response = message(event)
	}
	globalThis.$environment = {app:"ProxyCat", params}
	// Bundled libraries select a completion API by host. These markers
	// identify the compatibility adapter, not an installed client version.
	const started = Date.now()
	globalThis.$script = {startTime: family === "surge" ? started / 1000 : started}
	if (family === "stash") $environment["stash-version"] = "ProxyCat"
	if (family === "surge") $environment["surge-version"] = "ProxyCat"
	const read = key => storage.getItem(key)
	const write = (value, key) => {
		try {
			if (value == null) storage.removeItem(key)
			else storage.setItem(key, String(value))
			return true
		} catch { return false }
	}
	const post = (title, subtitle, body, options) => notify(String(title ?? ""), String(body ?? ""), {
		...(typeof options === "string" ? {url: options} : options), subtitle: String(subtitle ?? "")
	})
	const fetch = (options, method) => Promise.resolve().then(async () => {
		if (completed) throw Error("Already completed")
		if (typeof options === "string") options = {url: options}
		const response = await send(options, method, !qx)
		if (!qx && options["binary-mode"]) response.body = new Uint8Array(response.bodyBytes)
		response.statusCode = response.status
		response.headers = flatHeaders(response.headers)
		return response
	})
	if (qx) {
		globalThis.$prefs = {valueForKey: read, setValueForKey: write, removeValueForKey: key => write(null, key)}
		globalThis.$notify = post
		globalThis.$task = {fetch}
	} else {
		if (family === "loon") globalThis.$loon = "ProxyCat"
		globalThis.$persistentStore = {read, write}
		globalThis.$notification = {post}
		globalThis.$httpClient = {}
		for (const name of ["get", "post", "head", "put", "delete", "patch", "options"]) {
			$httpClient[name] = (options, callback) => {
				fetch(options, name.toUpperCase()).then(
					response => callback(null, response, response.body),
					() => callback("HTTP request failed", null, null)
				).catch(reject)
			}
		}
	}
	entry()
})
