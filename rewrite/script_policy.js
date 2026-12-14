(call, resolveHost) => {
    const query = (name = "", target = "") => JSON.parse(call("group", name, target))
    const control = (operation, value = "") => JSON.parse(call("control", operation, value))
    const groups = () => query() ?? {}
    const info = name => typeof name === "string" && name !== "" ? query(name) : null
    const select = (name, target) => typeof name === "string" && typeof target === "string" &&
        name !== "" && target !== "" && query(name, target) === true
    const selected = name => info(name)?.now ?? null
    const mode = () => control("mode")
    const setMode = name => ["direct", "rule", "global"].includes(name) && control("set-mode", name) === true
    const network = () => control("network")
    Object.defineProperty(globalThis, "$network", {configurable: true, get: network})
    globalThis.$dns = {query(options, callback) {
        if (typeof callback !== "function") return
        const {domain, protocol = "auto", timeout = 3000, server} = options ?? {}
        setTimeout(() => {
            let result
            if (server != null || protocol !== "auto") result = "UNSUPPORTED_PROTOCOL"
            else if (typeof domain !== "string" || !Number.isFinite(timeout) || timeout <= 0)
                result = "INVALID_ARGUMENT"
            else result = JSON.parse(resolveHost(domain, String(Math.min(30000, Math.max(1, Math.floor(timeout))))))
            if (typeof result === "string") callback({code: result, message: "DNS query failed"}, null)
            else callback(null, {domain, protocol, server: "", fromCache: false, answers: result})
        }, 0)
    }}
    globalThis.proxycat = Object.freeze({...proxycat, groups, selected, select, mode, setMode, network})
    globalThis.$surge = {
        setSelectGroupPolicy: select,
        selectGroupDetails: info,
        selectGroupPolicy: selected,
        outboundMode: mode,
        setOutboundMode: name => setMode(name === "proxy" ? "global" : name)
    }
    const members = (name, callback) => {
        const group = info(name)
        if (typeof callback !== "function") return group?.all ?? []
        const text = group ? JSON.stringify(group.all.map((name, i) =>
            ({name, type: group.kinds?.[i] ?? "node"}))) : ""
        setTimeout(() => callback(text), 0)
    }
    const selectMany = (name, target) => {
        if (!Array.isArray(name)) return select(name, target)
        if (!Array.isArray(target) || !name.length || name.length > 32 || name.length !== target.length ||
            !name.every(n => typeof n === "string" && n) || !target.every(n => typeof n === "string" && n)) return false
        return name.map((key, i) => select(key, target[i])).every(Boolean)
    }
    globalThis.$config = {
        getSelectedPolicy: selected, getPolicy: selected,
        getSubPolicys: members, getSubPolicies: members,
        setSelectPolicy: selectMany,
        getConfig: () => JSON.stringify(control("config") ?? {}),
        setRunningModel: value => Number.isInteger(value) && setMode(["direct", "rule", "global"][value])
    }
    const modes = {direct: "all_direct", rule: "filter", global: "all_proxy"}
    const qxType = {Selector: "static", URLTest: "url-latency-benchmark", Fallback: "available", LoadBalance: "round-robin"}
    const unavailable = () => ({error: "The running configuration is unavailable"})
    globalThis.$configuration = {async sendMessage(message) {
        const {action, content} = message ?? {}
        if (action === "get_running_mode") {
            const running_mode = modes[mode()]
            return running_mode ? {ret: {running_mode}} : unavailable()
        }
        if (action === "set_running_mode") {
            const running_mode = content?.running_mode
            const wanted = Object.keys(modes).find(k => modes[k] === running_mode)
            return wanted && setMode(wanted) ? {ret: {running_mode}} : {error: "The running mode was not changed"}
        }
        if (action === "set_policy_state") {
            if (!content || typeof content !== "object" || Array.isArray(content))
                return {error: "Expected a mapping of policy groups to nodes"}
            const entries = Object.entries(content)
            if (entries.length > 31) return {error: "Too many policy groups"}
            for (const [name, target] of entries) select(name, target)
        }
        if (action === "get_policy_state" || action === "set_policy_state" || action === "get_customized_policy") {
            const all = query()
            if (!all) return unavailable()
            const list = Object.keys(all).filter(name => name !== "GLOBAL")
            const ret = Object.create(null)
            if (action === "get_customized_policy") {
                const names = typeof content === "string" ? [content] : Array.isArray(content) ? content : list
                for (const name of names) {
                    if (typeof name !== "string" || !Object.hasOwn(all, name)) continue
                    const {all: candidates, type} = all[name]
                    ret[name] = {candidates, type: qxType[type]}
                }
            } else {
                for (const name of list) {
                    const chain = [name]
                    let next = all[name].now
                    while (next && chain.length < 16) {
                        const seen = chain.includes(next)
                        chain.push(next)
                        if (seen || !Object.hasOwn(all, next)) break
                        next = all[next].now
                    }
                    ret[name] = chain
                }
            }
            return {ret}
        }
        return {error: "Unsupported configuration action"}
    }}
}
