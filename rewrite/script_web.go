package rewrite

import (
	"bytes"
	"compress/gzip"
	_ "embed"

	quickjs "github.com/go-quickjs/go-quickjs"
	"github.com/go-quickjs/go-quickjs/stdlib"
)

//go:embed script_web.js
var scriptBrowserBridge string

// Install only computation-only browser helpers. In particular, do not
// expose the standard library's network, filesystem or process APIs.
func (e *scriptExecution) installScriptWeb() error {
	if err := stdlib.WebAPIs(e.vm, nil); err != nil {
		return err
	}
	e.loop = stdlib.NewLoop(e.vm)
	if err := stdlib.Timers(e.vm, e.loop); err != nil {
		return err
	}
	var err error
	e.finish, err = e.vm.EvalContext(e.ctx, scriptTimerBridge)
	return err
}

func (e *scriptExecution) installBrowserNetwork(network *scriptNetwork, exposeFetch bool) (quickjs.Value, error) {
	client, err := network.client()
	if err != nil {
		return quickjs.Value{}, err
	}
	if err := stdlib.Streams(e.vm); err != nil {
		return quickjs.Value{}, err
	}
	if err := stdlib.Network(e.vm, &stdlib.Fetch{Loop: e.loop, Client: client, Allow: network.allow, MaxBodyBytes: scriptNetworkBodyLimit}); err != nil {
		return quickjs.Value{}, err
	}
	setup, err := e.vm.EvalContext(e.ctx, scriptBrowserBridge)
	if err != nil {
		return quickjs.Value{}, err
	}
	return setup.CallContext(e.ctx, exposeFetch, func(input quickjs.Value, decode bool) (quickjs.Value, error) {
		data, ok := input.Bytes()
		if !ok || len(data) > maxRewriteBodySize || e.ctx.Err() != nil {
			return quickjs.Value{}, errScriptMessage
		}
		if decode {
			decoded, ok := decodeRewriteBody(data, "gzip")
			if !ok {
				return quickjs.Value{}, errScriptMessage
			}
			return e.vm.NewBytes(decoded), nil
		}
		var buf bytes.Buffer
		w, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
		if _, err := w.Write(data); err != nil || w.Close() != nil || buf.Len() > maxRewriteBodySize {
			return quickjs.Value{}, errScriptMessage
		}
		return e.vm.NewBytes(buf.Bytes()), nil
	})
}

const scriptTimerBridge = `(() => {
	const ids = {__proto__:null}, clear = clearTimeout
	let count = 0, closed = false
	for (const name of ["setTimeout", "setInterval"]) {
		const arm = globalThis[name]
		globalThis[name] = (fn, delay, ...args) => {
			if (closed || ++count > 32 || args.length > 64) throw Error("Timer limit")
			const id = arm(fn, delay, ...args)
			ids[count] = id
			return id
		}
	}
	// A message port is not needed for timers and could enqueue work outside
	// their budget. Script console output may contain private HTTP data.
	for (const name of ["MessageChannel", "MessagePort", "BroadcastChannel"]) delete globalThis[name]
	const noop = () => {}
	globalThis.console = {log: noop, debug: noop, info: noop, warn: noop, error: noop}
	return async (value, cancelNetwork) => {
		try { return await value }
		finally {
			closed = true
			cancelNetwork()
			for (let i=1; i<=count; i++) clear(ids[i])
		}
	}
})()`
