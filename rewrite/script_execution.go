package rewrite

import (
	"context"
	"errors"
	"time"

	quickjs "github.com/go-quickjs/go-quickjs"
)

// The JS entry point returns before its outbound callbacks run. Every callback
// runs on the same VM, including callbacks queued by another callback. Keeping
// the queue private allows the host to discard all pending work on completion.
const scriptCompletionBridge = `send => {
	const parse = JSON.parse, stringify = JSON.stringify
	const queue = {__proto__: null}
	let count = 0, active = false
	globalThis.proxycat = Object.freeze({
		http(options, callback) {
			if (!active || typeof callback !== "function" || count >= 8) throw Error("Invalid HTTP call")
			queue[count++] = {__proto__: null, options: stringify(options), callback}
		}
	})
	return fn => event => {
		let completed = false, result
		function done(value) {
			if (completed) throw Error("Already completed")
			completed = true
			active = false
			result = value
		}
		active = true
		const returned = fn(event, done)
		if (returned !== undefined) done(returned)
		for (let i = 0; !completed && i < count; i++) {
			const job = queue[i]
			let response = null, error = null
			try { response = parse(send(job.options)) }
			catch { error = "HTTP request failed" }
			job.callback(error, response)
		}
		active = false
		return result
	}
}`

type scriptExecution struct {
	vm            *quickjs.Runtime
	ctx           context.Context
	cancel        context.CancelFunc
	entry, bridge quickjs.Value
}

func (e *scriptExecution) close() {
	e.cancel()
	e.vm.Close()
}

func (p *scriptProgram) start(parent context.Context, bridgeSource string) (*scriptExecution, error) {
	timeout := scriptTimeout
	if len(p.networkHosts) != 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	vm := quickjs.New(quickjs.WithMemoryLimit(scriptHeapLimit), quickjs.WithMaxCallDepth(256), quickjs.WithoutCodeGeneration())
	e := &scriptExecution{vm: vm, ctx: ctx, cancel: cancel}
	if err := e.initialize(p, bridgeSource); err != nil {
		timedOut := ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded)
		e.close()
		if timedOut {
			return nil, errScriptTimeout
		}
		// Never expose exceptions or URLs from profile code.
		return nil, errors.New("JavaScript initialization failed")
	}
	return e, nil
}

func (e *scriptExecution) initialize(p *scriptProgram, bridgeSource string) error {
	if err := installScriptStorage(e.ctx, e.vm, p.storageScope); err != nil {
		return err
	}
	if err := installScriptNotifications(e.ctx, e.vm); err != nil {
		return err
	}
	// Capture host intrinsics before evaluating user source.
	setup, err := e.vm.EvalContext(e.ctx, scriptCompletionBridge)
	if err != nil {
		return err
	}
	network := &scriptNetwork{ctx: e.ctx, hosts: p.networkHosts}
	wrap, err := setup.CallContext(e.ctx, network.send)
	if err != nil {
		return err
	}
	e.bridge, err = e.vm.EvalContext(e.ctx, bridgeSource)
	if err != nil {
		return err
	}
	fn, err := e.vm.RunProgramContext(e.ctx, p.code)
	if err != nil {
		return err
	}
	if fn.Kind() != quickjs.KindFunction {
		return errors.New("missing entry function")
	}
	e.entry, err = wrap.CallContext(e.ctx, fn)
	return err
}

// ValidateTaskScript checks syntax without running top-level user code.
func ValidateTaskScript(source string) error {
	_, err := compileScriptEntry(source, "run")
	return err
}

// RunScriptTask runs a user- or scheduler-triggered task in a fresh, bounded
// VM and returns the string provided by run(event) or its completion callback.
func RunScriptTask(ctx context.Context, source, trigger, input string, networkHosts []string) (string, error) {
	if (trigger != "manual" && trigger != "cron") || len(input) > 64<<10 {
		return "", errors.New("invalid script task input")
	}
	if err := ValidateScriptNetworkHosts(networkHosts); err != nil {
		return "", err
	}
	if !reserveScriptSlot(ctx) {
		return "", errors.New("JavaScript execution slot unavailable")
	}
	defer releaseScriptSlot()
	p, err := compileScriptEntry(source, "run")
	if err != nil {
		return "", err
	}
	p.networkHosts = networkHosts
	exec, err := p.start(ctx, `(run, trigger, input) => run({trigger, input})`)
	if err != nil {
		return "", err
	}
	defer exec.close()
	value, err := exec.bridge.CallContext(exec.ctx, exec.entry, trigger, input)
	if exec.ctx.Err() != nil {
		return "", errScriptTimeout
	}
	if err != nil {
		return "", errors.New("JavaScript execution failed")
	}
	if !value.IsString() || len(value.String()) > 64<<10 {
		return "", errors.New("script task must return a string of at most 64 KiB")
	}
	return value.String(), nil
}
