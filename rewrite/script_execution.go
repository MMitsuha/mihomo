package rewrite

import (
	"context"
	"errors"
	"time"

	quickjs "github.com/go-quickjs/go-quickjs"
	"github.com/go-quickjs/go-quickjs/stdlib"
)

// The JS entry point returns before its outbound callbacks run. Every callback
// runs on the same VM, including callbacks queued by another callback. Keeping
// the queue private allows the host to discard all pending work on completion.
const scriptCompletionBridge = `send => {
	const Promise = globalThis.Promise
	let count = 0, active = false, fail
	globalThis.proxycat = Object.freeze({
		http(options, callback) {
			if (!active || typeof callback !== "function" || count >= 8) throw Error("Invalid HTTP call")
			count++
			Promise.resolve().then(async () => {
				if (!active) return
				let response = null, error = null
				try { response = await send(options) }
				catch { error = "HTTP request failed" }
				if (active) callback(error, response)
			}).catch(fail)
		},
		respond({status = 200, headers = {}, body = "", bodyBytes} = {}) {
			const fields = Object.create(null)
			for (const [key, value] of Object.entries(headers))
				fields[key] = Array.isArray(value) ? value : [value]
			const reply = {__proto__: null, localReply: true, status, headers: fields, body}
			if (bodyBytes !== undefined) reply.bodyBytes = bodyBytes
			return reply
		}
	})
	return fn => event => new Promise((resolve, reject) => {
		fail = reject
		function done(value) {
			if (!active) throw Error("Already completed")
			active = false
			if (typeof value?.then === "function") throw Error("Expected a completed result")
			// A synchronous throw or duplicate done() must still fail this call.
			Promise.resolve().then(() => resolve(value))
		}
		active = true
		const returned = fn(event, done)
		if (returned !== undefined) done(returned)
	})
}`

type scriptExecution struct {
	vm            *quickjs.Runtime
	loop          *stdlib.Loop
	finish        quickjs.Value
	cancelNetwork context.CancelFunc
	ctx           context.Context
	cancel        context.CancelFunc
	entry, bridge quickjs.Value
}

func (e *scriptExecution) close() {
	e.cancel()
	if e.loop != nil {
		e.loop.Close()
	}
	e.vm.Close()
}

// Only the VM goroutine may deliver a timer callback. As soon as a script
// settles, cancel its timers instead of keeping the tunnel thread waiting.
func (e *scriptExecution) call(args ...any) (quickjs.Value, error) {
	value, err := e.bridge.CallContext(e.ctx, append([]any{e.entry}, args...)...)
	if err != nil {
		return quickjs.Value{}, err
	}
	result, err := e.finish.CallContext(e.ctx, value, e.cancelNetwork)
	if err != nil {
		return quickjs.Value{}, err
	}
	if err = e.loop.Run(e.ctx); err != nil {
		return quickjs.Value{}, err
	}
	return result.Await(e.ctx)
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
	if err := e.installScriptWeb(); err != nil {
		return err
	}
	if p.xml {
		install, err := e.vm.EvalContext(e.ctx, scriptXMLBridge)
		if err != nil {
			return err
		}
		if _, err := install.CallContext(e.ctx, parseScriptXML, parseScriptHTML); err != nil {
			return err
		}
	}
	if err := installScriptStorage(e.ctx, e.vm, p.storageScope); err != nil {
		return err
	}
	if err := installModuleNotifications(e.ctx, e.vm, p.moduleID, p.networkHosts); err != nil {
		return err
	}
	// Capture host intrinsics before evaluating user source.
	setup, err := e.vm.EvalContext(e.ctx, scriptCompletionBridge)
	if err != nil {
		return err
	}
	networkCtx, cancel := context.WithCancel(e.ctx)
	e.cancelNetwork = cancel
	network := &scriptNetwork{ctx: networkCtx, hosts: p.networkHosts, moduleID: p.moduleID}
	send, err := e.installBrowserNetwork(network, p.compat != nil || p.moduleID != "" || len(p.networkHosts) != 0)
	if err != nil {
		return err
	}
	wrap, err := setup.CallContext(e.ctx, send)
	if err != nil {
		return err
	}
	if err := installScriptPolicy(e.ctx, e.vm, network); err != nil {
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
	if p.compat != nil {
		adapter, err := e.vm.EvalContext(e.ctx, scriptCompatibilityBridge)
		if err != nil {
			return err
		}
		e.entry, err = adapter.CallContext(e.ctx, fn, send, p.compat.Family, p.compat.Argument, p.binary, p.compat.Object)
		return err
	}
	e.entry, err = wrap.CallContext(e.ctx, fn)
	return err
}

// ValidateTaskScript checks syntax without running top-level user code.
func ValidateTaskScript(source string) error {
	_, err := compileScriptEntry(source, "run")
	return err
}

// TaskProgram retains compiled code but never a JS runtime between triggers.
type TaskProgram struct{ program *scriptProgram }

func (cache ScriptCache) CompileTask(source, moduleID string, argument *string, networkHosts []string) (*TaskProgram, error) {
	if err := ValidateScriptNetworkHosts(networkHosts); err != nil {
		return nil, err
	}
	p, err := compileBoundScript(source, "run", moduleID, cache)
	if err != nil {
		return nil, err
	}
	if err = p.setArgument(argument); err != nil {
		return nil, err
	}
	p.networkHosts = append([]string(nil), networkHosts...)
	return &TaskProgram{program: p}, nil
}

// RunScriptTask runs a user- or scheduler-triggered task in a fresh, bounded
// VM and returns the string provided by run(event) or its completion callback.
func RunScriptTask(ctx context.Context, source, trigger, input string, networkHosts []string) (string, error) {
	return RunModuleScriptTask(ctx, source, trigger, input, networkHosts, "")
}

// RunModuleScriptTask runs in the namespace assigned by the module catalog.
// A blank ID retains per-source storage for regular profile scripts.
func RunModuleScriptTask(ctx context.Context, source, trigger, input string, networkHosts []string, moduleID string) (string, error) {
	task, err := ScriptCache(nil).CompileTask(source, moduleID, nil, networkHosts)
	if err != nil {
		return "", err
	}
	return task.Run(ctx, trigger, input)
}

func (task *TaskProgram) Run(ctx context.Context, trigger, input string) (string, error) {
	switch trigger {
	case "manual", "cron", "event", "network-changed", "generic", "node", "panel":
	default:
		return "", errors.New("invalid script task trigger")
	}
	if len(input) > 64<<10 {
		return "", errors.New("invalid script task input")
	}
	if !reserveScriptSlot(ctx) {
		return "", errors.New("JavaScript execution slot unavailable")
	}
	defer releaseScriptSlot()
	exec, err := task.program.start(ctx, `(run, trigger, input) => run({trigger, input})`)
	if err != nil {
		return "", err
	}
	defer exec.close()
	value, err := exec.call(trigger, input)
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
