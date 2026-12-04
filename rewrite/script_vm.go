package rewrite

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	quickjs "github.com/go-quickjs/go-quickjs"
)

const (
	maxScriptSource = 256 << 10
	scriptHeapLimit = 16 << 20
	scriptTimeout   = 250 * time.Millisecond
)

type scriptRequest struct {
	URL     string              `json:"url"`
	Method  string              `json:"method"`
	Headers map[string][]string `json:"headers"`
}

type scriptMessage struct {
	URL       string              `json:"url"`
	Method    string              `json:"method,omitempty"`
	Status    int                 `json:"status,omitempty"`
	Headers   map[string][]string `json:"headers"`
	Body      string              `json:"body"`
	BodyBytes []byte              `json:"-"` // nil selects text mode; a non-nil slice may be empty.
	Request   *scriptRequest      `json:"request,omitempty"`
}

type scriptProgram struct {
	code           *quickjs.Program
	binaryResponse bool
	storageScope   string
}

// ValidateScript checks source syntax without executing profile code.
func ValidateScript(source string) error {
	_, err := compileScript(source)
	return err
}

func compileScript(source string) (*scriptProgram, error) {
	if len(source) > maxScriptSource {
		return nil, errors.New("JavaScript source exceeds 256 KiB")
	}
	if strings.TrimSpace(source) == "" || !utf8.ValidString(source) {
		return nil, errors.New("expected a UTF-8 JavaScript program defining rewrite(message)")
	}
	code, err := quickjs.Compile("rewrite.js", source+"\n;typeof rewrite === 'function' ? rewrite : undefined")
	if err != nil {
		return nil, fmt.Errorf("invalid JavaScript: %w", err)
	}
	return &scriptProgram{code: code, storageScope: scriptStorageScope(source)}, nil
}

// Only the bridge-owned result crosses back into Go. All access to user
// objects, including getters and JSON serialization, is interruptible. The
// intrinsic typed-array brand getter also works with subclasses and subviews.
const scriptBridge = `(() => {
	const parse = JSON.parse, stringify = JSON.stringify
	const typedArray = Object.getPrototypeOf(Uint8Array.prototype)
	const brand = Function.call.bind(Object.getOwnPropertyDescriptor(typedArray, Symbol.toStringTag).get)
	return (rewrite, input, bytes) => {
		const message = parse(input)
		if (bytes == null) {
			return {__proto__: null, metadata: stringify(rewrite(message))}
		}
		delete message.body
		message.bodyBytes = bytes
		const result = rewrite(message)
		if (!result || typeof result !== "object" || "body" in result) return null
		const bodyBytes = result.bodyBytes
		if (brand(bodyBytes) !== "Uint8Array") return null

		// request is input-only. Selecting fields also avoids serializing
		// every numeric index of a Uint8Array into the metadata.
		const metadata = stringify({__proto__: null, url: result.url,
			method: result.method, status: result.status, headers: result.headers,
			body: ""})
		return {__proto__: null, metadata, bodyBytes}
	}
})()`

func (p *scriptProgram) run(input scriptMessage) (scriptMessage, error) {
	if len(input.BodyBytes) > maxRewriteBodySize {
		return scriptMessage{}, errScriptMessage
	}
	if input.Headers == nil {
		input.Headers = map[string][]string{}
	}
	data, err := json.Marshal(input)
	if err != nil {
		return scriptMessage{}, errors.New("JavaScript input could not be encoded")
	}

	vm := quickjs.New(quickjs.WithMemoryLimit(scriptHeapLimit), quickjs.WithMaxCallDepth(256), quickjs.WithoutCodeGeneration())
	defer vm.Close()
	ctx, cancel := context.WithTimeout(context.Background(), scriptTimeout)
	defer cancel()
	if err := installScriptStorage(ctx, vm, p.storageScope); err != nil {
		return scriptMessage{}, errors.New("JavaScript storage initialization failed")
	}
	bridge, err := vm.EvalContext(ctx, scriptBridge)
	if err != nil {
		return scriptMessage{}, errors.New("JavaScript initialization failed")
	}
	fn, err := vm.RunProgramContext(ctx, p.code)
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
		return scriptMessage{}, errScriptTimeout
	}
	if err != nil || fn.Kind() != quickjs.KindFunction {
		return scriptMessage{}, errors.New("JavaScript did not initialize rewrite(message)")
	}
	var inputBytes any
	if input.BodyBytes != nil {
		inputBytes = vm.NewBytes(input.BodyBytes)
	}
	value, err := bridge.CallContext(ctx, fn, string(data), inputBytes)
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
		return scriptMessage{}, errScriptTimeout
	}
	if err != nil {
		return scriptMessage{}, errors.New("JavaScript execution failed")
	}
	if value.Kind() != quickjs.KindObject {
		return scriptMessage{}, errScriptMessage
	}
	metadata, err := value.Get("metadata")
	if err != nil || metadata.Kind() != quickjs.KindString {
		return scriptMessage{}, errScriptMessage
	}
	out, err := decodeScriptMessage(metadata.String(), input.Method != "")
	if err != nil {
		return scriptMessage{}, err
	}
	out.Request = input.Request
	if input.BodyBytes != nil {
		view, err := value.Get("bodyBytes")
		if err != nil {
			return scriptMessage{}, errScriptMessage
		}
		data, ok := view.Bytes()
		if !ok || len(data) > maxRewriteBodySize {
			return scriptMessage{}, errScriptMessage
		}
		out.BodyBytes = make([]byte, len(data))
		copy(out.BodyBytes, data)
	}
	return out, nil
}

var errScriptMessage = errors.New("JavaScript returned an invalid message")
var errScriptTimeout = errors.New("JavaScript execution timed out")

func decodeScriptMessage(data string, isRequest bool) (scriptMessage, error) {
	// Pointers distinguish absent and null fields from valid empty strings.
	var fields struct {
		URL     *string              `json:"url"`
		Method  *string              `json:"method"`
		Status  *int                 `json:"status"`
		Headers map[string][]*string `json:"headers"`
		Body    *string              `json:"body"`
	}
	dec := json.NewDecoder(strings.NewReader(data))
	if err := dec.Decode(&fields); err != nil || fields.URL == nil || fields.Body == nil || fields.Headers == nil {
		return scriptMessage{}, errScriptMessage
	}
	out := scriptMessage{URL: *fields.URL, Body: *fields.Body, Headers: make(map[string][]string, len(fields.Headers))}
	if isRequest {
		if fields.Method == nil || fields.Status != nil {
			return scriptMessage{}, errScriptMessage
		}
		out.Method = *fields.Method
	} else {
		if fields.Status == nil || fields.Method != nil {
			return scriptMessage{}, errScriptMessage
		}
		out.Status = *fields.Status
	}
	for k, values := range fields.Headers {
		if values == nil {
			return scriptMessage{}, errScriptMessage
		}
		list := make([]string, len(values))
		for i, v := range values {
			if v == nil {
				return scriptMessage{}, errScriptMessage
			}
			list[i] = *v
		}
		out.Headers[k] = list
	}
	return out, nil
}
