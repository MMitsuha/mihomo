package rewrite

import (
	"bytes"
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
	URL        string              `json:"url"`
	Method     string              `json:"method,omitempty"`
	Status     int                 `json:"status,omitempty"`
	LocalReply bool                `json:"-"`
	Headers    map[string][]string `json:"headers"`
	Body       string              `json:"-"`
	BodyBytes  []byte              `json:"-"` // A non-nil slice carries the exact wire payload after content decoding.
	Request    *scriptRequest      `json:"request,omitempty"`
}

type scriptProgram struct {
	code         *quickjs.Program
	binary       bool
	moduleID     string
	xml          bool
	storageScope string
	networkHosts []string
	compat       *scriptCompatibility
}

// Only the host catalog can provide this identity. Script text and imported
// metadata must never name a bucket, even if they declare a module ID.
func (p *scriptProgram) setModule(moduleID string) {
	if moduleID != "" {
		p.moduleID = moduleID
		p.storageScope = "mitm-module:" + moduleID
	}
}

// ValidateScript checks source syntax without executing profile code.
func ValidateScript(source string) error {
	_, err := compileScript(source)
	return err
}

func compileScript(source string) (*scriptProgram, error) {
	return compileScriptEntry(source, "rewrite")
}

func compileScriptEntry(source, entry string) (*scriptProgram, error) {
	if len(source) > maxScriptSource {
		return nil, errors.New("JavaScript source exceeds 256 KiB")
	}
	if strings.TrimSpace(source) == "" || !utf8.ValidString(source) {
		return nil, fmt.Errorf("expected a UTF-8 JavaScript program defining %s", entry)
	}
	compat, err := readScriptCompatibility(source)
	if err != nil {
		return nil, err
	}
	code, err := quickjs.Compile(entry+".js", source+"\n;typeof "+entry+" === 'function' ? "+entry+" : undefined")
	if err != nil {
		return nil, fmt.Errorf("invalid JavaScript: %w", err)
	}
	return &scriptProgram{
		code: code, storageScope: scriptStorageScope(source), compat: compat,
		xml: strings.Contains(source, "DOMParser") || strings.Contains(source, "XMLSerializer"),
	}, nil
}

// Only the bridge-owned result crosses back into Go. All access to user
// objects, including getters and JSON serialization, is interruptible. The
// intrinsic typed-array brand getter also works with subclasses and subviews.
const scriptBridge = `(() => {
	const parse = JSON.parse, stringify = JSON.stringify
	const typedArray = Object.getPrototypeOf(Uint8Array.prototype)
	const brand = Function.call.bind(Object.getOwnPropertyDescriptor(typedArray, Symbol.toStringTag).get)
	return async (rewrite, input, text, bytes) => {
		const message = parse(input)
		message.body = text
		message.bodyBytes = bytes
		return pack(await rewrite(message), message, text)
	}
	function pack(result, message, text) {
		if (result && typeof result.toJSON === "function") result = result.toJSON("")
		if (!result || typeof result !== "object") return null
		const localReply = result.localReply === true
		if (localReply) text = ""
		const hasText = "body" in result, hasBytes = "bodyBytes" in result
		if ((!hasText && !hasBytes) || (result === message && (!hasText || !hasBytes))) return null
		const body = hasText ? result.body : text
		const bodyBytes = hasBytes ? result.bodyBytes : null
		if (typeof body !== "string" || (hasBytes && brand(bodyBytes) !== "Uint8Array")) return null

		// Serialize only the HTTP metadata. Typed arrays can have a million
		// enumerable indices, and arbitrary binary input need not be UTF-8.
		const metadata = stringify({__proto__: null, localReply, url: localReply ? message.url : result.url,
			method: result.method, status: result.status, headers: result.headers})
		return {__proto__: null, metadata, body: body === text ? null : body, bodyBytes}
	}
})()`

func (p *scriptProgram) run(input scriptMessage) (scriptMessage, error) {
	return p.runContext(context.Background(), input)
}

func (p *scriptProgram) runContext(parent context.Context, input scriptMessage) (scriptMessage, error) {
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

	execution, err := p.start(parent, scriptBridge)
	if err != nil {
		return scriptMessage{}, err
	}
	defer execution.close()
	ctx, vm := execution.ctx, execution.vm
	raw := input.BodyBytes
	if raw == nil {
		raw = []byte(input.Body)
	}
	text := strings.ToValidUTF8(string(raw), "\uFFFD")
	value, err := execution.call(string(data), text, vm.NewBytes(raw))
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
	if out.LocalReply {
		raw = []byte{}
	}
	payload, err := scriptResultBody(value, raw)
	if err != nil {
		return scriptMessage{}, err
	}
	if input.BodyBytes == nil {
		out.Body = string(payload)
	} else {
		out.BodyBytes = payload
	}
	return out, nil
}

var errScriptMessage = errors.New("JavaScript returned an invalid message")
var errScriptTimeout = errors.New("JavaScript execution timed out")

// Both fields start as views of the input. A change to either can be
// returned; simultaneous edits must agree on the bytes to send.
func scriptResultBody(value quickjs.Value, original []byte) ([]byte, error) {
	result := original
	view, err := value.Get("bodyBytes")
	if err != nil {
		return nil, errScriptMessage
	}
	if view.Kind() != quickjs.KindNull {
		b, ok := view.Bytes()
		if !ok || len(b) > maxRewriteBodySize {
			return nil, errScriptMessage
		}
		if !bytes.Equal(b, original) {
			result = make([]byte, len(b))
			copy(result, b)
		}
	}
	text, err := value.Get("body")
	if err != nil {
		return nil, errScriptMessage
	}
	if text.Kind() == quickjs.KindString {
		replacement := []byte(text.String())
		if len(replacement) > maxRewriteBodySize || (!bytes.Equal(original, result) && !bytes.Equal(result, replacement)) {
			return nil, errScriptMessage
		}
		return replacement, nil
	}
	return result, nil
}

func decodeScriptMessage(data string, isRequest bool) (scriptMessage, error) {
	// Pointers distinguish absent and null fields from valid empty strings.
	var fields struct {
		URL        *string              `json:"url"`
		Method     *string              `json:"method"`
		Status     *int                 `json:"status"`
		LocalReply bool                 `json:"localReply"`
		Headers    map[string][]*string `json:"headers"`
	}
	dec := json.NewDecoder(strings.NewReader(data))
	if err := dec.Decode(&fields); err != nil || fields.URL == nil || fields.Headers == nil {
		return scriptMessage{}, errScriptMessage
	}
	out := scriptMessage{URL: *fields.URL, Headers: make(map[string][]string, len(fields.Headers))}
	if fields.LocalReply && !isRequest {
		return scriptMessage{}, errScriptMessage
	}
	out.LocalReply = fields.LocalReply
	if isRequest && !out.LocalReply {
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
