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
	maxScriptSource = 64 << 10
	scriptHeapLimit = 16 << 20
	scriptTimeout   = 250 * time.Millisecond
)

type scriptMessage struct {
	URL     string              `json:"url"`
	Method  string              `json:"method,omitempty"`
	Status  int                 `json:"status,omitempty"`
	Headers map[string][]string `json:"headers"`
	Body    string              `json:"body"`
}

type scriptProgram struct{ code *quickjs.Program }

// ValidateScript checks source syntax without executing profile code.
func ValidateScript(source string) error {
	_, err := compileScript(source)
	return err
}

func compileScript(source string) (*scriptProgram, error) {
	if len(source) > maxScriptSource {
		return nil, errors.New("JavaScript source exceeds 64 KiB")
	}
	if strings.TrimSpace(source) == "" || !utf8.ValidString(source) {
		return nil, errors.New("expected a UTF-8 JavaScript program defining rewrite(message)")
	}
	code, err := quickjs.Compile("rewrite.js", source+"\n;typeof rewrite === 'function' ? rewrite : undefined")
	if err != nil {
		return nil, fmt.Errorf("invalid JavaScript: %w", err)
	}
	return &scriptProgram{code}, nil
}

// All property access, including user-defined getters and toJSON, happens
// inside the interruptible call. Only a JSON string crosses back into Go.
const scriptBridge = `((parse, stringify) =>
	(rewrite, input) => stringify(rewrite(parse(input)))
)(JSON.parse, JSON.stringify)`

func (p *scriptProgram) run(input scriptMessage) (scriptMessage, error) {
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
	bridge, err := vm.EvalContext(ctx, scriptBridge)
	if err != nil {
		return scriptMessage{}, errors.New("JavaScript initialization failed")
	}
	fn, err := vm.RunProgramContext(ctx, p.code)
	if errors.Is(err, context.DeadlineExceeded) {
		return scriptMessage{}, errScriptTimeout
	}
	if err != nil || fn.Kind() != quickjs.KindFunction {
		return scriptMessage{}, errors.New("JavaScript did not initialize rewrite(message)")
	}
	value, err := bridge.CallContext(ctx, fn, string(data))
	if errors.Is(err, context.DeadlineExceeded) {
		return scriptMessage{}, errScriptTimeout
	}
	if err != nil {
		return scriptMessage{}, errors.New("JavaScript execution failed")
	}
	if value.Kind() != quickjs.KindString {
		return scriptMessage{}, errScriptMessage
	}
	return decodeScriptMessage(value.String(), input.Method != "")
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
