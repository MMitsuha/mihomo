package rewrite

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/itchyny/gojq"
)

type jsonRule struct {
	*RewriteRule
	code *gojq.Code
}

func parseJSONRule(rule *RewriteRule) (*jsonRule, error) {
	expression := rule.RulePayload()
	if len(expression) > 8<<10 {
		return nil, errors.New("new: jq expression exceeds 8 KiB")
	}
	if strings.Contains(expression, jqBudgetVar) {
		return nil, errors.New("new: reserved jq variable")
	}
	query, err := gojq.Parse(expression)
	if err != nil {
		return nil, fmt.Errorf("new: invalid jq expression: %w", err)
	}
	if err := checkJQ(query); err != nil {
		return nil, fmt.Errorf("new: %w", err)
	}
	code, err := gojq.Compile(query,
		gojq.WithVariables([]string{jqBudgetVar}),
		gojq.WithFunction("pc:charge", 1, 1, jqCharge),
		gojq.WithFunction("pc:index", 1, 1, jqIndex),
		gojq.WithFunction("pc:product", 3, 3, jqProduct),
		gojq.WithFunction("pc:path", 1, 1, jqPath),
		gojq.WithFunction("pc:small", 1, 1, jqSmall),
		gojq.WithFunction("pc:matrix", 1, 1, jqMatrix),
		gojq.WithFunction("pc:separator", 2, 2, jqSeparator),
		gojq.WithFunction("pc:pattern", 1, 1, jqPattern),
	)
	if err != nil {
		return nil, fmt.Errorf("new: invalid jq expression: %w", err)
	}
	return &jsonRule{rule, code}, nil
}

// gojq polls Done before each instruction. Each Run has its own fuel,
// cancellation and expansion state, even when the compiled rule is shared.
type jqBudget struct {
	context.Context
	cancel       context.CancelFunc
	steps, bytes int
}

const jqBudgetVar = "$__proxycat_jq"

var errJQLimit = errors.New("jq rewrite exceeds resource budget")

func (b *jqBudget) Done() <-chan struct{} {
	b.steps--
	if b.steps <= 0 {
		b.cancel()
	}
	return b.Context.Done()
}

func (b *jqBudget) stop() error {
	b.cancel() // try/catch must not be able to reset a spent budget
	return errJQLimit
}

func jqCharge(v any, args []any) any {
	b := args[0].(*jqBudget)
	remaining := remainingJSONBudget(v, maxRewriteBodySize, 0)
	b.bytes -= maxRewriteBodySize - remaining + 16
	if remaining < 0 || b.bytes < 0 {
		return b.stop()
	}
	return v
}

// These builtins materialize all matches, runes or split points in one VM
// instruction, before the iterator gets a chance to observe cancellation.
func jqSmall(v any, args []any) any {
	if s, ok := v.(string); ok && len(s) > 16<<10 {
		return args[0].(*jqBudget).stop()
	}
	return v
}

func jqPattern(v any, args []any) any {
	if pattern, ok := v.(string); ok && (len(pattern) > 1024 || strings.Count(pattern, "(") > 16) {
		return args[0].(*jqBudget).stop()
	}
	return v
}

func jqMatrix(v any, args []any) any {
	rows, _ := v.([]any)
	for _, row := range rows {
		if cells, ok := row.([]any); ok && len(cells) > 65536/len(rows) {
			return args[0].(*jqBudget).stop()
		}
	}
	return v
}

func jqSeparator(v any, args []any) any {
	var n int
	switch value := v.(type) {
	case []any:
		n = len(value)
	case map[string]any:
		n = len(value)
	}
	if sep, ok := args[1].(string); ok && n > 1 && len(sep) > maxRewriteBodySize/(n-1) {
		return args[0].(*jqBudget).stop()
	}
	return args[1]
}

func jqIndex(v any, args []any) any {
	if _, ok := v.(string); ok || v == nil {
		return v
	}
	if n, ok := jqNumber(v); ok && n >= -65536 && n < 4096 {
		return v
	}
	return args[0].(*jqBudget).stop()
}

func jqPath(v any, args []any) any {
	if path, ok := v.([]any); ok && len(path) <= 128 {
		for _, key := range path {
			if err, ok := jqIndex(key, args).(error); ok {
				return err
			}
		}
		return v
	}
	return args[0].(*jqBudget).stop()
}

func jqNumber(x any) (float64, bool) {
	switch n := x.(type) {
	case int:
		return float64(n), true
	case float64:
		return n, true
	case json.Number:
		f, e := n.Float64()
		return f, e == nil
	case *big.Int:
		f, _ := n.Float64()
		return f, true
	}
	return 0, false
}

// Reuse gojq's numeric promotion and recursive object merge. Guard string
// repetition BEFORE executing it: the next VM instruction can be too late.
var jqMultiply = sync.OnceValue(func() *gojq.Code {
	q, _ := gojq.Parse(".[0] * .[1]")
	code, _ := gojq.Compile(q)
	return code
})

func jqProduct(_ any, args []any) any {
	b := args[0].(*jqBudget)
	for i := 1; i <= 2; i++ {
		if s, ok := args[i].(string); ok && len(s) > 0 {
			n, ok := jqNumber(args[3-i])
			if ok && n > float64(maxRewriteBodySize/len(s)) {
				return b.stop()
			}
		}
	}
	v, _ := jqMultiply().Run(args[1:]).Next()
	return jqCharge(v, args)
}

// These callbacks have names the source lexer cannot express. The only
// injected variable is reserved for the per-invocation expansion budget.
func jqCall(name string, args ...*gojq.Query) *gojq.Query {
	return &gojq.Query{Term: &gojq.Term{Type: gojq.TermTypeFunc, Func: &gojq.Func{Name: name, Args: args}}}
}

func jqCheck(name string) *gojq.Query { return jqCall("pc:"+name, jqCall(jqBudgetVar)) }

func jqThen(q *gojq.Query, name string) {
	before := *q
	*q = gojq.Query{Left: &before, Op: gojq.OpPipe, Right: jqCheck(name)}
}

func checkJQ(q *gojq.Query) error {
	// Top-level generators are not a replacement document.
	if q.Term != nil && q.Term.Func != nil && (q.Term.Func.Name == "range" || q.Term.Func.Name == "repeat") {
		return errors.New("jq range must be consumed by a filter")
	}
	nodes := 0
	return inspectJQ(reflect.ValueOf(q), &nodes, 0)
}

// Visit the typed AST, not source text. The same checks must reach queries
// in patterns, interpolation, object keys, suffixes, labels and function bodies.
func inspectJQ(v reflect.Value, nodes *int, depth int) error {
	if depth > 384 || *nodes > 8192 {
		return errJQLimit
	}
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return nil
		}
		return inspectJQ(v.Elem(), nodes, depth+1)
	case reflect.Struct:
		*nodes++
		if def, ok := v.Addr().Interface().(*gojq.FuncDef); ok {
			t := def.Body.Term
			if t != nil && t.Func != nil && t.Func.Name == def.Name && len(def.Args) == 0 && len(t.Func.Args) == 0 {
				return errors.New("unconditional recursion in jq")
			}
		}
		for i := range v.NumField() {
			if err := inspectJQ(v.Field(i), nodes, depth+1); err != nil {
				return err
			}
		}
	case reflect.Slice:
		for i := range v.Len() {
			if err := inspectJQ(v.Index(i), nodes, depth+1); err != nil {
				return err
			}
		}
		return nil
	default:
		return nil
	}
	switch node := v.Addr().Interface().(type) {
	case *gojq.Query:
		return guardJQ(node)
	case *gojq.String:
		for _, part := range node.Queries {
			if part.Term == nil || part.Term.Type != gojq.TermTypeString {
				jqThen(part, "charge")
				// gojq distinguishes a literal from interpolation by checking
				// part.Term.Str, so the guarded expression must remain a term.
				inner := *part
				*part = gojq.Query{Term: &gojq.Term{Type: gojq.TermTypeQuery, Query: &inner}}
			}
		}
	case *gojq.Index:
		if !node.IsSlice && node.Start != nil {
			if t := node.Start.Term; t != nil && t.Number != "" {
				if _, err := strconv.ParseUint(t.Number, 10, 12); err != nil {
					return errJQLimit
				}
			}
			jqThen(node.Start, "index")
		}
	}
	return nil
}

func guardJQ(q *gojq.Query) error {
	if q.Meta != nil || len(q.Imports) > 0 {
		return errors.New("jq modules are disabled")
	}
	switch q.Op {
	case gojq.OpMul, gojq.OpUpdateMul:
		if q.Right.Term != nil && q.Right.Term.Number != "" {
			if n, err := strconv.ParseFloat(q.Right.Term.Number, 64); err != nil || n > maxRewriteBodySize {
				return errJQLimit
			}
		}
		if q.Op == gojq.OpMul {
			fn := jqCall("pc:product", jqCall(jqBudgetVar), q.Left, q.Right)
			fn.FuncDefs = q.FuncDefs
			*q = *fn
		} else {
			// *= evaluates its right operand against the original document.
			product := jqCall("pc:product", jqCall(jqBudgetVar), &gojq.Query{Term: &gojq.Term{Type: gojq.TermTypeIdentity}}, jqCall("$%pc"))
			*q = gojq.Query{FuncDefs: q.FuncDefs, Op: gojq.OpPipe, Patterns: []*gojq.Pattern{{Name: "$%pc"}}, Left: q.Right, Right: &gojq.Query{Op: gojq.OpModify, Left: q.Left, Right: product}}
		}
	case gojq.OpAdd, gojq.OpSub, gojq.OpDiv, gojq.OpAssign, gojq.OpModify, gojq.OpUpdateAdd, gojq.OpUpdateSub, gojq.OpUpdateDiv:
		jqThen(q, "charge")
	}
	if q.Term == nil {
		return nil
	}
	t := q.Term
	switch t.Type {
	case gojq.TermTypeArray:
		if t.Array.Query != nil {
			jqThen(t.Array.Query, "charge")
		}
		jqThen(q, "charge")
	case gojq.TermTypeObject, gojq.TermTypeFormat:
		jqThen(q, "charge")
	case gojq.TermTypeString:
		if t.Str.Queries != nil {
			jqThen(q, "charge")
		}
	case gojq.TermTypeFunc:
		f := t.Func
		switch f.Name {
		case "env", "$ENV", "input", "inputs", "debug", "stderr", "halt", "halt_error", "modulemeta", jqBudgetVar:
			return fmt.Errorf("jq operation %s disabled", f.Name)
		case "range":
			for _, arg := range f.Args {
				if arg.Term != nil && arg.Term.Number != "" {
					if n, err := strconv.ParseFloat(arg.Term.Number, 64); err != nil || n > 1<<20 {
						return errJQLimit
					}
				}
			}
		case "setpath":
			if len(f.Args) > 0 {
				jqThen(f.Args[0], "path")
			}
		case "add", "map":
			// add(f) collects f's outputs internally before adding. Charge
			// each one so repeated references cannot expand all at once.
			if len(f.Args) == 1 {
				jqThen(f.Args[0], "charge")
			}
		case "join":
			if len(f.Args) == 1 {
				f.Args[0] = jqCall("pc:separator", jqCall(jqBudgetVar), f.Args[0])
			}
		case "transpose":
			before := *q
			*q = gojq.Query{Left: jqCheck("matrix"), Op: gojq.OpPipe, Right: &before}
		case "test", "match", "gsub", "sub", "scan", "capture", "split", "splits", "explode", "indices":
			if len(f.Args) > 0 {
				jqThen(f.Args[0], "pattern")
			}
			if (f.Name == "sub" || f.Name == "gsub") && len(f.Args) > 1 {
				jqThen(f.Args[1], "charge")
			}
			if f.Name != "test" {
				before := *q
				*q = gojq.Query{Left: jqCheck("small"), Op: gojq.OpPipe, Right: &before}
			}
		}
		if strings.HasPrefix(f.Name, "_") {
			return errors.New("private jq functions disabled")
		}
		if !strings.HasPrefix(f.Name, "$") {
			jqThen(q, "charge")
		}
	}
	return nil
}

// A map operation can duplicate references to the same literal many times.
// Check a lower bound before Marshal attempts to materialize all those bytes.
func remainingJSONBudget(value any, remaining, depth int) int {
	if remaining <= 0 || depth > 128 {
		return -1
	}
	switch v := value.(type) {
	case []any:
		if len(v) > 65536 {
			return -1
		}
		for _, item := range v {
			remaining = remainingJSONBudget(item, remaining-1, depth+1)
			if remaining < 0 {
				return -1
			}
		}
	case map[string]any:
		if len(v) > 65536 {
			return -1
		}
		for key, item := range v {
			remaining = remainingJSONBudget(item, remaining-len(key)-4, depth+1)
			if remaining < 0 {
				return -1
			}
		}
	case string:
		remaining -= len(v)
	case json.Number:
		if len(v) > 4096 {
			return -1
		}
		remaining -= len(v) - 1
	case *big.Int:
		if v.BitLen() > 16384 {
			return -1
		}
		remaining -= v.BitLen() / 3
	}
	return remaining - 1
}

// Share the script concurrency budget. A malformed document, runtime error,
// empty stream or multiple results must never replace the original message.
func (r *jsonRule) transform(body []byte) ([]byte, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	if !reserveScriptSlot(ctx) {
		return nil, false
	}
	defer releaseScriptSlot()
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var value any
	if !utf8.Valid(body) || decoder.Decode(&value) != nil || decoder.Decode(new(any)) != io.EOF ||
		remainingJSONBudget(value, maxRewriteBodySize, 0) < 0 {
		return nil, false
	}
	budget := &jqBudget{Context: ctx, cancel: cancel, steps: 500000, bytes: 8 << 20}
	iter := r.code.RunWithContext(budget, value, budget)
	result, found := iter.Next()
	if _, failed := result.(error); failed || !found {
		return nil, false
	}
	if _, extra := iter.Next(); extra || ctx.Err() != nil || remainingJSONBudget(result, maxRewriteBodySize, 0) < 0 {
		return nil, false
	}
	out, err := json.Marshal(result)
	return out, err == nil && len(out) <= maxRewriteBodySize && ctx.Err() == nil
}
