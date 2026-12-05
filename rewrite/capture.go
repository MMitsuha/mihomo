package rewrite

import (
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/metacubex/http"
	C "github.com/metacubex/mihomo/constant"
)

// CaptureEvent describes a single matched rewrite, including the original and resulting message.
type CaptureEvent struct {
	Generation string          `json:"-"`
	Timestamp  int64           `json:"timestamp"`
	Phase      string          `json:"phase"`
	Action     string          `json:"action"`
	Rule       string          `json:"rule"`
	URL        string          `json:"url"`
	Outcome    string          `json:"outcome"`
	DurationMs float64         `json:"durationMs"`
	Before     CaptureSnapshot `json:"before"`
	After      CaptureSnapshot `json:"after"`
}

type CaptureSnapshot struct {
	StartLine string `json:"startLine"`
	Headers   string `json:"headers"`
	Body      string `json:"body"`
	BodyState string `json:"bodyState"`
}

type captureCallbacks struct {
	generation func() string
	sink       func(CaptureEvent)
}

var captureSink atomic.Pointer[captureCallbacks]

// SetCaptureSink installs a local callback for matched rules. A nil callback disables capture.
func SetCaptureSink(sink func(CaptureEvent)) {
	SetCaptureCallbacks(nil, sink)
}

// SetCaptureCallbacks samples the optional history generation when each rule matches.
// Replacing or disabling the sink drops events still running under the previous sink.
func SetCaptureCallbacks(generation func() string, sink func(CaptureEvent)) {
	if sink == nil {
		captureSink.Store(nil)
	} else {
		captureSink.Store(&captureCallbacks{generation: generation, sink: sink})
	}
}

type ruleCapture struct {
	start     time.Time
	callbacks *captureCallbacks
	event     CaptureEvent
}

const (
	captureBodyLimit   = 16 << 10
	captureBinaryLimit = 256
	captureHeaderLimit = 8 << 10
	captureURLLimit    = 4 << 10
)

func newCapture(phase string, rule C.Rewrite, req *http.Request, res *http.Response) *ruleCapture {
	callbacks := captureSink.Load()
	if callbacks == nil {
		return nil
	}
	var generation string
	if callbacks.generation != nil {
		generation = callbacks.generation()
	}
	start := time.Now()
	event := CaptureEvent{
		Generation: generation,
		Timestamp:  start.UnixMilli(),
		Phase:      phase,
		Action:     rule.RuleType().String(),
		Rule:       boundedCaptureString(rule.URLRegx().String(), captureURLLimit),
		Before:     snapshotMessage(req, res),
	}
	if req != nil {
		event.URL = captureURL(req.URL)
	}
	return &ruleCapture{start: start, callbacks: callbacks, event: event}
}

// body receives only bytes already available to the rewrite. Nil means that side was not read.
func (c *ruleCapture) body(before, after []byte) {
	if c == nil {
		return
	}
	binary := c.event.Action == C.MitmResponseJSBinary.String() || c.event.Action == C.MitmRequestJSBinary.String()
	if before != nil {
		c.event.Before.Body, c.event.Before.BodyState = captureBody(before, binary)
	}
	if after != nil {
		c.event.After.Body, c.event.After.BodyState = captureBody(after, binary)
	}
}

func (c *ruleCapture) finish(req *http.Request, res *http.Response, outcome string) {
	if c == nil || c.callbacks != captureSink.Load() {
		return
	}
	c.event.DurationMs = float64(time.Since(c.start)) / float64(time.Millisecond)
	c.event.Outcome = outcome
	after := snapshotMessage(req, res)
	if c.event.After.BodyState != "" {
		after.Body, after.BodyState = c.event.After.Body, c.event.After.BodyState
	}
	c.event.After = after
	c.callbacks.sink(c.event)
}

func snapshotMessage(req *http.Request, res *http.Response) CaptureSnapshot {
	s := CaptureSnapshot{BodyState: "unread"}
	switch {
	case res != nil:
		status := boundedCaptureString(res.Status, 512)
		code := strconv.Itoa(res.StatusCode)
		if oldCode, _, _ := strings.Cut(status, " "); oldCode != code {
			status = strings.TrimSpace(code + " " + http.StatusText(res.StatusCode))
		}
		proto := res.Proto
		if proto == "" && req != nil {
			proto = req.Proto
		}
		s.StartLine = strings.TrimSpace(boundedCaptureString(proto, 32) + " " + status)
		s.Headers = captureHeaders(res.Header)
		if res.Body == nil || res.Body == http.NoBody {
			s.BodyState = "empty"
		}
	case req != nil:
		s.StartLine = boundedCaptureString(req.Method, 64) + " " + captureURL(req.URL) + " " + boundedCaptureString(req.Proto, 32)
		s.Headers = captureHeaders(req.Header)
		if req.Body == nil || req.Body == http.NoBody {
			s.BodyState = "empty"
		}
	}
	return s
}

func boundedCaptureString(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	// A substring alone would retain all of the original string in memory.
	return strings.Clone(s[:limit])
}

func captureBinaryBody(data []byte) (string, string) {
	state := "binary"
	if len(data) > captureBinaryLimit {
		data = data[:captureBinaryLimit]
		state = "binaryTruncated"
	}
	var b strings.Builder
	for len(data) > 0 {
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		n := min(len(data), 16)
		fmt.Fprintf(&b, "% x", data[:n])
		data = data[n:]
	}
	return b.String(), state
}

func captureBody(data []byte, binary bool) (string, string) {
	if len(data) == 0 {
		return "", "empty"
	}
	if binary {
		return captureBinaryBody(data)
	}
	state := "text"
	if len(data) > captureBodyLimit {
		prefix := data[:captureBodyLimit]
		// Trim a split final code point only if the complete input contains a valid rune there.
		last := len(prefix) - 1
		for last > len(prefix)-utf8.UTFMax && !utf8.RuneStart(prefix[last]) {
			last--
		}
		if !utf8.FullRune(prefix[last:]) {
			if _, size := utf8.DecodeRune(data[last:]); size > 1 {
				prefix = prefix[:last]
			}
		}
		data = prefix
		state = "truncated"
	}
	if !utf8.Valid(data) {
		return captureBinaryBody(data)
	}
	for _, b := range data {
		if (b < 0x20 && b != '\r' && b != '\n' && b != '\t') || b == 0x7f {
			return captureBinaryBody(data)
		}
	}
	return string(data), state
}

func sensitiveCaptureKey(key string) bool {
	name := strings.ToLower(key)
	for _, part := range []string{"authorization", "cookie", "token", "secret", "password", "passwd", "session", "signature", "credential", "api-key", "api_key", "apikey", "csrf", "xsrf"} {
		if strings.Contains(name, part) {
			return true
		}
	}
	switch name {
	case "key", "pwd", "auth", "code", "sig", "ticket", "x-auth", "proxy-authenticate", "www-authenticate":
		return true
	}
	return false
}

func captureURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	// Opaque URLs, oversized targets, and malformed queries cannot be safely sanitized.
	if u.Opaque != "" || len(u.Scheme)+len(u.Host)+len(u.Path)+len(u.RawPath)+len(u.RawQuery) > captureURLLimit {
		return "[URL omitted]"
	}
	clean := *u
	clean.User, clean.Fragment, clean.RawFragment = nil, "", ""
	clean.RawQuery = captureQuery(clean.RawQuery)
	return boundedCaptureString(clean.String(), captureURLLimit)
}

func captureQuery(raw string) string {
	if strings.Contains(raw, ";") {
		return "redacted"
	}
	parts := strings.Split(raw, "&")
	for i, part := range parts {
		key, value, hasValue := strings.Cut(part, "=")
		name, keyErr := url.QueryUnescape(key)
		if _, err := url.QueryUnescape(value); err != nil || keyErr != nil {
			return "redacted"
		}
		if hasValue && sensitiveCaptureKey(name) {
			parts[i] = key + "=%5Bredacted%5D"
		}
	}
	return strings.Join(parts, "&")
}

func captureHeaders(headers http.Header) string {
	if len(headers) > 256 {
		return "[headers omitted]"
	}
	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, key := range keys {
		if len(key) > 256 {
			continue
		}
		for _, value := range headers[key] {
			if b.Len()+len(key)+3 >= captureHeaderLimit {
				return b.String()
			}
			switch {
			// Link and Refresh embed URLs inside compound, optionally quoted values.
			case sensitiveCaptureKey(key), strings.EqualFold(key, "Link"), strings.EqualFold(key, "Refresh"):
				value = "[redacted]"
			case strings.EqualFold(key, "Location"), strings.EqualFold(key, "Content-Location"), strings.EqualFold(key, "Referer"), strings.EqualFold(key, "Origin"):
				var u *url.URL
				if len(value) <= captureURLLimit {
					u, _ = url.Parse(value)
				}
				if u == nil {
					value = "[URL omitted]"
				} else {
					value = captureURL(u)
				}
			}
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(key)
			b.WriteString(": ")
			b.WriteString(boundedCaptureString(value, captureHeaderLimit-b.Len()))
		}
	}
	return b.String()
}
