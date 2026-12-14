package rewrite

import (
	"bytes"
	"context"
	"io"
	"mime"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/metacubex/http"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	"golang.org/x/net/http/httpguts"
)

const (
	scriptSlotCount     = 3
	scriptBodySlotCount = 4
)

var scriptSlot = make(chan struct{}, scriptSlotCount)
var scriptBodySlot = make(chan struct{}, scriptBodySlotCount)

func reserveScriptSlot(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	select {
	case scriptSlot <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	case <-timer.C:
		return false
	}
}

func releaseScriptSlot() { <-scriptSlot }

func reserveScriptBodySlot() bool {
	select {
	case scriptBodySlot <- struct{}{}:
		return true
	default:
		return false
	}
}

// Retain the buffer slot until forwarding consumes or closes the body.
// An oversized message can still retain a buffered prefix while it streams.
type scriptBufferedBody struct {
	mu       sync.Mutex
	body     io.ReadCloser
	close    sync.Once
	closeErr error
}

func (b *scriptBufferedBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	body := b.body
	b.mu.Unlock()
	if body == nil {
		return 0, io.EOF
	}
	n, err := body.Read(p)
	if err == io.EOF {
		_ = b.Close()
	}
	return n, err
}

func (b *scriptBufferedBody) Close() error {
	b.close.Do(func() {
		b.mu.Lock()
		body := b.body
		b.body = nil
		b.mu.Unlock()
		b.closeErr = body.Close()
		<-scriptBodySlot
	})
	return b.closeErr
}

// Keep framing, routing and connection control in the transport's hands.
// The VM sees the original values, but cannot add, change or remove them.
var scriptTransportHeaders = [...]string{
	"Host", "Content-Length", "Content-Encoding", "Content-Range", "Transfer-Encoding",
	"Connection", "Proxy-Connection", "Keep-Alive", "Te", "Trailer", "Upgrade",
	"Proxy-Authorization", "Proxy-Authenticate", "Expect",
}

func scriptHeaders(values map[string][]string, requireUTF8 bool) (http.Header, bool) {
	h := make(http.Header, len(values))
	size := 0
	for name, lines := range values {
		if !httpguts.ValidHeaderFieldName(name) {
			return nil, false
		}
		key := http.CanonicalHeaderKey(name)
		if _, duplicate := h[key]; duplicate {
			return nil, false
		}
		for _, line := range lines {
			if !httpguts.ValidHeaderFieldValue(line) || (requireUTF8 && !utf8.ValidString(line)) {
				return nil, false
			}
			size += len(name) + len(line) + 4
		}
		if size > http.DefaultMaxHeaderBytes {
			return nil, false
		}
		if lines == nil {
			lines = []string{}
		}
		h[key] = lines
	}
	return h, true
}

type scriptLog struct {
	action C.RewriteType
	host   string
}

func (s scriptLog) write(emit func(string, ...any), outcome string) {
	emit("[MITM] %s %s: %s", s.action, s.host, outcome)
}

func runMessageScript(ctx context.Context, p *scriptProgram, input scriptMessage, event scriptLog) (scriptMessage, string) {
	headers, ok := scriptHeaders(input.Headers, true)
	if !ok || !utf8.ValidString(input.URL) {
		event.write(log.Debugln, "skipped: invalid input URL or headers")
		return scriptMessage{}, outcomeSkipped
	}
	input.Headers = headers
	result, err := p.runContext(ctx, input)
	if err != nil {
		// run exposes only fixed diagnostics. Exceptions may contain the body.
		event.write(log.Warnln, err.Error())
		return scriptMessage{}, outcomeFailed
	}
	if len(result.Body) > maxRewriteBodySize || len(result.BodyBytes) > maxRewriteBodySize {
		event.write(log.Warnln, "rejected: result body exceeds size limit")
		return scriptMessage{}, outcomeFailed
	}
	result.Headers, ok = scriptHeaders(result.Headers, true)
	if !ok {
		event.write(log.Warnln, "rejected: invalid result headers")
		return scriptMessage{}, outcomeFailed
	}
	// A synthetic response has its own headers, never the request's transport
	// metadata. localReply checks response status and framing before dispatch.
	if result.LocalReply {
		return result, outcomeApplied
	}
	for _, key := range scriptTransportHeaders {
		before, had := headers[key]
		after, has := result.Headers[key]
		if had != has || !reflect.DeepEqual(before, after) {
			event.write(log.Warnln, "rejected: transport header changed")
			return scriptMessage{}, outcomeFailed
		}
	}
	for _, line := range headers.Values("Connection") {
		for _, token := range strings.Split(line, ",") {
			key := http.CanonicalHeaderKey(strings.TrimSpace(token))
			if !reflect.DeepEqual(headers[key], result.Headers[key]) {
				event.write(log.Warnln, "rejected: connection header changed")
				return scriptMessage{}, outcomeFailed
			}
		}
	}
	if reflect.DeepEqual(input, result) {
		event.write(log.Infoln, "completed without changes")
		return result, outcomeUnchanged
	}
	return result, outcomeApplied
}

// Binary rules opt into complete protobuf messages and opaque byte payloads.
// Streaming formats such as gRPC use their own framing and do not enter this path.
func binaryScriptContentType(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	switch mediaType {
	case "application/protobuf", "application/x-protobuf", "application/vnd.google.protobuf", "application/octet-stream":
		return true
	}
	return strings.HasPrefix(mediaType, "application/") && strings.HasSuffix(mediaType, "+protobuf")
}

func scriptBody(ctx context.Context, body *io.ReadCloser, length int64, h http.Header, event scriptLog) ([]byte, bool, error) {
	if ctx.Err() != nil {
		return nil, false, nil
	}
	contentType := h.Get("Content-Type")
	binary := event.action == C.MitmResponseJSBinary || event.action == C.MitmRequestJSBinary
	if binary && !binaryScriptContentType(contentType) {
		event.write(log.Debugln, "skipped: unsupported body type, encoding or size")
		return nil, false, nil
	}
	if *body == nil || *body == http.NoBody {
		return []byte{}, true, nil
	}
	encoding := contentEncoding(h)
	var eligible bool
	switch event.action {
	case C.MitmRequestJS:
		eligible = CanRewriteBody(length, contentType)
	case C.MitmResponseJS:
		eligible = CanRewriteResponseBody(length, contentType)
	case C.MitmRequestJSBinary, C.MitmResponseJSBinary:
		eligible = length <= maxRewriteBodySize
	}
	if !eligible || !supportedContentEncoding(encoding) {
		event.write(log.Debugln, "skipped: unsupported body type, encoding or size")
		return nil, false, nil
	}
	if !reserveScriptBodySlot() {
		event.write(log.Debugln, "skipped: body buffer slot unavailable")
		return nil, false, nil
	}
	data, ok, err := snapshotRewriteBody(body, length, encoding)
	if err != nil {
		<-scriptBodySlot
		event.write(log.Warnln, "failed to read body")
		return nil, false, err
	}
	*body = &scriptBufferedBody{body: *body}
	if !ok || (!binary && !utf8.Valid(data)) {
		event.write(log.Debugln, "skipped: oversized or undecodable body")
		return nil, false, nil
	}
	return data, true, nil
}

func scriptMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodDelete, http.MethodOptions, http.MethodPost, http.MethodPut, http.MethodPatch:
		return true
	default:
		return false
	}
}

func scriptURL(original *url.URL, raw string) (*url.URL, bool) {
	if original.String() == raw {
		return original, true
	}
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.User != nil || u.Opaque != "" || u.Fragment != "" || strings.ContainsAny(raw, " #") ||
		!strings.EqualFold(original.Scheme, u.Scheme) || !strings.EqualFold(original.Host, u.Host) {
		return nil, false
	}
	return u, true
}

func replaceScriptBody(body *io.ReadCloser, data []byte, h http.Header) (int64, bool) {
	size := int64(len(data))
	buffered, hasBuffer := (*body).(*scriptBufferedBody)
	if size == 0 {
		if hasBuffer {
			_ = buffered.Close()
		}
		*body = http.NoBody
	} else {
		replacement := io.NopCloser(bytes.NewReader(data))
		if hasBuffer {
			// The completed snapshot already closed the source stream.
			buffered.body = replacement
		} else if reserveScriptBodySlot() {
			*body = &scriptBufferedBody{body: replacement}
		} else {
			return 0, false
		}
	}
	h.Del("Content-Encoding")
	h.Set("Content-Length", strconv.FormatInt(size, 10))
	return size, true
}

func rewriteScriptRequest(req *http.Request, p *scriptProgram, capture *ruleCapture) (string, error) {
	outcome, _, err := rewriteScriptRequestWithReply(req, p, capture)
	return outcome, err
}

func rewriteScriptRequestWithReply(req *http.Request, p *scriptProgram, capture *ruleCapture) (string, *http.Response, error) {
	action := C.MitmRequestJS
	if p.binary {
		action = C.MitmRequestJSBinary
	}
	event := scriptLog{action, logHost(req.URL)}
	if !scriptMethod(req.Method) || req.Header.Get("Upgrade") != "" || req.URL == nil {
		event.write(log.Debugln, "skipped: unsupported request")
		return outcomeSkipped, nil, nil
	}
	body, ok, err := scriptBody(req.Context(), &req.Body, req.ContentLength, req.Header, event)
	if !ok {
		if err != nil {
			return outcomeFailed, nil, err
		}
		return outcomeSkipped, nil, nil
	}
	if !reserveScriptSlot(req.Context()) {
		event.write(log.Debugln, "skipped: execution slot unavailable")
		return outcomeSkipped, nil, nil
	}
	defer releaseScriptSlot()
	afterBody := body
	if capture != nil {
		defer func() { capture.body(body, afterBody) }()
	}
	out, outcome := runMessageScript(req.Context(), p, scriptMessage{URL: req.URL.String(), Method: req.Method, Headers: req.Header, BodyBytes: body}, event)
	if outcome != outcomeApplied {
		return outcome, nil, nil
	}
	if out.LocalReply {
		response, err := localReply(req, out.Status, out.Headers, out.BodyBytes)
		if err != nil {
			event.write(log.Warnln, "rejected: invalid local response")
			return outcomeFailed, nil, nil
		}
		afterBody = out.BodyBytes
		event.write(log.Infoln, "returned local response")
		return outcomeApplied, response, nil
	}
	if !scriptMethod(out.Method) || (req.Method == http.MethodHead) != (out.Method == http.MethodHead) {
		event.write(log.Warnln, "rejected: disallowed request method")
		return outcomeFailed, nil, nil
	}
	u, ok := scriptURL(req.URL, out.URL)
	if !ok {
		event.write(log.Warnln, "rejected: disallowed request URL")
		return outcomeFailed, nil, nil
	}
	if !bytes.Equal(body, out.BodyBytes) {
		if len(req.Trailer) != 0 {
			event.write(log.Warnln, "rejected: cannot replace body with trailers")
			return outcomeFailed, nil, nil
		}
		size, ok := replaceScriptBody(&req.Body, out.BodyBytes, out.Headers)
		if !ok {
			event.write(log.Debugln, "skipped: body buffer slot unavailable")
			return outcomeSkipped, nil, nil
		}
		afterBody = out.BodyBytes
		req.ContentLength = size
		if req.GetBody != nil {
			replacement := out.BodyBytes
			req.GetBody = func() (io.ReadCloser, error) {
				if len(replacement) == 0 {
					return http.NoBody, nil
				}
				return io.NopCloser(bytes.NewReader(replacement)), nil
			}
		}
		req.TransferEncoding = nil
	}
	req.URL, req.Method, req.Header = u, out.Method, out.Headers
	event.write(log.Infoln, "applied changes")
	return outcomeApplied, nil, nil
}

func rewriteScriptResponse(req *http.Request, res *http.Response, p *scriptProgram, capture *ruleCapture) (string, error) {
	action := C.MitmResponseJS
	if p.binary {
		action = C.MitmResponseJSBinary
	}
	event := scriptLog{action, logHost(req.URL)}
	if req.URL == nil || req.Method == http.MethodConnect || res.StatusCode < 200 ||
		res.StatusCode == http.StatusPartialContent || res.Header.Get("Content-Range") != "" {
		event.write(log.Debugln, "skipped: unsupported response")
		return outcomeSkipped, nil
	}
	body, ok, err := scriptBody(req.Context(), &res.Body, res.ContentLength, res.Header, event)
	if !ok {
		if err != nil {
			return outcomeFailed, err
		}
		return outcomeSkipped, nil
	}
	if !reserveScriptSlot(req.Context()) {
		event.write(log.Debugln, "skipped: execution slot unavailable")
		return outcomeSkipped, nil
	}
	defer releaseScriptSlot()
	originalURL := req.URL.String()
	afterBody := body
	if capture != nil {
		defer func() { capture.body(body, afterBody) }()
	}
	// The request snapshot is read-only. JSON replaces non-UTF-8 octets with
	// U+FFFD for the script while the forwarded request retains its wire bytes.
	requestHeaders, valid := scriptHeaders(req.Header, false)
	if !valid {
		event.write(log.Debugln, "skipped: invalid request headers")
		return outcomeSkipped, nil
	}
	input := scriptMessage{
		URL: originalURL, Status: res.StatusCode, Headers: res.Header, BodyBytes: body,
		Request: &scriptRequest{URL: originalURL, Method: req.Method, Headers: requestHeaders},
	}
	out, outcome := runMessageScript(req.Context(), p, input, event)
	if outcome != outcomeApplied {
		return outcome, nil
	}
	if out.URL != originalURL || out.Status < 200 || out.Status > 599 || out.Status == http.StatusPartialContent {
		event.write(log.Warnln, "rejected: disallowed response URL or status")
		return outcomeFailed, nil
	}
	replacement := out.BodyBytes
	empty := out.Status == http.StatusNoContent || out.Status == http.StatusResetContent || out.Status == http.StatusNotModified
	if (req.Method == http.MethodHead || empty) && len(replacement) != 0 {
		event.write(log.Warnln, "rejected: response cannot have a body")
		return outcomeFailed, nil
	}
	if !bytes.Equal(body, replacement) {
		if len(res.Trailer) != 0 {
			event.write(log.Warnln, "rejected: cannot replace body with trailers")
			return outcomeFailed, nil
		}
		size, ok := replaceScriptBody(&res.Body, replacement, out.Headers)
		if !ok {
			event.write(log.Debugln, "skipped: body buffer slot unavailable")
			return outcomeSkipped, nil
		}
		res.ContentLength = size
		res.TransferEncoding = nil
	}
	h := http.Header(out.Headers)
	if out.Status != res.StatusCode {
		res.Status = strings.TrimSpace(strconv.Itoa(out.Status) + " " + http.StatusText(out.Status))
		switch {
		case out.Status == http.StatusNoContent || out.Status == http.StatusNotModified:
			// HEAD/304 lengths describe a hypothetical representation. A new
			// status must not reuse that value to frame an actual body.
			res.ContentLength = -1
			res.TransferEncoding = nil
			h.Del("Content-Length")
		case out.Status == http.StatusResetContent ||
			(req.Method != http.MethodHead && res.StatusCode == http.StatusNotModified && len(replacement) == 0):
			res.ContentLength = 0
			res.TransferEncoding = nil
			h.Set("Content-Length", "0")
			h.Del("Content-Encoding")
		}
	}
	res.Header, res.StatusCode = h, out.Status
	afterBody = replacement
	event.write(log.Infoln, "applied changes")
	return outcomeApplied, nil
}
