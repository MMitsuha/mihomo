package rewrite

import (
	"context"
	"io"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/log"
	"golang.org/x/net/http/httpguts"
)

// The packet tunnel has a bounded memory budget for all concurrent HTTP
// streams. A slot reserves a VM and its body buffers together before wire data
// is read, so the cost stays predictable: three concurrent scripts can use up
// to three 16 MiB heaps plus their body buffers.
const scriptSlotCount = 3

var scriptSlot = make(chan struct{}, scriptSlotCount)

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

// Keep framing, routing and connection control in the transport's hands.
// The VM sees the original values, but cannot add, change or remove them.
var scriptTransportHeaders = [...]string{
	"Host", "Content-Length", "Content-Encoding", "Content-Range", "Transfer-Encoding",
	"Connection", "Proxy-Connection", "Keep-Alive", "Te", "Trailer", "Upgrade",
	"Proxy-Authorization", "Proxy-Authenticate", "Expect",
}

func scriptHeaders(values map[string][]string) (http.Header, bool) {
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
			if !httpguts.ValidHeaderFieldValue(line) || !utf8.ValidString(line) {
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
	action string
	host   string
}

func (s scriptLog) write(emit func(string, ...any), outcome string) {
	emit("[MITM] %s %s: %s", s.action, s.host, outcome)
}

func runMessageScript(p *scriptProgram, input scriptMessage, event scriptLog) (scriptMessage, bool) {
	headers, ok := scriptHeaders(input.Headers)
	if !ok || !utf8.ValidString(input.URL) {
		event.write(log.Debugln, "skipped: invalid input URL or headers")
		return scriptMessage{}, false
	}
	input.Headers = headers
	result, err := p.run(input)
	if err != nil {
		// run exposes only fixed diagnostics. Exceptions may contain the body.
		event.write(log.Warnln, err.Error())
		return scriptMessage{}, false
	}
	if len(result.Body) > maxRewriteBodySize {
		event.write(log.Warnln, "rejected: result body exceeds size limit")
		return scriptMessage{}, false
	}
	result.Headers, ok = scriptHeaders(result.Headers)
	if !ok {
		event.write(log.Warnln, "rejected: invalid result headers")
		return scriptMessage{}, false
	}
	for _, key := range scriptTransportHeaders {
		before, had := headers[key]
		after, has := result.Headers[key]
		if had != has || !reflect.DeepEqual(before, after) {
			event.write(log.Warnln, "rejected: transport header changed")
			return scriptMessage{}, false
		}
	}
	for _, line := range headers.Values("Connection") {
		for _, token := range strings.Split(line, ",") {
			key := http.CanonicalHeaderKey(strings.TrimSpace(token))
			if !reflect.DeepEqual(headers[key], result.Headers[key]) {
				event.write(log.Warnln, "rejected: connection header changed")
				return scriptMessage{}, false
			}
		}
	}
	if reflect.DeepEqual(input, result) {
		event.write(log.Infoln, "completed without changes")
		return result, false
	}
	return result, true
}

func scriptBody(body *io.ReadCloser, length int64, h http.Header, response bool, event scriptLog) (string, bool, error) {
	if *body == nil || *body == http.NoBody {
		return "", true, nil
	}
	mime := h.Get("Content-Type")
	encoding := contentEncoding(h)
	if response {
		if !CanRewriteResponseBody(length, mime) || (encoding != "" && encoding != "identity" && encoding != "gzip") {
			event.write(log.Debugln, "skipped: unsupported body type, encoding or size")
			return "", false, nil
		}
	} else if !CanRewriteBody(length, mime) || (encoding != "" && encoding != "identity") {
		event.write(log.Debugln, "skipped: unsupported body type, encoding or size")
		return "", false, nil
	}
	data, ok, err := snapshotRewriteBody(body, length, encoding)
	if err != nil {
		event.write(log.Warnln, "failed to read body")
		return "", false, err
	}
	if !ok || !utf8.Valid(data) {
		event.write(log.Debugln, "skipped: oversized or undecodable body")
		return "", false, nil
	}
	return string(data), true, nil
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

func replaceScriptBody(text string, h http.Header) (io.ReadCloser, int64) {
	size := int64(len(text))
	h.Del("Content-Encoding")
	h.Set("Content-Length", strconv.FormatInt(size, 10))
	if size == 0 {
		return http.NoBody, 0
	}
	return io.NopCloser(strings.NewReader(text)), size
}

func rewriteScriptRequest(req *http.Request, p *scriptProgram) (bool, error) {
	event := scriptLog{"request-js", logHost(req.URL)}
	if !scriptMethod(req.Method) || req.Header.Get("Upgrade") != "" || req.URL == nil {
		event.write(log.Debugln, "skipped: unsupported request")
		return false, nil
	}
	if !reserveScriptSlot(req.Context()) {
		event.write(log.Debugln, "skipped: execution slot unavailable")
		return false, nil
	}
	defer releaseScriptSlot()
	body, ok, err := scriptBody(&req.Body, req.ContentLength, req.Header, false, event)
	if !ok {
		return false, err
	}
	out, changed := runMessageScript(p, scriptMessage{URL: req.URL.String(), Method: req.Method, Headers: req.Header, Body: body}, event)
	if !changed {
		return false, nil
	}
	if !scriptMethod(out.Method) || (req.Method == http.MethodHead) != (out.Method == http.MethodHead) {
		event.write(log.Warnln, "rejected: disallowed request method")
		return false, nil
	}
	u, ok := scriptURL(req.URL, out.URL)
	if !ok {
		event.write(log.Warnln, "rejected: disallowed request URL")
		return false, nil
	}
	if body != out.Body {
		if len(req.Trailer) != 0 {
			event.write(log.Warnln, "rejected: cannot replace body with trailers")
			return false, nil
		}
		req.Body, req.ContentLength = replaceScriptBody(out.Body, out.Headers)
		if req.GetBody != nil {
			replacement := out.Body
			req.GetBody = func() (io.ReadCloser, error) {
				if replacement == "" {
					return http.NoBody, nil
				}
				return io.NopCloser(strings.NewReader(replacement)), nil
			}
		}
		req.TransferEncoding = nil
	}
	req.URL, req.Method, req.Header = u, out.Method, out.Headers
	event.write(log.Infoln, "applied changes")
	return true, nil
}

func rewriteScriptResponse(req *http.Request, res *http.Response, p *scriptProgram) (bool, error) {
	event := scriptLog{"response-js", logHost(req.URL)}
	if req.URL == nil || req.Method == http.MethodConnect || res.StatusCode < 200 ||
		res.StatusCode == http.StatusPartialContent || res.Header.Get("Content-Range") != "" {
		event.write(log.Debugln, "skipped: unsupported response")
		return false, nil
	}
	if !reserveScriptSlot(req.Context()) {
		event.write(log.Debugln, "skipped: execution slot unavailable")
		return false, nil
	}
	defer releaseScriptSlot()
	body, ok, err := scriptBody(&res.Body, res.ContentLength, res.Header, true, event)
	if !ok {
		return false, err
	}
	originalURL := req.URL.String()
	out, changed := runMessageScript(p, scriptMessage{URL: originalURL, Status: res.StatusCode, Headers: res.Header, Body: body}, event)
	if !changed {
		return false, nil
	}
	if out.URL != originalURL || out.Status < 200 || out.Status > 599 || out.Status == http.StatusPartialContent {
		event.write(log.Warnln, "rejected: disallowed response URL or status")
		return false, nil
	}
	empty := out.Status == http.StatusNoContent || out.Status == http.StatusResetContent || out.Status == http.StatusNotModified
	if (req.Method == http.MethodHead || empty) && out.Body != "" {
		event.write(log.Warnln, "rejected: response cannot have a body")
		return false, nil
	}
	if body != out.Body {
		if len(res.Trailer) != 0 {
			event.write(log.Warnln, "rejected: cannot replace body with trailers")
			return false, nil
		}
		res.Body, res.ContentLength = replaceScriptBody(out.Body, out.Headers)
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
			(req.Method != http.MethodHead && res.StatusCode == http.StatusNotModified && out.Body == ""):
			res.ContentLength = 0
			res.TransferEncoding = nil
			h.Set("Content-Length", "0")
			h.Del("Content-Encoding")
		}
	}
	res.Header, res.StatusCode = h, out.Status
	event.write(log.Infoln, "applied changes")
	return true, nil
}
