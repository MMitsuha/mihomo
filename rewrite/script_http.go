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
	"golang.org/x/net/http/httpguts"
)

// The packet tunnel has one memory budget for all concurrent HTTP streams.
// Reserve the VM and its body buffers together, before consuming wire data.
var scriptSlot = make(chan struct{}, 1)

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

func runMessageScript(p *scriptProgram, input scriptMessage) (scriptMessage, bool) {
	headers, ok := scriptHeaders(input.Headers)
	if !ok || !utf8.ValidString(input.URL) {
		return scriptMessage{}, false
	}
	input.Headers = headers
	result, err := p.run(input)
	if err != nil || len(result.Body) > maxRewriteBodySize {
		return scriptMessage{}, false
	}
	result.Headers, ok = scriptHeaders(result.Headers)
	if !ok {
		return scriptMessage{}, false
	}
	for _, key := range scriptTransportHeaders {
		before, had := headers[key]
		after, has := result.Headers[key]
		if had != has || !reflect.DeepEqual(before, after) {
			return scriptMessage{}, false
		}
	}
	for _, line := range headers.Values("Connection") {
		for _, token := range strings.Split(line, ",") {
			key := http.CanonicalHeaderKey(strings.TrimSpace(token))
			if !reflect.DeepEqual(headers[key], result.Headers[key]) {
				return scriptMessage{}, false
			}
		}
	}
	return result, !reflect.DeepEqual(input, result)
}

func scriptBody(body *io.ReadCloser, length int64, h http.Header, response bool) (string, bool, error) {
	if *body == nil || *body == http.NoBody {
		return "", true, nil
	}
	mime := h.Get("Content-Type")
	encoding := contentEncoding(h)
	if response {
		if !CanRewriteResponseBody(length, mime) || (encoding != "" && encoding != "identity" && encoding != "gzip") {
			return "", false, nil
		}
	} else if !CanRewriteBody(length, mime) || (encoding != "" && encoding != "identity") {
		return "", false, nil
	}
	data, ok, err := snapshotRewriteBody(body, length, encoding)
	if !ok || !utf8.Valid(data) {
		return "", false, err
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
	if !scriptMethod(req.Method) || req.Header.Get("Upgrade") != "" || req.URL == nil {
		return false, nil
	}
	if !reserveScriptSlot(req.Context()) {
		return false, nil
	}
	defer releaseScriptSlot()
	body, ok, err := scriptBody(&req.Body, req.ContentLength, req.Header, false)
	if !ok {
		return false, err
	}
	out, changed := runMessageScript(p, scriptMessage{URL: req.URL.String(), Method: req.Method, Headers: req.Header, Body: body})
	if !changed || !scriptMethod(out.Method) || (req.Method == http.MethodHead) != (out.Method == http.MethodHead) {
		return false, nil
	}
	u, ok := scriptURL(req.URL, out.URL)
	if !ok {
		return false, nil
	}
	if body != out.Body {
		if len(req.Trailer) != 0 {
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
	return true, nil
}

func rewriteScriptResponse(req *http.Request, res *http.Response, p *scriptProgram) (bool, error) {
	if req.URL == nil || req.Method == http.MethodConnect || res.StatusCode < 200 ||
		res.StatusCode == http.StatusPartialContent || res.Header.Get("Content-Range") != "" {
		return false, nil
	}
	if !reserveScriptSlot(req.Context()) {
		return false, nil
	}
	defer releaseScriptSlot()
	body, ok, err := scriptBody(&res.Body, res.ContentLength, res.Header, true)
	if !ok {
		return false, err
	}
	originalURL := req.URL.String()
	out, changed := runMessageScript(p, scriptMessage{URL: originalURL, Status: res.StatusCode, Headers: res.Header, Body: body})
	if !changed || out.URL != originalURL || out.Status < 200 || out.Status > 599 || out.Status == http.StatusPartialContent {
		return false, nil
	}
	empty := out.Status == http.StatusNoContent || out.Status == http.StatusResetContent || out.Status == http.StatusNotModified
	if (req.Method == http.MethodHead || empty) && out.Body != "" {
		return false, nil
	}
	if body != out.Body {
		if len(res.Trailer) != 0 {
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
	return true, nil
}
