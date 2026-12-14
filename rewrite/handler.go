package rewrite

import (
	"bufio"
	"bytes"
	"io"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/mitm"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/http"
)

var _ mitm.Handler = (*Handler)(nil)

const (
	outcomeApplied   = "applied"
	outcomeUnchanged = "unchanged"
	outcomeSkipped   = "skipped"
	outcomeFailed    = "failed"
)

type Handler struct {
	rules C.RewriteRule
}

func NewHandler(rules C.RewriteRule) *Handler {
	return &Handler{rules: rules}
}

func logHost(u *url.URL) string {
	if u == nil {
		return "<unknown>"
	}
	return mitm.LogHostname(u.Hostname())
}

func (h *Handler) HandleRequest(session *mitm.Session) (*http.Request, *http.Response) {
	request := session.Request()
	rule, sub, found := h.matchRewriteRule(request, nil)
	if !found {
		return nil, nil
	}

	capture := newCapture("request", rule, request, nil)
	var response *http.Response
	outcome := outcomeApplied
	defer func() { capture.finish(request, response, outcome) }()

	if script, ok := rule.(*scriptRule); ok {
		var err error
		outcome, response, err = rewriteScriptRequestWithReply(request, script.program, capture)
		if err != nil {
			response = session.NewResponse(http.StatusBadRequest, nil)
			return nil, response
		}
		// A local reply bypasses RoundTrip, which normally releases the
		// request buffer when the upload has been consumed.
		if response != nil && request.Body != nil {
			_ = request.Body.Close()
		}
		if outcome == outcomeApplied {
			return request, response
		}
		return nil, nil
	}

	log.Infoln("[MITM] request matched %s host=%s", rule.RuleType(), logHost(request.URL))

	switch rule.RuleType() {
	case C.MitmLocalResponse:
		local, ok := rule.(*localRule)
		if !ok {
			outcome = outcomeFailed
			return nil, nil
		}
		var err error
		response, err = localReply(request, local.status, local.header, local.body)
		if err != nil {
			outcome = outcomeFailed
			return nil, nil
		}
		capture.body(nil, local.body)
	case C.MitmTransparent:
		outcome = transparentRewrite(request, rule.ReplaceURLPayload(sub))
		if outcome == outcomeApplied {
			return request, nil
		}
		return nil, nil
	case C.MitmRejectDrop:
		session.Drop()
		return nil, nil
	case C.MitmReject, C.MitmRejectNoDrop:
		response = session.NewResponse(http.StatusNotFound, nil)
		response.Header.Set("Content-Type", "text/html; charset=utf-8")
	case C.MitmReject200:
		response = session.NewResponse(http.StatusOK, nil)
		response.Header.Set("Content-Type", "text/html; charset=utf-8")
	case C.MitmRejectImg, C.MitmRejectTinyGIF:
		image, contentType := OnePixelPNG, "image/png"
		if rule.RuleType() == C.MitmRejectTinyGIF {
			image, contentType = OnePixelGIF, "image/gif"
		}
		response = session.NewResponse(http.StatusOK, image.Body())
		response.Header.Set("Content-Type", contentType)
		response.ContentLength = image.ContentLength()
		capture.body(nil, image.data)
		response.Header.Set("Content-Length", strconv.FormatInt(response.ContentLength, 10))
	case C.MitmRejectDict:
		response = session.NewResponse(http.StatusOK, EmptyDict.Body())
		response.Header.Set("Content-Type", "application/json; charset=utf-8")
		response.ContentLength = EmptyDict.ContentLength()
		capture.body(nil, EmptyDict.data)
		response.Header.Set("Content-Length", strconv.FormatInt(response.ContentLength, 10))
	case C.MitmRejectArray:
		response = session.NewResponse(http.StatusOK, EmptyArray.Body())
		response.Header.Set("Content-Type", "application/json; charset=utf-8")
		response.ContentLength = EmptyArray.ContentLength()
		capture.body(nil, EmptyArray.data)
		response.Header.Set("Content-Length", strconv.FormatInt(response.ContentLength, 10))
	case C.Mitm302, C.Mitm307:
		location := rule.ReplaceURLPayload(sub)
		if location == "" {
			outcome = outcomeSkipped
			return nil, nil
		}
		status := http.StatusFound
		if rule.RuleType() == C.Mitm307 {
			status = http.StatusTemporaryRedirect
		}
		response = session.NewResponse(status, nil)
		response.Header.Set("Location", location)
	case C.MitmRequestHeader:
		outcome = rewriteHeader(request.Header, rule)
		if outcome == outcomeApplied {
			return request, nil
		}
		return nil, nil
	case C.MitmRequestBody, C.MitmRequestJSON:
		var err error
		outcome, err = rewriteRequestBody(request, rule, capture)
		if err != nil {
			response = session.NewResponse(http.StatusBadRequest, nil)
			break
		}
		if outcome == outcomeApplied {
			return request, nil
		}
		return nil, nil
	default:
		outcome = outcomeSkipped
		return nil, nil
	}

	if response != nil {
		response.Close = true
	}
	return request, response
}

func (h *Handler) HandleResponse(session *mitm.Session) *http.Response {
	request := session.Request()
	response := session.Response()
	rule, _, found := h.matchRewriteRule(request, response)
	if !found {
		return nil
	}

	capture := newCapture("response", rule, request, response)
	outcome := outcomeSkipped
	defer func() { capture.finish(request, response, outcome) }()

	if script, ok := rule.(*scriptRule); ok {
		var err error
		outcome, err = rewriteScriptResponse(request, response, script.program, capture)
		if err != nil {
			response = session.NewErrorResponse(err)
			return response
		}
		if outcome == outcomeApplied {
			return response
		}
		return nil
	}
	log.Infoln("[MITM] response matched %s host=%s", rule.RuleType(), logHost(request.URL))

	switch rule.RuleType() {
	case C.MitmResponseHeader:
		outcome = rewriteHeader(response.Header, rule)
		if outcome == outcomeApplied {
			if response.ContentLength >= 0 {
				response.Header.Set("Content-Length", strconv.FormatInt(response.ContentLength, 10))
			} else {
				response.Header.Del("Content-Length")
			}
			return response
		}
	case C.MitmResponseBody, C.MitmResponseJSON:
		var err error
		outcome, err = rewriteResponseBody(response, rule, capture)
		if err != nil {
			response = session.NewErrorResponse(err)
			return response
		}
		if outcome == outcomeApplied {
			return response
		}
	}

	return nil
}

func (h *Handler) HandleError(*mitm.Session, error) {}

// Only explicitly nonterminal header rules run while scanning. Subsequent
// conditions see the edited headers; a body or script still runs at most once.
func (h *Handler) matchRewriteRule(req *http.Request, res *http.Response) (rr C.Rewrite, sub []string, found bool) {
	if h == nil || h.rules == nil {
		return nil, nil, false
	}

	url := req.URL.String()
	search, phase, fields := h.rules.SearchInRequest, "request", req.Header
	if res != nil {
		search, phase, fields = h.rules.SearchInResponse, "response", res.Header
	}

	found = search(func(r C.Rewrite) bool {
		match, err := r.URLRegx().FindStringMatch(url)
		if err != nil || match == nil {
			return false
		}
		if native, ok := r.(interface{ base() *RewriteRule }); ok {
			base := native.base()
			if !base.conditions.matches(req, res) {
				return false
			}
			if base.keepMatching {
				if base.urlTemplate {
					value, valid := base.expandURLTemplate(matchGroups(match))
					if !valid {
						return false
					}
					// Never modify the matcher shared between live connections.
					bound := *base
					bound.rulePayload = value
					r = &bound
				}
				capture := newCapture(phase, r, req, res)
				outcome := rewriteHeader(fields, r)
				capture.finish(req, res, outcome)
				return false
			}
		}
		if res == nil {
			sub = matchGroups(match)
		}
		rr = r
		return true
	})
	return
}

func rewriteHeader(header http.Header, rule C.Rewrite) string {
	if field, ok := rule.(*RewriteRule); ok && field.operation != "" {
		return field.editField(header)
	}
	if len(header) == 0 {
		return outcomeUnchanged
	}

	var rawHeader strings.Builder
	if err := header.Write(&rawHeader); err != nil {
		return outcomeFailed
	}

	newRawHeader := rule.ReplaceSubPayload(rawHeader.String())
	if newRawHeader == rawHeader.String() {
		return outcomeUnchanged
	}
	// Removing a field may leave a blank line. A MIME reader would treat it
	// as the end of the header and discard every field after it.
	var block strings.Builder
	for _, line := range strings.Split(newRawHeader, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line != "" {
			block.WriteString(line)
			block.WriteString("\r\n")
		}
	}
	block.WriteString("\r\n")
	reader := textproto.NewReader(bufio.NewReader(strings.NewReader(block.String())))
	newHeader, err := reader.ReadMIMEHeader()
	if err != nil {
		return outcomeFailed
	}
	for key := range header {
		header.Del(key)
	}
	for key, value := range http.Header(newHeader) {
		header[key] = value
	}
	return outcomeApplied
}

// Read one byte past the limit to distinguish an exact fit from an oversized stream.
func readRewriteBody(r io.Reader) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, maxRewriteBodySize+1))
}

// Keep a replayable wire body until a replacement succeeds. For oversized
// input the caller owns the original stream and can continue reading it.
func snapshotRewriteBody(body *io.ReadCloser, length int64, encoding string) ([]byte, bool, error) {
	original := *body
	if original == nil {
		return nil, false, io.ErrUnexpectedEOF
	}
	wire, err := readRewriteBody(original)
	if err == nil && len(wire) > maxRewriteBodySize {
		*body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(wire), original), original}
		return nil, false, nil
	}
	_ = original.Close()
	*body = http.NoBody
	if err != nil {
		return nil, false, err
	}
	if length >= 0 && int64(len(wire)) != length {
		return nil, false, io.ErrUnexpectedEOF
	}
	*body = io.NopCloser(bytes.NewReader(wire))
	decoded, ok := decodeRewriteBody(wire, encoding)
	return decoded, ok, nil
}

func rewriteBody(body *io.ReadCloser, length int64, encoding string, rule C.Rewrite, capture *ruleCapture) (size int64, outcome string, err error) {
	decoded, ok, err := snapshotRewriteBody(body, length, encoding)
	if err != nil {
		return 0, outcomeFailed, err
	}
	if !ok {
		return 0, outcomeSkipped, nil
	}

	var modified []byte
	if structured, isJSON := rule.(*jsonRule); isJSON {
		modified, ok = structured.transform(decoded)
		if !ok {
			capture.body(decoded, decoded)
			return 0, outcomeSkipped, nil
		}
	} else {
		modified = []byte(rule.ReplaceSubPayload(string(decoded)))
	}
	capture.body(decoded, modified)
	if bytes.Equal(modified, decoded) {
		return 0, outcomeUnchanged, nil
	}
	*body = io.NopCloser(bytes.NewReader(modified))
	return int64(len(modified)), outcomeApplied, nil
}

func contentEncoding(header http.Header) string {
	return strings.ToLower(strings.TrimSpace(strings.Join(header.Values("Content-Encoding"), ",")))
}

func rewriteRequestBody(request *http.Request, rule C.Rewrite, capture *ruleCapture) (string, error) {
	if !CanRewriteBody(request.ContentLength, request.Header.Get("Content-Type")) {
		return outcomeSkipped, nil
	}
	encoding := contentEncoding(request.Header)
	if !supportedContentEncoding(encoding) {
		return outcomeSkipped, nil
	}

	size, outcome, err := rewriteBody(&request.Body, request.ContentLength, encoding, rule, capture)
	if outcome != outcomeApplied {
		return outcome, err
	}
	if size == 0 {
		request.Body = http.NoBody
	}
	request.Header.Del("Content-Encoding")
	request.ContentLength = size
	request.Header.Set("Content-Length", strconv.FormatInt(request.ContentLength, 10))
	return outcomeApplied, nil
}

func rewriteResponseBody(response *http.Response, rule C.Rewrite, capture *ruleCapture) (string, error) {
	if !CanRewriteResponseBody(response.ContentLength, response.Header.Get("Content-Type")) || response.Body == nil || response.Body == http.NoBody {
		return outcomeSkipped, nil
	}
	if response.StatusCode == http.StatusPartialContent || (response.StatusCode >= 100 && response.StatusCode < 200) ||
		(response.Request != nil && response.Request.Method == http.MethodHead) {
		return outcomeSkipped, nil
	}

	encoding := contentEncoding(response.Header)
	if !supportedContentEncoding(encoding) {
		return outcomeSkipped, nil
	}
	size, outcome, err := rewriteBody(&response.Body, response.ContentLength, encoding, rule, capture)
	if outcome != outcomeApplied {
		return outcome, err
	}
	response.Header.Del("Content-Encoding")
	response.ContentLength = size
	response.Header.Set("Content-Length", strconv.FormatInt(response.ContentLength, 10))
	if len(response.Trailer) == 0 {
		response.TransferEncoding = nil
	}
	return outcomeApplied, nil
}
