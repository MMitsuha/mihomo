package rewrite

import (
	"bufio"
	"bytes"
	"compress/gzip"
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
	rule, sub, found := h.matchRewriteRule(request.URL.String(), true)
	if !found {
		return nil, nil
	}

	capture := newCapture("request", rule, request, nil)
	var response *http.Response
	outcome := outcomeApplied
	defer func() { capture.finish(request, response, outcome) }()

	if script, ok := rule.(*scriptRule); ok {
		var err error
		outcome, err = rewriteScriptRequest(request, script.program, capture)
		if err != nil {
			response = session.NewResponse(http.StatusBadRequest, nil)
			return nil, response
		}
		if outcome == outcomeApplied {
			return request, nil
		}
		return nil, nil
	}

	log.Infoln("[MITM] request matched %s host=%s", rule.RuleType(), logHost(request.URL))

	switch rule.RuleType() {
	case C.MitmReject:
		response = session.NewResponse(http.StatusNotFound, nil)
		response.Header.Set("Content-Type", "text/html; charset=utf-8")
	case C.MitmReject200:
		response = session.NewResponse(http.StatusOK, nil)
		response.Header.Set("Content-Type", "text/html; charset=utf-8")
	case C.MitmRejectImg:
		response = session.NewResponse(http.StatusOK, OnePixelPNG.Body())
		response.Header.Set("Content-Type", "image/png")
		response.ContentLength = OnePixelPNG.ContentLength()
		capture.body(nil, OnePixelPNG.data)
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
	case C.Mitm302:
		response = session.NewResponse(http.StatusFound, nil)
		response.Header.Set("Location", rule.ReplaceURLPayload(sub))
	case C.Mitm307:
		response = session.NewResponse(http.StatusTemporaryRedirect, nil)
		response.Header.Set("Location", rule.ReplaceURLPayload(sub))
	case C.MitmRequestHeader:
		outcome = rewriteHeader(request.Header, rule)
		if outcome == outcomeApplied {
			return request, nil
		}
		return nil, nil
	case C.MitmRequestBody:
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
	rule, _, found := h.matchRewriteRule(request.URL.String(), false)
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
	if rule.RuleRegx() == nil {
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
	case C.MitmResponseBody:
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

func (h *Handler) matchRewriteRule(url string, isRequest bool) (rr C.Rewrite, sub []string, found bool) {
	if h == nil || h.rules == nil {
		return nil, nil, false
	}

	if isRequest {
		found = h.rules.SearchInRequest(func(r C.Rewrite) bool {
			match, err := r.URLRegx().FindStringMatch(url)
			if err != nil || match == nil {
				return false
			}

			rr = r
			sub = matchGroups(match)
			return true
		})
		return
	}

	found = h.rules.SearchInResponse(func(r C.Rewrite) bool {
		matched, err := r.URLRegx().MatchString(url)
		if err != nil || !matched {
			return false
		}
		rr = r
		return true
	})
	return
}

func rewriteHeader(header http.Header, rule C.Rewrite) string {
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
	decoded := wire
	if encoding == "gzip" {
		gz, err := gzip.NewReader(bytes.NewReader(wire))
		if err != nil {
			return nil, false, nil
		}
		decoded, err = readRewriteBody(gz)
		_ = gz.Close()
		if err != nil || len(decoded) > maxRewriteBodySize {
			return nil, false, nil
		}
	}

	return decoded, true, nil
}

func rewriteBody(body *io.ReadCloser, length int64, encoding string, rule C.Rewrite, capture *ruleCapture) (size int64, outcome string, err error) {
	decoded, ok, err := snapshotRewriteBody(body, length, encoding)
	if err != nil {
		return 0, outcomeFailed, err
	}
	if !ok {
		return 0, outcomeSkipped, nil
	}

	text := string(decoded)
	modified := rule.ReplaceSubPayload(text)
	if capture != nil {
		capture.body(decoded, []byte(modified))
	}
	if modified == text {
		return 0, outcomeUnchanged, nil
	}
	*body = io.NopCloser(strings.NewReader(modified))
	return int64(len(modified)), outcomeApplied, nil
}

func contentEncoding(header http.Header) string {
	return strings.ToLower(strings.TrimSpace(strings.Join(header.Values("Content-Encoding"), ",")))
}

func rewriteRequestBody(request *http.Request, rule C.Rewrite, capture *ruleCapture) (string, error) {
	if !CanRewriteBody(request.ContentLength, request.Header.Get("Content-Type")) {
		return outcomeSkipped, nil
	}
	if encoding := contentEncoding(request.Header); encoding != "" && encoding != "identity" {
		return outcomeSkipped, nil
	}

	size, outcome, err := rewriteBody(&request.Body, request.ContentLength, "", rule, capture)
	if outcome != outcomeApplied {
		return outcome, err
	}
	if size == 0 {
		request.Body = http.NoBody
	}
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
	if encoding != "" && encoding != "identity" && encoding != "gzip" {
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
