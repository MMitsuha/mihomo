package rewrite

import (
	"bufio"
	"bytes"
	"io"
	"net/textproto"
	"strconv"
	"strings"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/mitm"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/http"
)

var _ mitm.Handler = (*Handler)(nil)

type Handler struct {
	rules C.RewriteRule
}

func NewHandler(rules C.RewriteRule) *Handler {
	return &Handler{rules: rules}
}

func (h *Handler) HandleRequest(session *mitm.Session) (*http.Request, *http.Response) {
	request := session.Request()
	rule, sub, found := h.matchRewriteRule(request.URL.String(), true)
	if !found {
		return nil, nil
	}

	log.Infoln("[MITM] %s <- request %s", rule.RuleType().String(), request.URL.String())

	var response *http.Response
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
		response.Header.Set("Content-Length", strconv.FormatInt(response.ContentLength, 10))
	case C.MitmRejectDict:
		response = session.NewResponse(http.StatusOK, EmptyDict.Body())
		response.Header.Set("Content-Type", "application/json; charset=utf-8")
		response.ContentLength = EmptyDict.ContentLength()
		response.Header.Set("Content-Length", strconv.FormatInt(response.ContentLength, 10))
	case C.MitmRejectArray:
		response = session.NewResponse(http.StatusOK, EmptyArray.Body())
		response.Header.Set("Content-Type", "application/json; charset=utf-8")
		response.ContentLength = EmptyArray.ContentLength()
		response.Header.Set("Content-Length", strconv.FormatInt(response.ContentLength, 10))
	case C.Mitm302:
		response = session.NewResponse(http.StatusFound, nil)
		response.Header.Set("Location", rule.ReplaceURLPayload(sub))
	case C.Mitm307:
		response = session.NewResponse(http.StatusTemporaryRedirect, nil)
		response.Header.Set("Location", rule.ReplaceURLPayload(sub))
	case C.MitmRequestHeader:
		if rewriteHeader(request.Header, rule) {
			return request, nil
		}
		return nil, nil
	case C.MitmRequestBody:
		changed, err := rewriteRequestBody(request, rule)
		if err != nil {
			response = session.NewResponse(http.StatusBadRequest, nil)
			break
		}
		if changed {
			return request, nil
		}
		return nil, nil
	default:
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
	if !found || rule.RuleRegx() == nil {
		return nil
	}

	log.Infoln("[MITM] %s <- response %s", rule.RuleType().String(), request.URL.String())

	switch rule.RuleType() {
	case C.MitmResponseHeader:
		if rewriteHeader(response.Header, rule) {
			if response.ContentLength >= 0 {
				response.Header.Set("Content-Length", strconv.FormatInt(response.ContentLength, 10))
			} else {
				response.Header.Del("Content-Length")
			}
			return response
		}
	case C.MitmResponseBody:
		changed, err := rewriteResponseBody(response, rule)
		if err != nil {
			return session.NewErrorResponse(err)
		}
		if changed {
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

func rewriteHeader(header http.Header, rule C.Rewrite) bool {
	if len(header) == 0 {
		return false
	}

	var rawHeader strings.Builder
	if err := header.Write(&rawHeader); err != nil {
		return false
	}

	newRawHeader := rule.ReplaceSubPayload(rawHeader.String())
	if newRawHeader == rawHeader.String() {
		return false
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
		return false
	}
	for key := range header {
		header.Del(key)
	}
	for key, value := range http.Header(newHeader) {
		header[key] = value
	}
	return true
}

// Keep a replayable wire body until the replacement has succeeded. Unknown
// lengths can cross the buffer limit, in which case the rest stays streaming.
func bufferRewriteBody(body *io.ReadCloser, length int64) ([]byte, error) {
	original := *body
	data, err := io.ReadAll(io.LimitReader(original, maxRewriteBodySize+1))
	if err == nil && len(data) > maxRewriteBodySize {
		*body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(data), original), original}
		return nil, nil
	}
	_ = original.Close()
	if err != nil {
		return nil, err
	}
	if length >= 0 && int64(len(data)) != length {
		return nil, io.ErrUnexpectedEOF
	}
	*body = io.NopCloser(bytes.NewReader(data))
	return data, nil
}

func contentEncoding(header http.Header) string {
	return strings.ToLower(strings.TrimSpace(strings.Join(header.Values("Content-Encoding"), ",")))
}

func rewriteRequestBody(request *http.Request, rule C.Rewrite) (bool, error) {
	if !CanRewriteBody(request.ContentLength, request.Header.Get("Content-Type")) {
		return false, nil
	}
	if encoding := contentEncoding(request.Header); encoding != "" && encoding != "identity" {
		return false, nil
	}

	buf, err := bufferRewriteBody(&request.Body, request.ContentLength)
	if err != nil || buf == nil {
		return false, err
	}
	newBody := rule.ReplaceSubPayload(string(buf))
	if newBody == string(buf) {
		return false, nil
	}
	request.Body = io.NopCloser(strings.NewReader(newBody))
	if len(newBody) == 0 {
		request.Body = http.NoBody
	}
	request.ContentLength = int64(len(newBody))
	request.Header.Set("Content-Length", strconv.FormatInt(request.ContentLength, 10))
	return true, nil
}

func rewriteResponseBody(response *http.Response, rule C.Rewrite) (bool, error) {
	if !CanRewriteResponseBody(response.ContentLength, response.Header.Get("Content-Type")) || response.Body == nil || response.Body == http.NoBody {
		return false, nil
	}
	if response.StatusCode == http.StatusPartialContent || (response.StatusCode >= 100 && response.StatusCode < 200) ||
		(response.Request != nil && response.Request.Method == http.MethodHead) {
		return false, nil
	}

	encoding := contentEncoding(response.Header)
	if encoding != "" && encoding != "identity" && encoding != "gzip" {
		return false, nil
	}
	body, err := bufferRewriteBody(&response.Body, response.ContentLength)
	if err != nil || body == nil {
		return false, err
	}
	if encoding == "gzip" {
		wire := body
		body, err = mitm.ReadDecompressedBodyLimit(response, maxRewriteBodySize+1)
		response.Body = io.NopCloser(bytes.NewReader(wire))
		if err != nil || len(body) > maxRewriteBodySize {
			return false, nil
		}
	}
	modifiedBody := rule.ReplaceSubPayload(string(body))
	if modifiedBody == string(body) {
		return false, nil
	}
	response.Body = io.NopCloser(strings.NewReader(modifiedBody))
	response.Header.Del("Content-Encoding")
	response.ContentLength = int64(len(modifiedBody))
	response.Header.Set("Content-Length", strconv.FormatInt(response.ContentLength, 10))
	if len(response.Trailer) == 0 {
		response.TransferEncoding = nil
	}
	return true, nil
}
