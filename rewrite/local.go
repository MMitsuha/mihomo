package rewrite

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"

	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/listener/mitm"
)

type localRule struct {
	*RewriteRule
	status int
	header http.Header
	body   []byte
}

func parseLocalRule(rule *RewriteRule, line RawMitmRule) (*localRule, error) {
	if line.Status == 0 {
		line.Status = http.StatusOK
	}
	headers := make(http.Header, len(line.Headers))
	for name, value := range line.Headers {
		headers[name] = []string{value}
	}
	var body []byte
	if line.BodyBase64 != "" {
		if line.New != "" {
			return nil, errors.New("use either new or body-base64 for a local response")
		}
		if len(line.BodyBase64) > base64.StdEncoding.EncodedLen(maxRewriteBodySize) {
			return nil, errors.New("body-base64 exceeds the rewrite body limit")
		}
		data, err := base64.StdEncoding.DecodeString(line.BodyBase64)
		if err != nil {
			return nil, errors.New("invalid body-base64")
		}
		body = data
	} else {
		body = []byte(line.New)
	}
	local := &localRule{rule, line.Status, headers, body}
	if _, err := localReply(nil, local.status, local.header, local.body); err != nil {
		return nil, err
	}
	return local, nil
}

func localReply(req *http.Request, status int, header http.Header, body []byte) (*http.Response, error) {
	if status < 200 || status > 599 {
		return nil, errors.New("status: expected a final status from 200 to 599")
	}
	if len(body) > maxRewriteBodySize {
		return nil, errors.New("local response exceeds the rewrite body limit")
	}
	if len(body) > 0 && (status == http.StatusNoContent || status == http.StatusResetContent || status == http.StatusNotModified) {
		return nil, fmt.Errorf("status %d cannot have a response body", status)
	}
	h, ok := scriptHeaders(header, true)
	if !ok {
		return nil, errors.New("invalid local response headers")
	}
	for _, key := range scriptTransportHeaders {
		if _, present := h[key]; present {
			return nil, fmt.Errorf("headers: %s is managed by the transport", key)
		}
	}
	if len(body) > 0 && h.Get("Content-Type") == "" {
		h.Set("Content-Type", http.DetectContentType(body))
	}
	if status != http.StatusNoContent && status != http.StatusNotModified {
		h.Set("Content-Length", strconv.Itoa(len(body)))
	}
	response := mitm.NewResponse(status, bytes.NewReader(body), req)
	response.Header = h
	response.Close = true
	return response, nil
}
