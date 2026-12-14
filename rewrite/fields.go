package rewrite

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/dlclark/regexp2"
	"github.com/metacubex/http"
	"golang.org/x/net/http/httpguts"
)

type ruleConditions struct {
	alternatives      [][]matchTerm
	method            string
	status            int
	request, response map[string]*regexp2.Regexp
}

func parseConditions(raw RawMitmRule) (*ruleConditions, error) {
	if raw.Method == "" && raw.ResponseStatus == 0 && len(raw.RequestHeaders)+len(raw.ResponseHeaders) == 0 && raw.WhenAny == nil {
		return nil, nil
	}
	if (raw.ResponseStatus != 0 || len(raw.ResponseHeaders) != 0) && !responseAction(raw.Action) {
		return nil, fmt.Errorf("response conditions require a response action")
	}
	if raw.ResponseStatus != 0 && (raw.ResponseStatus < 100 || raw.ResponseStatus > 599) {
		return nil, fmt.Errorf("invalid response-status")
	}
	if raw.Method != "" && !httpguts.ValidHeaderFieldName(raw.Method) {
		return nil, fmt.Errorf("invalid HTTP method")
	}
	compile := func(input map[string]string) (map[string]*regexp2.Regexp, error) {
		fields := make(map[string]*regexp2.Regexp, len(input))
		for key, value := range input {
			name := http.CanonicalHeaderKey(key)
			if !httpguts.ValidHeaderFieldName(name) || fields[name] != nil {
				return nil, fmt.Errorf("invalid or duplicate header name")
			}
			re, err := CompileRulePattern(value)
			if err != nil {
				return nil, err
			}
			fields[name] = re
		}
		return fields, nil
	}
	request, err := compile(raw.RequestHeaders)
	if err != nil {
		return nil, fmt.Errorf("request-headers: %w", err)
	}
	response, err := compile(raw.ResponseHeaders)
	if err != nil {
		return nil, fmt.Errorf("response-headers: %w", err)
	}
	groups, err := compileAlternatives(raw)
	if err != nil {
		return nil, err
	}
	return &ruleConditions{method: raw.Method, status: raw.ResponseStatus, request: request, response: response, alternatives: groups}, nil
}

func (c *ruleConditions) matches(req *http.Request, res *http.Response) bool {
	if c == nil {
		return true
	}
	if c.method != "" && !strings.EqualFold(req.Method, c.method) {
		return false
	}
	if c.status != 0 && (res == nil || res.StatusCode != c.status) {
		return false
	}
	for key, pattern := range c.request {
		values := req.Header.Values(key)
		if key == "Host" {
			values = []string{req.Host}
		}
		if !matchesField(values, pattern) {
			return false
		}
	}
	for key, pattern := range c.response {
		if res == nil || !matchesField(res.Header.Values(key), pattern) {
			return false
		}
	}
	for _, group := range c.alternatives {
		ok := true
		for _, term := range group {
			if !term.matches(req, res) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return len(c.alternatives) == 0
}

// Alternatives preserve a third-party rule's boolean gate without duplicating
// modifying actions when more than one branch matches the same request.
type RawMatch struct {
	Field   string `yaml:"field" json:"field"`
	Header  string `yaml:"header,omitempty" json:"header,omitempty"`
	Pattern string `yaml:"pattern,omitempty" json:"pattern,omitempty"`
	Missing bool   `yaml:"missing,omitempty" json:"missing,omitempty"`
}

type matchTerm struct {
	field, header string
	pattern       *regexp2.Regexp
}

func compileAlternatives(raw RawMitmRule) ([][]matchTerm, error) {
	if raw.WhenAny == nil {
		return nil, nil
	}
	if len(raw.WhenAny) == 0 || len(raw.WhenAny) > 16 {
		return nil, fmt.Errorf("invalid when-any condition count")
	}
	var groups [][]matchTerm
	total := 0
	for _, group := range raw.WhenAny {
		total += len(group)
		if len(group) == 0 || total > 64 {
			return nil, fmt.Errorf("invalid when-any group")
		}
		var terms []matchTerm
		for _, term := range group {
			switch term.Field {
			case "request.header", "response.header":
				if !httpguts.ValidHeaderFieldName(term.Header) {
					return nil, fmt.Errorf("invalid condition header")
				}
			case "url", "request.method", "request-head", "response.status":
				if term.Missing || term.Header != "" {
					return nil, fmt.Errorf("invalid non-header condition")
				}
			default:
				return nil, fmt.Errorf("unknown condition field")
			}
			if strings.HasPrefix(term.Field, "response.") && !responseAction(raw.Action) {
				return nil, fmt.Errorf("response condition on request action")
			}
			match := matchTerm{field: term.Field, header: http.CanonicalHeaderKey(term.Header)}
			if term.Missing {
				if term.Pattern != "" {
					return nil, fmt.Errorf("unexpected pattern for missing field")
				}
			} else {
				if term.Pattern == "" || len(term.Pattern) > 4096 {
					return nil, fmt.Errorf("invalid condition pattern")
				}
				p, err := CompileRulePattern(term.Pattern)
				if err != nil {
					return nil, err
				}
				match.pattern = p
			}
			terms = append(terms, match)
		}
		groups = append(groups, terms)
	}
	return groups, nil
}

func (m matchTerm) matches(req *http.Request, res *http.Response) bool {
	var value string
	switch m.field {
	case "url":
		value = req.URL.String()
	case "request.method":
		value = req.Method
	case "response.status":
		if res == nil {
			return false
		}
		value = strconv.Itoa(res.StatusCode)
	case "request.header", "response.header":
		var values []string
		if m.field == "response.header" {
			if res == nil {
				return false
			}
			values = res.Header.Values(m.header)
		} else if m.header == "Host" {
			if req.Host != "" {
				values = []string{req.Host}
			}
		} else {
			values = req.Header.Values(m.header)
		}
		if m.pattern == nil {
			return len(values) == 0
		}
		return matchesField(values, m.pattern)
	case "request-head":
		var b strings.Builder
		b.WriteString(req.Method + " " + req.URL.RequestURI() + " HTTP/1.1\r\n")
		if req.Host != "" {
			b.WriteString("Host: " + req.Host + "\r\n")
		}
		if req.Header.Write(&b) != nil || b.Len() > http.DefaultMaxHeaderBytes {
			return false
		}
		value = b.String()
	}
	ok, err := m.pattern.MatchString(value)
	return ok && err == nil
}

func matchesField(values []string, pattern *regexp2.Regexp) bool {
	for _, value := range values {
		if matched, err := pattern.MatchString(value); err != nil {
			return false
		} else if matched {
			return true
		}
	}
	return false
}

func (r *RewriteRule) parseField(line RawMitmRule) error {
	r.headerName = http.CanonicalHeaderKey(line.Header)
	if !httpguts.ValidHeaderFieldName(r.headerName) || slices.Contains(scriptTransportHeaders[:], r.headerName) {
		return fmt.Errorf("header: invalid name or managed by the transport")
	}
	if !httpguts.ValidHeaderFieldValue(line.New) || len(line.New) > 16<<10 {
		return fmt.Errorf("new: invalid header value")
	}
	r.operation, r.rulePayload = line.Operation, line.New
	switch line.Operation {
	case "set", "add", "replace", "delete":
		if line.Old != nil {
			return fmt.Errorf("old: only supported for replace-regex")
		}
	case "replace-regex":
		if line.Old == nil || *line.Old == "" {
			return fmt.Errorf("old: required for replace-regex")
		}
		re, err := CompileRulePattern(*line.Old)
		if err != nil {
			return fmt.Errorf("old: %w", err)
		}
		r.ruleRegx = re
	default:
		return fmt.Errorf("unsupported header operation")
	}
	return nil
}

func (r *RewriteRule) editField(h http.Header) string {
	if h == nil {
		return outcomeSkipped
	}
	before := h.Values(r.headerName)
	var after []string
	switch r.operation {
	case "delete":
	case "set":
		after = []string{r.rulePayload}
	case "replace":
		if len(before) != 0 {
			after = []string{r.rulePayload}
		}
	case "add":
		after = append(slices.Clone(before), r.rulePayload)
	case "replace-regex":
		for _, value := range before {
			after = append(after, r.ReplaceSubPayload(value))
		}
	}
	if slices.Equal(before, after) {
		return outcomeUnchanged
	}
	size := 0
	for key, values := range h {
		if key != r.headerName {
			for _, v := range values {
				size += len(key) + len(v) + 4
			}
		}
	}
	for _, v := range after {
		size += len(r.headerName) + len(v) + 4
		if size > http.DefaultMaxHeaderBytes || !httpguts.ValidHeaderFieldValue(v) {
			return outcomeFailed
		}
	}
	if len(after) == 0 {
		h.Del(r.headerName)
	} else {
		h[r.headerName] = after
	}
	return outcomeApplied
}
