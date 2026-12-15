package rewrite

import (
	stdregexp "regexp"
	"strconv"
	"strings"

	regexp "github.com/dlclark/regexp2"
	"github.com/gofrs/uuid/v5"

	C "github.com/metacubex/mihomo/constant"
)

var groupReference = stdregexp.MustCompile(`\$[1-9][0-9]*`)
var templateReference = stdregexp.MustCompile(`\$\{[0-9]{1,2}\}`)

type RawReplacement struct {
	Old string `yaml:"old" json:"old"`
	New string `yaml:"new" json:"new"`
}

type RawMitmRule struct {
	URLTemplate     bool              `yaml:"url-template,omitempty" json:"url-template,omitempty"`
	ThenReplace     []RawReplacement  `yaml:"then-replace,omitempty" json:"then-replace,omitempty"`
	WhenAny         [][]RawMatch      `yaml:"when-any,omitempty" json:"when-any,omitempty"`
	ModuleID        string            `yaml:"-" json:"-"`
	BodyBase64      string            `yaml:"body-base64,omitempty" json:"body-base64,omitempty"`
	Header          string            `yaml:"header,omitempty" json:"header,omitempty"`
	Operation       string            `yaml:"operation,omitempty" json:"operation,omitempty"`
	Continue        bool              `yaml:"continue,omitempty" json:"continue,omitempty"`
	Method          string            `yaml:"method,omitempty" json:"method,omitempty"`
	ResponseStatus  int               `yaml:"response-status,omitempty" json:"response-status,omitempty"`
	RequestHeaders  map[string]string `yaml:"request-headers,omitempty" json:"request-headers,omitempty"`
	ResponseHeaders map[string]string `yaml:"response-headers,omitempty" json:"response-headers,omitempty"`
	Status          int               `yaml:"status,omitempty" json:"status,omitempty"`
	Headers         map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
	NetworkHosts    []string          `yaml:"network-hosts,omitempty" json:"network-hosts,omitempty"`
	Author          string            `yaml:"author,omitempty" json:"author,omitempty"`
	Enabled         *bool             `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Description     string            `yaml:"description,omitempty" json:"description,omitempty"`
	Script          string            `yaml:"script,omitempty" json:"script,omitempty"`
	ScriptArgument  *string           `yaml:"script-argument,omitempty" json:"script-argument,omitempty"`
	Url             string            `yaml:"url" json:"url"`
	Action          C.RewriteType     `yaml:"action,omitempty" json:"action,omitempty"`
	Old             *string           `yaml:"old" json:"old"`
	New             string            `yaml:"new" json:"new"`
}

type scriptRule struct {
	*RewriteRule
	program *scriptProgram
}

type RewriteRule struct {
	urlTemplate  bool
	thenReplace  []*RewriteRule
	id           string
	urlRegx      *regexp.Regexp
	ruleType     C.RewriteType
	ruleRegx     *regexp.Regexp
	rulePayload  string
	conditions   *ruleConditions
	headerName   string
	operation    string
	keepMatching bool
}

func (r *RewriteRule) base() *RewriteRule { return r }

func (r *RewriteRule) ID() string {
	return r.id
}

func (r *RewriteRule) URLRegx() *regexp.Regexp {
	return r.urlRegx
}

func (r *RewriteRule) RuleType() C.RewriteType {
	return r.ruleType
}

func (r *RewriteRule) RuleRegx() *regexp.Regexp {
	return r.ruleRegx
}

func (r *RewriteRule) RulePayload() string {
	return r.rulePayload
}

func (r *RewriteRule) ReplaceURLPayload(matchSub []string) string {
	if r.urlTemplate {
		value, _ := r.expandURLTemplate(matchSub)
		return value
	}
	return groupReference.ReplaceAllStringFunc(r.rulePayload, func(ref string) string {
		i, err := strconv.Atoi(ref[1:])
		if err != nil || i >= len(matchSub) {
			return ref
		}
		return matchSub[i]
	})
}

func (r *RewriteRule) expandURLTemplate(groups []string) (string, bool) {
	budget := 16 << 10
	result := templateReference.ReplaceAllStringFunc(r.rulePayload, func(ref string) string {
		i, _ := strconv.Atoi(ref[2 : len(ref)-1])
		if i >= len(groups) || budget < 0 {
			budget = -1
			return ""
		}
		budget -= len(groups[i])
		if budget < 0 {
			return ""
		}
		return groups[i]
	})
	if budget < 0 || len(result) > 16<<10 || strings.IndexFunc(result, func(c rune) bool { return c < 32 || c == 127 }) >= 0 {
		return "", false
	}
	if r.headerName == "" {
		before, err := transparentTarget(r.rulePayload)
		if err != nil {
			return "", false
		}
		after, err := transparentTarget(result)
		if err != nil || before.Host != after.Host || before.Scheme != after.Scheme {
			return "", false
		}
	}
	return result, true
}

func (r *RewriteRule) ReplaceSubPayload(oldData string) string {
	result, ok := r.replaceOnce(oldData)
	if !ok {
		return oldData
	}
	for _, pair := range r.thenReplace {
		result, ok = pair.replaceOnce(result)
		if !ok {
			return oldData
		}
	}
	return result
}

func (r *RewriteRule) replaceOnce(oldData string) (string, bool) {
	if r.ruleRegx == nil {
		return oldData, true
	}
	budget := maxRewriteBodySize
	result, err := r.ruleRegx.ReplaceFunc(oldData, func(match regexp.Match) string {
		if budget < 0 {
			return ""
		}
		value := r.rulePayload
		if strings.Contains(value, "$") {
			value = r.ReplaceURLPayload(matchGroups(&match))
		}
		budget -= len(value)
		if budget < 0 {
			return ""
		}
		return value
	}, -1, -1)
	if err != nil || budget < 0 || len(result) > maxRewriteBodySize {
		return oldData, false
	}
	return result, true
}

func matchGroups(match *regexp.Match) []string {
	groups := match.Groups()
	values := make([]string, len(groups))
	for i := range groups {
		values[i] = groups[i].String()
	}
	return values
}

func NewRewriteRule(urlRegx *regexp.Regexp, ruleType C.RewriteType, ruleRegx *regexp.Regexp, rulePayload string) *RewriteRule {
	id, _ := uuid.NewV4()
	return &RewriteRule{
		id:          id.String(),
		urlRegx:     urlRegx,
		ruleType:    ruleType,
		ruleRegx:    ruleRegx,
		rulePayload: rulePayload,
	}
}

var _ C.Rewrite = (*RewriteRule)(nil)
