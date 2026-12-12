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

type RawMitmRule struct {
	NetworkHosts []string      `yaml:"network-hosts,omitempty" json:"network-hosts,omitempty"`
	Author       string        `yaml:"author,omitempty" json:"author,omitempty"`
	Enabled      *bool         `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Description  string        `yaml:"description,omitempty" json:"description,omitempty"`
	Script       string        `yaml:"script,omitempty" json:"script,omitempty"`
	Url          string        `yaml:"url" json:"url"`
	Action       C.RewriteType `yaml:"action,omitempty" json:"action,omitempty"`
	Old          *string       `yaml:"old" json:"old"`
	New          string        `yaml:"new" json:"new"`
}

type scriptRule struct {
	*RewriteRule
	program *scriptProgram
}

type RewriteRule struct {
	id          string
	urlRegx     *regexp.Regexp
	ruleType    C.RewriteType
	ruleRegx    *regexp.Regexp
	rulePayload string
}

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
	return groupReference.ReplaceAllStringFunc(r.rulePayload, func(ref string) string {
		i, err := strconv.Atoi(ref[1:])
		if err != nil || i >= len(matchSub) {
			return ref
		}
		return matchSub[i]
	})
}

func (r *RewriteRule) ReplaceSubPayload(oldData string) string {
	if r.ruleRegx == nil {
		return oldData
	}

	result, err := r.ruleRegx.ReplaceFunc(oldData, func(match regexp.Match) string {
		if !strings.Contains(r.rulePayload, "$") {
			return r.rulePayload
		}
		return r.ReplaceURLPayload(matchGroups(&match))
	}, -1, -1)
	if err != nil {
		return oldData
	}
	return result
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
