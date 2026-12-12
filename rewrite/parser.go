package rewrite

import (
	"fmt"
	"strings"

	regexp "github.com/dlclark/regexp2"

	C "github.com/metacubex/mihomo/constant"
)

// CompileRulePattern compiles an explicit URL or replacement match pattern.
func CompileRulePattern(pattern string) (*regexp.Regexp, error) {
	return regexp.Compile(pattern, regexp.None)
}

// ParseRewriteRules keeps the profile order within each request and response list.
func ParseRewriteRules(lines []RawMitmRule) (*RewriteRules, error) {
	rules := &RewriteRules{}
	for idx, line := range lines {
		if line.Enabled != nil && !*line.Enabled {
			continue
		}
		rule, err := ParseRewrite(line)
		if err != nil {
			return nil, fmt.Errorf("mitm.rules[%d].%w", idx, err)
		}
		switch rule.RuleType() {
		case C.MitmResponseHeader, C.MitmResponseBody, C.MitmResponseJS, C.MitmResponseJSBinary:
			rules.response = append(rules.response, rule)
		default:
			rules.request = append(rules.request, rule)
		}
	}
	return rules, nil
}

func ParseRewrite(line RawMitmRule) (C.Rewrite, error) {
	if line.Action == C.MitmUnspecified {
		return nil, fmt.Errorf("action: required")
	}
	urlRegx, err := CompileRulePattern(strings.TrimSpace(line.Url))
	if err != nil {
		return nil, fmt.Errorf("url: %w", err)
	}

	var (
		ruleRegx    *regexp.Regexp
		rulePayload string
	)

	switch line.Action {
	case C.MitmRequestJS, C.MitmRequestJSBinary, C.MitmResponseJS, C.MitmResponseJSBinary:
		if err := ValidateScriptNetworkHosts(line.NetworkHosts); err != nil {
			return nil, fmt.Errorf("network-hosts: %w", err)
		}
		program, err := compileScript(line.Script)
		if err != nil {
			return nil, fmt.Errorf("script: %w", err)
		}
		program.binary = line.Action == C.MitmResponseJSBinary || line.Action == C.MitmRequestJSBinary
		program.networkHosts = append([]string(nil), line.NetworkHosts...)
		return &scriptRule{RewriteRule: NewRewriteRule(urlRegx, line.Action, nil, ""), program: program}, nil
	case C.Mitm302, C.Mitm307:
		rulePayload = line.New
	case C.MitmRequestHeader, C.MitmResponseHeader, C.MitmRequestBody, C.MitmResponseBody:
		if line.Old != nil {
			ruleRegx, err = CompileRulePattern(*line.Old)
			if err != nil {
				return nil, fmt.Errorf("old: %w", err)
			}
		} else if line.Action == C.MitmRequestBody || line.Action == C.MitmResponseBody {
			ruleRegx = regexp.MustCompile(`\A.*\z`, regexp.Singleline)
		} else {
			ruleRegx = regexp.MustCompile(`[^\r\n]+`, regexp.None)
		}
		rulePayload = line.New
	}

	return NewRewriteRule(urlRegx, line.Action, ruleRegx, rulePayload), nil
}
