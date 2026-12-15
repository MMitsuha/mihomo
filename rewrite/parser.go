package rewrite

import (
	"fmt"
	"strings"
	"time"

	regexp "github.com/dlclark/regexp2"

	C "github.com/metacubex/mihomo/constant"
)

// CompileRulePattern compiles an explicit URL or replacement match pattern.
func CompileRulePattern(pattern string) (*regexp.Regexp, error) {
	re, err := regexp.Compile(pattern, regexp.None)
	if err == nil {
		re.MatchTimeout = 250 * time.Millisecond
	}
	return re, err
}

func responseAction(action C.RewriteType) bool {
	switch action {
	case C.MitmResponseHeader, C.MitmResponseBody, C.MitmResponseJSON, C.MitmResponseJS, C.MitmResponseJSBinary:
		return true
	}
	return false
}

// ParseRewriteRules keeps the profile order within each request and response list.
func ParseRewriteRules(lines []RawMitmRule) (*RewriteRules, error) {
	return make(ScriptCache).ParseRewriteRules(lines)
}

func (cache ScriptCache) ParseRewriteRules(lines []RawMitmRule) (*RewriteRules, error) {
	rules := &RewriteRules{}
	for idx, line := range lines {
		if line.Enabled != nil && !*line.Enabled {
			continue
		}
		rule, err := cache.parseRewrite(line)
		if err != nil {
			return nil, fmt.Errorf("mitm.rules[%d].%w", idx, err)
		}
		if responseAction(rule.RuleType()) {
			rules.response = append(rules.response, rule)
		} else {
			rules.request = append(rules.request, rule)
		}
	}
	return rules, nil
}

func ParseRewrite(line RawMitmRule) (C.Rewrite, error) {
	return ScriptCache(nil).parseRewrite(line)
}

func (cache ScriptCache) parseRewrite(line RawMitmRule) (C.Rewrite, error) {
	if line.Action == C.MitmUnspecified {
		return nil, fmt.Errorf("action: required")
	}
	urlRegx, err := CompileRulePattern(strings.TrimSpace(line.Url))
	if err != nil {
		return nil, fmt.Errorf("url: %w", err)
	}

	rule := NewRewriteRule(urlRegx, line.Action, nil, "")
	if line.URLTemplate {
		if !templateReference.MatchString(line.New) {
			return nil, fmt.Errorf("url-template: missing reference")
		}
		switch line.Action {
		case C.Mitm302, C.Mitm307, C.MitmTransparent:
			if _, err := transparentTarget(line.New); err != nil {
				return nil, err
			}
		case C.MitmRequestHeader, C.MitmResponseHeader:
			if !line.Continue || (line.Operation != "set" && line.Operation != "add") {
				return nil, fmt.Errorf("url-template: expected a chained header set or add")
			}
		default:
			return nil, fmt.Errorf("url-template: invalid action")
		}
		rule.urlTemplate = true
	}
	if len(line.ThenReplace) > 0 {
		if len(line.ThenReplace) > 15 || line.Old == nil || (line.Action != C.MitmRequestBody && line.Action != C.MitmResponseBody) {
			return nil, fmt.Errorf("then-replace: expected at most 15 additional body replacements")
		}
		for _, pair := range line.ThenReplace {
			if pair.Old == "" {
				return nil, fmt.Errorf("then-replace.old: required")
			}
			pattern, err := CompileRulePattern(pair.Old)
			if err != nil {
				return nil, fmt.Errorf("then-replace.old: %w", err)
			}
			rule.thenReplace = append(rule.thenReplace, &RewriteRule{ruleRegx: pattern, rulePayload: pair.New})
		}
	}
	rule.conditions, err = parseConditions(line)
	if err != nil {
		return nil, err
	}
	if line.Header != "" || line.Operation != "" || line.Continue {
		if line.Action != C.MitmRequestHeader && line.Action != C.MitmResponseHeader {
			return nil, fmt.Errorf("header, operation and continue require a header action")
		}
		rule.keepMatching = line.Continue
		if line.Header != "" || line.Operation != "" {
			if err := rule.parseField(line); err != nil {
				return nil, err
			}
			return rule, nil
		}
	}

	switch line.Action {
	case C.MitmLocalResponse:
		rule.rulePayload = line.New
		return parseLocalRule(rule, line)
	case C.MitmRequestJSON, C.MitmResponseJSON:
		rule.rulePayload = line.New
		return parseJSONRule(rule)
	case C.MitmTransparent:
		if _, err := transparentTarget(line.New); err != nil {
			return nil, err
		}
		rule.rulePayload = line.New
	case C.MitmRequestJS, C.MitmRequestJSBinary, C.MitmResponseJS, C.MitmResponseJSBinary:
		if err := ValidateScriptNetworkHosts(line.NetworkHosts); err != nil {
			return nil, fmt.Errorf("network-hosts: %w", err)
		}
		program, err := compileBoundScript(line.Script, "rewrite", line.ModuleID, cache)
		if err != nil {
			return nil, fmt.Errorf("script: %w", err)
		}
		program.binary = line.Action == C.MitmResponseJSBinary || line.Action == C.MitmRequestJSBinary
		if err := program.setArgument(line.ScriptArgument); err != nil {
			return nil, err
		}
		program.networkHosts = append([]string(nil), line.NetworkHosts...)
		return &scriptRule{RewriteRule: rule, program: program}, nil
	case C.Mitm302, C.Mitm307:
		rule.rulePayload = line.New
	case C.MitmRequestHeader, C.MitmResponseHeader, C.MitmRequestBody, C.MitmResponseBody:
		if line.Old != nil {
			rule.ruleRegx, err = CompileRulePattern(*line.Old)
			if err != nil {
				return nil, fmt.Errorf("old: %w", err)
			}
		} else if line.Action == C.MitmRequestBody || line.Action == C.MitmResponseBody {
			rule.ruleRegx = regexp.MustCompile(`\A.*\z`, regexp.Singleline)
		} else {
			rule.ruleRegx = regexp.MustCompile(`[^\r\n]+`, regexp.None)
		}
		rule.rulePayload = line.New
	}

	return rule, nil
}
