package rewrite

import (
	_ "embed"
	"encoding/json"
	"errors"
	"strings"
)

//go:embed script_compat.js
var scriptCompatibilityBridge string

type scriptCompatibility struct {
	Argument string `json:"argument"`
	Family   string `json:"family"`
	Object   bool   `json:"object,omitempty"`
}

const compatibilityMarker = "// @proxycat-module "

// CompatScript stores imported code in the existing script field. Keep the
// parameter data outside the JS expression and the shared adapter out of each
// copy of the script. The regular source, heap, and permission limits apply.
func CompatScript(source, argument, family string, job bool) string {
	return compatScript(source, argument, family, job, false)
}

// CompatScriptObject preserves typed settings as data, outside of user source.
func CompatScriptObject(source, argument, family string, job bool) string {
	return compatScript(source, argument, family, job, true)
}

func compatScript(source, argument, family string, job, object bool) string {
	entry := "rewrite"
	if job {
		entry = "run"
	}
	options, _ := json.Marshal(scriptCompatibility{Argument: argument, Family: strings.ToLower(family), Object: object})
	return compatibilityMarker + string(options) + "\nfunction " + entry + "() {\n" + source + "\n}"
}

func readScriptCompatibility(source string) (*scriptCompatibility, error) {
	header, ok := strings.CutPrefix(source, compatibilityMarker)
	if !ok {
		return nil, nil
	}
	line, _, _ := strings.Cut(header, "\n")
	var options scriptCompatibility
	if json.Unmarshal([]byte(line), &options) != nil || options.Family == "" {
		return nil, errors.New("invalid module script metadata")
	}
	return &options, nil
}
