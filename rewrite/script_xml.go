package rewrite

import (
	_ "embed"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"strings"
)

//go:embed script_xml.js
var scriptDOMSource string

//go:embed script_html_selectors.js
var scriptSelectorSource string

var scriptXMLBridge = "(" + scriptDOMSource + ")(" + scriptSelectorSource + ")"

// Retain qualified names so serializing an existing document does not discard
// prefixes. RawToken leaves element pairing to us. Never load DTDs or entities.
func parseScriptXML(source string) (string, error) {
	invalid := errors.New("invalid or unsupported XML document")
	if len(source) > 256<<10 {
		return "", invalid
	}
	qname := func(n xml.Name) string {
		if n.Space == "" {
			return n.Local
		}
		return n.Space + ":" + n.Local
	}
	decoder := xml.NewDecoder(strings.NewReader(source))
	var stack []xml.Name
	var events [][]string
	var root bool
	for len(events) < 8192 {
		tok, err := decoder.RawToken()
		if err == io.EOF && root && len(stack) == 0 {
			data, err := json.Marshal(events)
			return string(data), err
		}
		if err != nil {
			return "", invalid
		}
		switch item := tok.(type) {
		case xml.StartElement:
			if len(stack) >= 64 || (len(stack) == 0 && root) || len(item.Attr) > 256 {
				return "", invalid
			}
			root = true
			stack = append(stack, item.Name)
			entry := []string{"element", qname(item.Name)}
			for _, a := range item.Attr {
				entry = append(entry, qname(a.Name), a.Value)
			}
			events = append(events, entry)
		case xml.EndElement:
			if len(stack) == 0 || stack[len(stack)-1] != item.Name {
				return "", invalid
			}
			stack = stack[:len(stack)-1]
			events = append(events, []string{"end"})
		case xml.CharData:
			text := string(item)
			if len(stack) == 0 && strings.TrimSpace(text) != "" {
				return "", invalid
			}
			events = append(events, []string{"text", text})
		case xml.Comment:
			events = append(events, []string{"comment", string(item)})
		case xml.ProcInst:
			events = append(events, []string{"instruction", item.Target, string(item.Inst)})
		default:
			return "", invalid
		}
	}
	return "", invalid
}
