package rewrite

import (
	"encoding/json"
	"errors"
	"io"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// The tokenizer/tree builder is inert: it cannot run scripts or request
// subresources. A context element is required for table, select and raw-text
// fragments (innerHTML etc.), whose parsing differs from a full document.
func parseScriptHTML(source, context, namespace string) (string, error) {
	invalid := errors.New("invalid or oversized HTML document")
	if len(source) > 256<<10 || len(context) > 256 || !scriptHTMLWithinBudget(source, context) {
		return "", invalid
	}
	reader := strings.NewReader(source)
	var roots []*html.Node
	if context == "" {
		doc, err := html.ParseWithOptions(reader, html.ParseOptionEnableScripting(false))
		if err != nil {
			return "", invalid
		}
		for n := doc.FirstChild; n != nil; n = n.NextSibling {
			roots = append(roots, n)
		}
	} else {
		element := &html.Node{Type: html.ElementNode, Data: context, DataAtom: atom.Lookup([]byte(context)), Namespace: namespace}
		var err error
		roots, err = html.ParseFragmentWithOptions(reader, element, html.ParseOptionEnableScripting(false))
		if err != nil {
			return "", invalid
		}
	}
	events := make([][]string, 0)
	var emit func(*html.Node, int) error
	remaining := 512 << 10
	emit = func(n *html.Node, depth int) error {
		if depth > 64 || len(events) >= 8192 || len(n.Attr) > 256 {
			return invalid
		}
		remaining -= len(n.Data)
		switch n.Type {
		case html.ElementNode:
			entry := []string{"html", n.Data, n.Namespace}
			for _, attr := range n.Attr {
				key := attr.Key
				if attr.Namespace != "" {
					key = attr.Namespace + ":" + key
				}
				remaining -= len(key) + len(attr.Val)
				if remaining < 0 {
					return invalid
				}
				entry = append(entry, key, attr.Val)
			}
			events = append(events, entry)
			for child := n.FirstChild; child != nil; child = child.NextSibling {
				if err := emit(child, depth+1); err != nil {
					return err
				}
			}
			events = append(events, []string{"end"})
		case html.TextNode:
			events = append(events, []string{"text", n.Data})
		case html.CommentNode:
			events = append(events, []string{"comment", n.Data})
		case html.DoctypeNode:
			events = append(events, []string{"doctype", n.Data})
		}
		if remaining < 0 || len(events) > 8192 {
			return invalid
		}
		return nil
	}
	for _, root := range roots {
		if err := emit(root, 1); err != nil {
			return "", err
		}
	}
	data, err := json.Marshal(events)
	return string(data), err
}

// Bound the input tree before allocating it. The parser can also insert nodes
// (e.g. tbody) or duplicate formatting elements, hence the separate emit cap.
func scriptHTMLWithinBudget(source, context string) bool {
	z := html.NewTokenizerFragment(strings.NewReader(source), context)
	for i := 0; i <= 8192; i++ {
		switch z.Next() {
		case html.ErrorToken:
			return z.Err() == io.EOF
		case html.StartTagToken, html.SelfClosingTagToken:
			_, more := z.TagName()
			for j := 0; more; j++ {
				if j == 256 {
					return false
				}
				_, _, more = z.TagAttr()
			}
		}
	}
	return false
}
