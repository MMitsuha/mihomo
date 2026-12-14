package rewrite

import (
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/metacubex/http"
)

// Validate both the template and the expanded URL. Captures may supply a path
// or query, never an authority, credentials, or a protocol.
func transparentTarget(text string) (*url.URL, error) {
	invalid := errors.New("new: expected an absolute HTTP(S) URL with a fixed upstream host")
	if len(text) > 16<<10 || strings.ContainsAny(text, " #\\") {
		return nil, invalid
	}
	u, err := url.ParseRequestURI(text)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.Host == "" || strings.HasSuffix(u.Host, ":") {
		return nil, invalid
	}
	host := strings.ToLower(u.Hostname())
	if ValidateScriptNetworkHosts([]string{host}) != nil || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || host == "mitm.clash" || host == "mitm.mihomo" {
		return nil, invalid
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() {
			return nil, invalid
		}
	} else if !strings.Contains(host, ".") {
		return nil, invalid
	}
	if u.Port() != "" {
		if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 {
			return nil, invalid
		}
	}
	return u, nil
}

func transparentRewrite(req *http.Request, text string) string {
	target, err := transparentTarget(text)
	if err != nil || (req.URL.Scheme == "https" && target.Scheme != "https") ||
		req.Method == http.MethodConnect || req.Header.Get("Upgrade") != "" {
		return outcomeSkipped
	}
	if target.String() == req.URL.String() {
		return outcomeUnchanged
	}
	if !strings.EqualFold(req.URL.Host, target.Host) || req.URL.Scheme != target.Scheme {
		// Cross-origin routing must not relay credentials, opaque app headers,
		// or upload data. Keep only representation negotiation headers.
		if (req.Method != http.MethodGet && req.Method != http.MethodHead) ||
			req.ContentLength != 0 || len(req.TransferEncoding) > 0 || len(req.Trailer) > 0 {
			return outcomeSkipped
		}
		h := make(http.Header)
		for _, key := range []string{"Accept", "Accept-Encoding", "Accept-Language", "Range", "User-Agent"} {
			if lines := req.Header.Values(key); len(lines) > 0 {
				h[key] = lines
			}
		}
		req.Header = h
	}
	req.URL, req.Host = target, target.Host
	req.Header.Del("Host")
	return outcomeApplied
}
