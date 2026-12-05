package rewrite

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"github.com/metacubex/mihomo/component/dialer"
)

var hostLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// ValidateScriptNetworkHosts accepts exact DNS names and IP addresses. Ports
// belong on request URLs. A subdomain needs its own entry.
func ValidateScriptNetworkHosts(hosts []string) error {
	for _, host := range hosts {
		if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
			continue
		}
		if len(host) > 253 {
			return errors.New("invalid network hostname")
		}
		for _, label := range strings.Split(host, ".") {
			if !hostLabel.MatchString(label) {
				return errors.New("expected an exact hostname or IP address")
			}
		}
	}
	return nil
}

type scriptNetwork struct {
	ctx      context.Context
	hosts    []string
	requests int
}

func (n *scriptNetwork) permits(u *url.URL) bool {
	if u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	for _, host := range n.hosts {
		if strings.EqualFold(host, u.Hostname()) {
			return true
		}
	}
	return false
}

const scriptNetworkBodyLimit = 1 << 20

var errScriptHTTP = errors.New("script HTTP request failed")

// Use the physical outbound dialer, which honors the core socket settings.
// Never send a script's own request back through the MITM rule that started it.
var scriptTransport = &http.Transport{
	DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, address)
	},
	DisableKeepAlives:      true,
	MaxResponseHeaderBytes: 64 << 10,
}

func (n *scriptNetwork) send(options string) (string, error) {
	n.requests++
	if n.requests > 8 || len(options) > 2*scriptNetworkBodyLimit {
		return "", errScriptHTTP
	}
	var in struct {
		URL     string              `json:"url"`
		Method  string              `json:"method"`
		Headers map[string][]string `json:"headers"`
		Body    string              `json:"body"`
	}
	if err := json.Unmarshal([]byte(options), &in); err != nil || len(in.Body) > scriptNetworkBodyLimit {
		return "", errScriptHTTP
	}
	if in.Method == "" {
		in.Method = http.MethodGet
	}
	if !scriptMethod(in.Method) {
		return "", errScriptHTTP
	}
	req, err := http.NewRequestWithContext(n.ctx, in.Method, in.URL, strings.NewReader(in.Body))
	if err != nil || !n.permits(req.URL) {
		return "", errScriptHTTP
	}
	headers, ok := scriptHeaders(in.Headers, true)
	if !ok {
		return "", errScriptHTTP
	}
	for _, name := range scriptTransportHeaders {
		if _, present := headers[name]; present {
			return "", errScriptHTTP
		}
	}
	req.Header = http.Header(headers)
	client := http.Client{Transport: scriptTransport, CheckRedirect: func(next *http.Request, via []*http.Request) error {
		if len(via) >= 5 || !n.permits(next.URL) {
			return errScriptHTTP
		}
		prev := via[len(via)-1]
		if prev.URL.Scheme == "https" && next.URL.Scheme != "https" {
			return errScriptHTTP
		}
		if !strings.EqualFold(req.URL.Host, next.URL.Host) || req.URL.Scheme != next.URL.Scheme {
			if next.Body != nil {
				return errScriptHTTP
			}
			next.Header = make(http.Header)
		}
		return nil
	}}
	res, err := client.Do(req)
	if err != nil {
		return "", errScriptHTTP
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, scriptNetworkBodyLimit+1))
	if err != nil || len(data) > scriptNetworkBodyLimit {
		return "", errScriptHTTP
	}
	out, err := json.Marshal(struct {
		Status  int         `json:"status"`
		Headers http.Header `json:"headers"`
		Body    string      `json:"body"`
	}{res.StatusCode, res.Header, string(data)})
	return string(out), err
}
