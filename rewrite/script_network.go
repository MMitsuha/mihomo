package rewrite

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/proxydialer"
	C "github.com/metacubex/mihomo/constant"
	"golang.org/x/net/publicsuffix"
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
	moduleID string
	hosts    []string
	requests atomic.Int32
	jar      *cookiejar.Jar
	cookies  atomic.Int32
}

var scriptProxy struct {
	sync.RWMutex
	resolve func(moduleID, policy string) C.Proxy
}

// SetScriptProxy installs a grant-aware lookup for the active module catalog.
// A nil lookup or missing policy must never fall back to a direct connection.
func SetScriptProxy(resolve func(moduleID, policy string) C.Proxy) {
	scriptProxy.Lock()
	defer scriptProxy.Unlock()
	scriptProxy.resolve = resolve
}

func (n *scriptNetwork) policyTransport(policy string) *http.Transport {
	transport := scriptTransport.Clone()
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		scriptProxy.RLock()
		resolve := scriptProxy.resolve
		scriptProxy.RUnlock()
		if n.moduleID == "" || resolve == nil || n.ctx.Err() != nil {
			return nil, errScriptHTTP
		}
		proxy := resolve(n.moduleID, policy)
		if proxy == nil {
			return nil, errScriptHTTP
		}
		// net/http may detach a dial from request cancellation. Keep both
		// the VM deadline and transport cancellation on the selected outbound.
		dialCtx, cancel := context.WithCancel(n.ctx)
		defer cancel()
		stop := context.AfterFunc(ctx, cancel)
		defer stop()
		return proxydialer.New(proxy, false).DialContext(dialCtx, network, address)
	}
	return transport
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

// The JS adapter carries non-HTTP request options in one private field.
// Never send it to a server, including when following a redirect.
const scriptOptionsHeader = "X-Proxycat-Script-Options"

type scriptFetchOptions struct {
	Policy   string `json:"policy"`
	Redirect string `json:"redirect"`
	Cookies  bool   `json:"cookies"`
}

func (n *scriptNetwork) allow(req *http.Request) error {
	if n.ctx.Err() != nil || !n.permits(req.URL) || !scriptMethod(req.Method) ||
		req.ContentLength < 0 || req.ContentLength > scriptNetworkBodyLimit {
		return errScriptHTTP
	}
	if req.Response == nil && n.requests.Add(1) > 8 {
		return errScriptHTTP
	}
	if _, ok := scriptHeaders(req.Header, true); !ok {
		return errScriptHTTP
	}
	for _, name := range scriptTransportHeaders {
		if _, present := req.Header[name]; present {
			return errScriptHTTP
		}
	}
	return nil
}

func scriptCheckRedirect(next *http.Request, via []*http.Request) error {
	first := via[0]
	var options scriptFetchOptions
	if err := json.Unmarshal([]byte(first.Header.Get(scriptOptionsHeader)), &options); err != nil {
		return errScriptHTTP
	}
	switch options.Redirect {
	case "manual":
		return http.ErrUseLastResponse
	case "follow":
	default:
		return errScriptHTTP
	}
	prev := via[len(via)-1]
	if len(via) >= 5 || (prev.URL.Scheme == "https" && next.URL.Scheme != "https") {
		return errScriptHTTP
	}
	if !strings.EqualFold(first.URL.Host, next.URL.Host) || first.URL.Scheme != next.URL.Scheme {
		if next.Body != nil {
			return errScriptHTTP
		}
		next.Header = make(http.Header)
		next.Header.Set(scriptOptionsHeader, first.Header.Get(scriptOptionsHeader))
	}
	return nil
}

// RoundTrip is shared by fetch, proxycat.http, $task.fetch and $httpClient.
// The stdlib loop cancels the request on abort or VM shutdown.
func (n *scriptNetwork) RoundTrip(req *http.Request) (*http.Response, error) {
	var options scriptFetchOptions
	if err := json.Unmarshal([]byte(req.Header.Get(scriptOptionsHeader)), &options); err != nil ||
		len(options.Policy) > 1024 || (options.Policy != "" && strings.TrimSpace(options.Policy) == "") {
		return nil, errScriptHTTP
	}
	// AbortSignal and completion of the whole script both cancel this leg.
	ctx, cancel := context.WithCancel(req.Context())
	defer cancel()
	stop := context.AfterFunc(n.ctx, cancel)
	defer stop()
	wire := req.Clone(ctx)
	wire.Header.Del(scriptOptionsHeader)
	if options.Cookies && wire.Header.Get("Cookie") == "" {
		for _, cookie := range n.jar.Cookies(wire.URL) {
			wire.AddCookie(cookie)
		}
	}
	transport := scriptTransport
	if options.Policy != "" {
		transport = n.policyTransport(options.Policy)
	}
	res, err := transport.RoundTrip(wire)
	if err != nil {
		return nil, errScriptHTTP
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, scriptNetworkBodyLimit+1))
	if err != nil || len(data) > scriptNetworkBodyLimit {
		return nil, errScriptHTTP
	}
	if options.Cookies {
		for _, c := range res.Cookies() {
			if len(c.Raw) > 4096 || n.cookies.Add(1) > 64 {
				continue
			}
			if wire.URL.Scheme == "https" {
				c.Secure = true
			} else if c.Secure {
				continue
			}
			n.jar.SetCookies(wire.URL, []*http.Cookie{c})
		}
	}
	// Reject over-limit bodies rather than allowing fetch to truncate them.
	res.Body = io.NopCloser(bytes.NewReader(data))
	res.Request = req
	return res, nil
}

func (n *scriptNetwork) client() (*http.Client, error) {
	var err error
	n.jar, err = cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	if err != nil {
		return nil, err
	}
	return &http.Client{Transport: n, CheckRedirect: scriptCheckRedirect}, nil
}
