package mitm_test

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/mitm"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/rewrite"

	"github.com/metacubex/http"
	"github.com/metacubex/tls"
)

type tunnelFunc func(net.Conn, *C.Metadata)

func (f tunnelFunc) HandleTCPConn(conn net.Conn, metadata *C.Metadata) { f(conn, metadata) }
func (tunnelFunc) HandleUDPPacket(C.UDPPacket, *C.Metadata)            {}
func (tunnelFunc) NatTable() C.NatTable                                { return nil }

func TestHTTP1LogsConnectionAndUpstreamFailure(t *testing.T) {
	const host = "logging.example"
	tunnel := tunnelFunc(func(conn net.Conn, _ *C.Metadata) {
		defer conn.Close()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			t.Error(err)
			return
		}
		req.Body.Close()
		io.WriteString(conn, "private-malformed-response\r\n\r\n")
	})
	events := log.Subscribe()
	defer log.UnSubscribe(events)
	client, server := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	go mitm.HandleConn(server, &C.Metadata{Host: host, DstPort: 80}, tunnel, &mitm.Option{})
	if _, err := io.WriteString(client, "GET /private-path?token=private-query HTTP/1.1\r\nHost: "+host+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusBadGateway {
		t.Fatalf("upstream failure returned %d", res.StatusCode)
	}

	expected := map[string]log.LogLevel{
		"[MITM] serving HTTP/1.x host=" + host + " tls=false": log.INFO,
		"[MITM] upstream request failed host=" + host:         log.WARNING,
	}
	deadline := time.After(time.Second)
	for len(expected) > 0 {
		select {
		case e := <-events:
			if strings.Contains(e.Payload, "private-") {
				t.Fatalf("private HTTP data in log: %q", e.Payload)
			}
			if level, ok := expected[e.Payload]; ok {
				if e.LogLevel != level {
					t.Fatalf("event %q has level %s, want %s", e.Payload, e.LogLevel, level)
				}
				delete(expected, e.Payload)
			}
		case <-deadline:
			t.Fatalf("missing log events: %v", expected)
		}
	}
}

func TestHTTP1KeepAliveRoutesEachOrigin(t *testing.T) {
	tunnel := tunnelFunc(func(conn net.Conn, metadata *C.Metadata) {
		defer conn.Close()
		reader := bufio.NewReader(conn)
		for {
			req, err := http.ReadRequest(reader)
			if err != nil {
				return
			}
			req.Body.Close()
			body := metadata.RemoteAddress()
			if _, err := fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body); err != nil {
				return
			}
		}
	})
	client, server := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	go mitm.HandleConn(server, &C.Metadata{Host: "one.example", DstPort: 80}, tunnel, &mitm.Option{Handler: mitm.NoopHandler{}})

	reader := bufio.NewReader(client)
	for _, host := range []string{"one.example", "two.example", "[::1]"} {
		if _, err := fmt.Fprintf(client, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", host); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(body) != host+":80" {
			t.Fatalf("request for %s reached %q: %v", host, body, err)
		}
	}
}

func TestHTTP1LocalResponseClosesConnection(t *testing.T) {
	rule, err := rewrite.ParseRewrite(rewrite.RawMitmRule{Url: ".*", Action: C.MitmRejectDict})
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(2 * time.Second))
	go mitm.HandleConn(server, &C.Metadata{}, nil, &mitm.Option{
		Handler: rewrite.NewHandler(rewrite.NewRewriteRules([]C.Rewrite{rule}, nil)),
	})
	if _, err := io.WriteString(client, "POST / HTTP/1.1\r\nHost: one.example\r\nContent-Length: 3\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(client)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(body) != "{}" || !resp.Close {
		t.Fatalf("unexpected local response: body %q, close %t, error %v", body, resp.Close, err)
	}
	if _, err := reader.ReadByte(); err != io.EOF {
		t.Fatalf("expected EOF after Connection: close, got %v", err)
	}
}

func TestHTTP1WebSocketUpgradePreservesBufferedData(t *testing.T) {
	tunnel := tunnelFunc(func(conn net.Conn, _ *C.Metadata) {
		defer conn.Close()
		reader := bufio.NewReader(conn)
		req, err := http.ReadRequest(reader)
		if err != nil || req.Header.Get("Upgrade") != "websocket" || req.Header.Get("X-Hop") != "" {
			t.Errorf("upstream upgrade request %v, error %v", req, err)
			return
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nup"); err != nil {
			return
		}
		io.CopyN(conn, reader, 4)
	})
	client, server := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	go mitm.HandleConn(server, &C.Metadata{Host: "one.example", DstPort: 80}, tunnel, &mitm.Option{Handler: mitm.NoopHandler{}})
	const handshake = "GET /chat HTTP/1.1\r\nHost: one.example\r\nConnection: Upgrade\r\nConnection: X-Hop\r\nX-Hop: local\r\nUpgrade: websocket\r\n\r\n"
	if _, err := io.WriteString(client, handshake+"ping"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(client)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Upgrade") != "websocket" || resp.Header.Get("Connection") != "Upgrade" {
		t.Fatalf("unexpected upgrade response: %d %v", resp.StatusCode, resp.Header)
	}
	frames := make([]byte, len("upping"))
	if _, err := io.ReadFull(reader, frames); err != nil || string(frames) != "upping" {
		t.Fatalf("upgraded connection returned %q, error %v", frames, err)
	}
}

func TestHTTP1ContinueAndRequestBodyRewrite(t *testing.T) {
	pattern := "before"
	rule, err := rewrite.ParseRewrite(rewrite.RawMitmRule{Url: ".*", Action: C.MitmRequestBody, Old: &pattern, New: "after"})
	if err != nil {
		t.Fatal(err)
	}
	tunnel := tunnelFunc(func(conn net.Conn, _ *C.Metadata) {
		defer conn.Close()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			t.Error(err)
			return
		}
		body, err := io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil || string(body) != "after" || req.Header.Get("Accept-Encoding") != "identity" {
			t.Errorf("upstream body %q, Accept-Encoding %q, error %v", body, req.Header.Get("Accept-Encoding"), err)
		}
		io.WriteString(conn, "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n")
	})
	client, server := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	go mitm.HandleConn(server, &C.Metadata{}, tunnel, &mitm.Option{
		Handler: rewrite.NewHandler(rewrite.NewRewriteRules([]C.Rewrite{rule}, nil)),
	})
	if _, err := io.WriteString(client, "POST / HTTP/1.1\r\nHost: one.example\r\nExpect: 100-continue\r\nContent-Length: 6\r\nContent-Type: text/plain\r\nAccept-Encoding: identity\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(client)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil || resp.StatusCode != http.StatusContinue {
		t.Fatalf("expected 100 Continue, got %v, error %v", resp, err)
	}
	resp.Body.Close()
	if _, err := io.WriteString(client, "before"); err != nil {
		t.Fatal(err)
	}
	resp, err = http.ReadResponse(reader, nil)
	if err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected the final 204, got %v, error %v", resp, err)
	}
	resp.Body.Close()
}

type fakeTunnel struct {
	t *testing.T
}

func (f fakeTunnel) HandleTCPConn(conn net.Conn, metadata *C.Metadata) {
	defer conn.Close()

	if metadata.Type != C.MITM {
		f.t.Errorf("expected MITM metadata type, got %s", metadata.Type.String())
		return
	}

	request, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil {
		f.t.Errorf("read upstream request: %v", err)
		return
	}
	if request.Body != nil {
		_, _ = io.Copy(io.Discard, request.Body)
		_ = request.Body.Close()
	}

	body := `{"score":1}`
	response := &http.Response{
		StatusCode:    http.StatusOK,
		Status:        "200 OK",
		Proto:         request.Proto,
		ProtoMajor:    request.ProtoMajor,
		ProtoMinor:    request.ProtoMinor,
		Header:        http.Header{},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Close:         true,
		Request:       request,
	}
	response.Header.Set("Content-Type", "application/json")
	response.Header.Set("Content-Length", "11")
	if err = response.Write(conn); err != nil {
		f.t.Errorf("write upstream response: %v", err)
	}
}

func (fakeTunnel) HandleUDPPacket(C.UDPPacket, *C.Metadata) {}

func (fakeTunnel) NatTable() C.NatTable { return nil }

type fakeTLSTunnel struct {
	t           *testing.T
	authority   *ca.MitmAuthority
	h2Seen      chan bool
	userAgent   chan string
	body        string
	contentType string
}

func (f fakeTLSTunnel) HandleTCPConn(conn net.Conn, metadata *C.Metadata) {
	defer conn.Close()

	if metadata.Type != C.MITM {
		f.t.Errorf("expected MITM metadata type, got %s", metadata.Type.String())
		return
	}

	tlsConn := tls.Server(conn, f.authority.NewTLSConfigForHost("example.com"))
	if err := tlsConn.Handshake(); err != nil {
		f.t.Errorf("upstream TLS handshake: %v", err)
		return
	}

	negotiatedH2 := tlsConn.ConnectionState().NegotiatedProtocol == http.Http2NextProtoTLS
	select {
	case f.h2Seen <- negotiatedH2:
	default:
	}
	if !negotiatedH2 {
		f.t.Errorf("expected upstream HTTP/2, got %q", tlsConn.ConnectionState().NegotiatedProtocol)
		return
	}

	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
			if request.ProtoMajor != 2 {
				f.t.Errorf("expected upstream HTTP/2 request, got %s", request.Proto)
			}
			if f.userAgent != nil {
				select {
				case f.userAgent <- request.Header.Get("User-Agent"):
				default:
				}
			}
			body := f.body
			if body == "" {
				body = `{"score":1}`
			}
			contentType := f.contentType
			if contentType == "" {
				contentType = "application/json"
			}
			w.Header().Set("Content-Type", contentType)
			if f.body == "" {
				w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			}
			_, _ = io.WriteString(w, body)
		}),
	}
	h2Server := &http.Http2Server{}
	_ = http.Http2ConfigureServer(server, h2Server)
	h2Server.ServeConn(tlsConn, &http.Http2ServeConnOpts{BaseConfig: server})
}

func (fakeTLSTunnel) HandleUDPPacket(C.UDPPacket, *C.Metadata) {}

func (fakeTLSTunnel) NatTable() C.NatTable { return nil }

func TestHandlePlainHTTPResponseBodyRewrite(t *testing.T) {
	old := `"score":\d+`
	rule, err := rewrite.ParseRewrite(rewrite.RawMitmRule{
		Url:    `^http://example\.com/score$`,
		Action: C.MitmResponseBody,
		Old:    &old,
		New:    `"score":999`,
	})
	if err != nil {
		t.Fatal(err)
	}

	client, server := net.Pipe()
	defer client.Close()

	metadata := &C.Metadata{
		NetWork: C.TCP,
		Type:    C.HTTP,
		Host:    "example.com",
		DstPort: 80,
		SrcIP:   netip.MustParseAddr("127.0.0.1"),
		SrcPort: 12345,
	}

	go mitm.HandleConn(server, metadata, fakeTunnel{t: t}, &mitm.Option{
		Handler: rewrite.NewHandler(rewrite.NewRewriteRules(nil, []C.Rewrite{rule})),
	})

	if _, err = io.WriteString(client, "GET /score HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		t.Fatal(err)
	}

	response, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(body), `{"score":999}`; got != want {
		t.Fatalf("expected %q, got %q", want, got)
	}
}

func TestHandlePlainHTTP2DirectResponse(t *testing.T) {
	rule, err := rewrite.ParseRewrite(rewrite.RawMitmRule{
		Url:    `^http://example\.com/blocked$`,
		Action: C.MitmRejectDict,
	})
	if err != nil {
		t.Fatal(err)
	}

	client, server := net.Pipe()
	defer client.Close()

	metadata := &C.Metadata{
		NetWork: C.TCP,
		Type:    C.HTTP,
		Host:    "example.com",
		DstPort: 80,
		SrcIP:   netip.MustParseAddr("127.0.0.1"),
		SrcPort: 12345,
	}

	go mitm.HandleConn(server, metadata, fakeTunnel{t: t}, &mitm.Option{
		Handler: rewrite.NewHandler(rewrite.NewRewriteRules([]C.Rewrite{rule}, nil)),
	})

	h2Transport := &http.Http2Transport{}
	h2Conn, err := h2Transport.NewClientConn(client)
	if err != nil {
		t.Fatal(err)
	}
	defer h2Conn.Close()

	request, err := http.NewRequest(http.MethodGet, "http://example.com/blocked", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := h2Conn.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.ProtoMajor != 2 {
		t.Fatalf("expected HTTP/2 response, got %s", response.Proto)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, response.StatusCode)
	}
	if got, want := string(body), `{}`; got != want {
		t.Fatalf("expected %q, got %q", want, got)
	}
}

func TestHandleHTTPSHTTP2ResponseBodyRewrite(t *testing.T) {
	old := `"score":\d+`
	rule, err := rewrite.ParseRewrite(rewrite.RawMitmRule{
		Url:    `^https://example\.com/score$`,
		Action: C.MitmResponseBody,
		Old:    &old,
		New:    `"score":999`,
	})
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	caPath := filepath.Join(dir, "mitm_ca.crt")
	keyPath := filepath.Join(dir, "mitm_ca.key")
	if err = ca.GenerateAndSaveMitmCA(caPath, keyPath); err != nil {
		t.Fatal(err)
	}
	rootCA, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = ca.AddCertificate(string(rootCA)); err != nil {
		t.Fatal(err)
	}
	defer ca.ResetCertificate()

	authority, err := ca.LoadMitmAuthority(caPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	h2Seen := make(chan bool, 1)

	client, server := net.Pipe()
	defer client.Close()

	metadata := &C.Metadata{
		NetWork: C.TCP,
		Type:    C.HTTP,
		Host:    "example.com",
		DstPort: 443,
		SrcIP:   netip.MustParseAddr("127.0.0.1"),
		SrcPort: 12345,
	}

	go mitm.HandleConn(server, metadata, fakeTLSTunnel{t: t, authority: authority, h2Seen: h2Seen}, &mitm.Option{
		Authority: authority,
		Handler:   rewrite.NewHandler(rewrite.NewRewriteRules(nil, []C.Rewrite{rule})),
	})

	tlsConn := tls.Client(client, &tls.Config{
		RootCAs:    ca.GetCertPool(),
		ServerName: "example.com",
		NextProtos: []string{http.Http2NextProtoTLS},
	})
	if err = tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}
	if got, want := tlsConn.ConnectionState().NegotiatedProtocol, http.Http2NextProtoTLS; got != want {
		t.Fatalf("expected negotiated protocol %q, got %q", want, got)
	}

	h2Transport := &http.Http2Transport{}
	h2Conn, err := h2Transport.NewClientConn(tlsConn)
	if err != nil {
		t.Fatal(err)
	}
	defer h2Conn.Close()

	request, err := http.NewRequest(http.MethodGet, "https://example.com:443/score", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := h2Conn.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if err = h2Conn.Close(); err != nil {
		t.Fatal(err)
	}

	if response.ProtoMajor != 2 {
		t.Fatalf("expected HTTP/2 response, got %s", response.Proto)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, response.StatusCode)
	}
	if got, want := string(body), `{"score":999}`; got != want {
		t.Fatalf("expected %q, got %q", want, got)
	}

	select {
	case ok := <-h2Seen:
		if !ok {
			t.Fatal("expected upstream HTTP/2")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for upstream HTTP/2 request")
	}
}

func TestHandleHTTPSHTTP2RequestHeaderRewriteWithDefaultPort(t *testing.T) {
	old := `User-Agent: .*`
	rule, err := rewrite.ParseRewrite(rewrite.RawMitmRule{
		Url:    `^https?://echo\.free\.beeceptor\.com/.*`,
		Action: C.MitmRequestHeader,
		Old:    &old,
		New:    `User-Agent: mihomo-mitm`,
	})
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	caPath := filepath.Join(dir, "mitm_ca.crt")
	keyPath := filepath.Join(dir, "mitm_ca.key")
	if err = ca.GenerateAndSaveMitmCA(caPath, keyPath); err != nil {
		t.Fatal(err)
	}
	rootCA, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = ca.AddCertificate(string(rootCA)); err != nil {
		t.Fatal(err)
	}
	defer ca.ResetCertificate()

	authority, err := ca.LoadMitmAuthority(caPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	h2Seen := make(chan bool, 1)
	userAgent := make(chan string, 1)

	client, server := net.Pipe()
	defer client.Close()

	metadata := &C.Metadata{
		NetWork: C.TCP,
		Type:    C.HTTP,
		Host:    "echo.free.beeceptor.com",
		DstPort: 443,
		SrcIP:   netip.MustParseAddr("127.0.0.1"),
		SrcPort: 12345,
	}

	go mitm.HandleConn(server, metadata, fakeTLSTunnel{t: t, authority: authority, h2Seen: h2Seen, userAgent: userAgent}, &mitm.Option{
		Authority: authority,
		Handler:   rewrite.NewHandler(rewrite.NewRewriteRules([]C.Rewrite{rule}, nil)),
	})

	tlsConn := tls.Client(client, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "echo.free.beeceptor.com",
		NextProtos:         []string{http.Http2NextProtoTLS},
	})
	if err = tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}

	h2Transport := &http.Http2Transport{}
	h2Conn, err := h2Transport.NewClientConn(tlsConn)
	if err != nil {
		t.Fatal(err)
	}
	defer h2Conn.Close()

	request, err := http.NewRequest(http.MethodGet, "https://echo.free.beeceptor.com:443/", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("User-Agent", "before")
	response, err := h2Conn.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if err = h2Conn.Close(); err != nil {
		t.Fatal(err)
	}

	select {
	case ok := <-h2Seen:
		if !ok {
			t.Fatal("expected upstream HTTP/2")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for upstream HTTP/2 request")
	}

	select {
	case got := <-userAgent:
		if got != "mihomo-mitm" {
			t.Fatalf("expected rewritten User-Agent, got %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for upstream request")
	}
}

func TestHandleHTTPSHTTP2ResponseBodyRewriteUnknownLength(t *testing.T) {
	old := `loc=.*`
	rule, err := rewrite.ParseRewrite(rewrite.RawMitmRule{
		Url:    `^https?://crypto\.cloudflare\.com/cdn-cgi/trace`,
		Action: C.MitmResponseBody,
		Old:    &old,
		New:    `loc=AWA`,
	})
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	caPath := filepath.Join(dir, "mitm_ca.crt")
	keyPath := filepath.Join(dir, "mitm_ca.key")
	if err = ca.GenerateAndSaveMitmCA(caPath, keyPath); err != nil {
		t.Fatal(err)
	}
	rootCA, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = ca.AddCertificate(string(rootCA)); err != nil {
		t.Fatal(err)
	}
	defer ca.ResetCertificate()

	authority, err := ca.LoadMitmAuthority(caPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	h2Seen := make(chan bool, 1)

	client, server := net.Pipe()
	defer client.Close()

	metadata := &C.Metadata{
		NetWork: C.TCP,
		Type:    C.HTTP,
		Host:    "crypto.cloudflare.com",
		DstPort: 443,
		SrcIP:   netip.MustParseAddr("127.0.0.1"),
		SrcPort: 12345,
	}

	traceBody := "fl=447f114\nh=crypto.cloudflare.com\nloc=US\nhttp=http/2\n"
	go mitm.HandleConn(server, metadata, fakeTLSTunnel{t: t, authority: authority, h2Seen: h2Seen, body: traceBody, contentType: "text/plain"}, &mitm.Option{
		Authority: authority,
		Handler:   rewrite.NewHandler(rewrite.NewRewriteRules(nil, []C.Rewrite{rule})),
	})

	tlsConn := tls.Client(client, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "crypto.cloudflare.com",
		NextProtos:         []string{http.Http2NextProtoTLS},
	})
	if err = tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}

	h2Transport := &http.Http2Transport{}
	h2Conn, err := h2Transport.NewClientConn(tlsConn)
	if err != nil {
		t.Fatal(err)
	}
	defer h2Conn.Close()

	request, err := http.NewRequest(http.MethodGet, "https://crypto.cloudflare.com:443/cdn-cgi/trace", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := h2Conn.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if err = h2Conn.Close(); err != nil {
		t.Fatal(err)
	}

	select {
	case ok := <-h2Seen:
		if !ok {
			t.Fatal("expected upstream HTTP/2")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for upstream HTTP/2 request")
	}

	got := string(body)
	if !strings.Contains(got, "loc=AWA") {
		t.Fatalf("expected rewritten location, got %q", got)
	}
	if strings.Contains(got, "loc=US") {
		t.Fatalf("expected original location to be removed, got %q", got)
	}
}

func TestBinaryScriptRoundTrip(t *testing.T) {
	rules := []rewrite.RawMitmRule{
		{Url: ".*", Action: C.MitmRequestJSBinary, Script: `function rewrite(m) {
			if (m.body !== "\uFFFD\0A" || m.bodyBytes[0] !== 255) throw Error()
			m.bodyBytes = m.bodyBytes.subarray(0, 2)
			return m
		}`},
		{Url: ".*", Action: C.MitmResponseJSBinary, Script: `function rewrite(m) {
			if (m.body !== "\uFFFD\0" || m.bodyBytes[1] !== 0) throw Error()
			m.body = "猫"
			return m
		}`},
	}
	testScriptBodyWireRoundTrip(t, rules, "application/octet-stream", "\xff\x00A", "\xff\x00", "\xff\x00", "猫")
}

func TestTextScriptByteWritesRoundTrip(t *testing.T) {
	const edit = `function rewrite(m) {
		if (m.body !== "A" || m.bodyBytes[0] !== 65) throw Error()
		m.bodyBytes = new Uint8Array([255, 0]); return m
	}`
	rules := []rewrite.RawMitmRule{
		{Url: ".*", Action: C.MitmRequestJS, Script: edit},
		{Url: ".*", Action: C.MitmResponseJS, Script: edit},
	}
	testScriptBodyWireRoundTrip(t, rules, "text/plain", "A", "\xff\x00", "A", "\xff\x00")
}

func testScriptBodyWireRoundTrip(t *testing.T, rawRules []rewrite.RawMitmRule, mime, clientRequest, upstreamRequest, upstreamResponse, clientResponse string) {
	t.Helper()
	rules, err := rewrite.ParseRewriteRules(rawRules)
	if err != nil {
		t.Fatal(err)
	}
	tunnel := tunnelFunc(func(conn net.Conn, _ *C.Metadata) {
		defer conn.Close()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			t.Error(err)
			return
		}
		b, err := io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil || string(b) != upstreamRequest || req.ContentLength != int64(len(upstreamRequest)) {
			t.Errorf("upstream got %x with length %d, error %v", b, req.ContentLength, err)
			return
		}
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", mime, len(upstreamResponse), upstreamResponse)
	})

	for _, proto := range []string{"HTTP1", "HTTP2"} {
		t.Run(proto, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			client.SetDeadline(time.Now().Add(5 * time.Second))
			go mitm.HandleConn(server, &C.Metadata{Host: "echo.example", DstPort: 80}, tunnel,
				&mitm.Option{Handler: rewrite.NewHandler(rules)})
			req, err := http.NewRequest("POST", "http://echo.example/", strings.NewReader(clientRequest))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", mime)
			var res *http.Response
			if proto == "HTTP2" {
				cc, err := (&http.Http2Transport{}).NewClientConn(client)
				if err != nil {
					t.Fatal(err)
				}
				defer cc.Close()
				res, err = cc.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				if err := req.Write(client); err != nil {
					t.Fatal(err)
				}
				res, err = http.ReadResponse(bufio.NewReader(client), req)
				if err != nil {
					t.Fatal(err)
				}
			}
			defer res.Body.Close()
			b, err := io.ReadAll(res.Body)
			if err != nil || string(b) != clientResponse || res.ContentLength != int64(len(clientResponse)) {
				t.Fatalf("client got %x with length %d, error %v", b, res.ContentLength, err)
			}
		})
	}
}
