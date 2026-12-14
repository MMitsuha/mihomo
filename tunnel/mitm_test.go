package tunnel

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/trie"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/tls"
)

func TestMitmQUICFallback(t *testing.T) {
	reject, direct := &struct{ C.Proxy }{}, &struct{ C.Proxy }{}
	oldProxies, oldProviders := UpdateProxies(map[string]C.Proxy{"REJECT": reject, "DIRECT": direct}, nil)
	defer UpdateProxies(oldProxies, oldProviders)
	defer SetMode(Mode())
	SetMode(Direct)
	cfg := &C.MitmConfig{
		Enable: true, AutoQUICFallback: true, Ports: []uint16{443},
		DomainMatchers:        testMitmDomainMatchers(t, "example.org"),
		ExcludeDomainMatchers: testMitmDomainMatchers(t, "private.example.org"),
	}
	defer restoreMitmConfigForTest(setMitmConfigForTest(cfg))(t)
	udp := &C.Metadata{Host: "api.example.org", DstPort: 443, NetWork: C.UDP, Type: C.TUN}
	check := func(name string, metadata *C.Metadata, want C.Proxy) {
		t.Helper()
		got, _, err := resolveMetadata(metadata.Clone())
		if err != nil || got != want {
			t.Errorf("%s: rejected %t, want %t; err %v", name, got == reject, want == reject, err)
		}
	}
	check("matching", udp, reject)
	for name, change := range map[string]func(*C.Metadata){
		"tcp":        func(m *C.Metadata) { m.NetWork = C.TCP },
		"other port": func(m *C.Metadata) { m.DstPort = 444 },
		"unrelated":  func(m *C.Metadata) { m.Host = "other.org" },
		"unknown":    func(m *C.Metadata) { m.Host = "" },
		"excluded":   func(m *C.Metadata) { m.SniffHost = "private.example.org" },
		"internal":   func(m *C.Metadata) { m.Type = C.INNER },
	} {
		m := udp.Clone()
		change(m)
		check(name, m, direct)
	}
	for name, change := range map[string]func(*C.MitmConfig){
		"disabled":  func(c *C.MitmConfig) { c.Enable = false },
		"opt-out":   func(c *C.MitmConfig) { c.AutoQUICFallback = false },
		"port-only": func(c *C.MitmConfig) { c.DomainMatchers = nil },
		"http only": func(c *C.MitmConfig) { c.Ports = []uint16{80} },
	} {
		layer := *cfg
		change(&layer)
		UpdateMitm(&C.MitmConfig{Layers: []*C.MitmConfig{&layer}})
		check(name, udp, direct)
		UpdateMitm(&C.MitmConfig{Layers: []*C.MitmConfig{&layer, cfg}})
		check(name+" plus enabled module", udp, reject)
	}
}

func TestMitmPrefilterReadsFragmentedHost(t *testing.T) {
	defer restoreMitmConfigForTest(setMitmConfigForTest(&C.MitmConfig{
		Enable: true, Ports: []uint16{80}, DomainMatchers: testMitmDomainMatchers(t, "example.com"),
	}))(t)
	for _, tc := range []struct {
		host, fallback string
		want           mitmDecision
	}{
		{"example.com", "other.test", mitmDecisionHandle},
		{"other.test", "example.com", mitmDecisionSkip},
	} {
		client, server := net.Pipe()
		prefix := "GET / HTTP/1.1\r\nX-Note: " + strings.Repeat("a", 4200) + "\r\n"
		suffix := "Host: " + tc.host + "\r\n\r\n"
		go func() {
			defer client.Close()
			io.WriteString(client, prefix)
			io.WriteString(client, suffix)
		}()
		conn := N.NewBufferedConn(server)
		metadata := &C.Metadata{NetWork: C.TCP, Type: C.HTTP, DstPort: 80, Host: tc.fallback}
		_, got := getMitmConfig(conn, metadata)
		data, err := io.ReadAll(conn)
		conn.Close()
		if got != tc.want || err != nil || string(data) != prefix+suffix {
			t.Fatalf("Host %s: decision %d (want %d), preserved %d bytes, error %v", tc.host, got, tc.want, len(data), err)
		}
	}
}

type fragmentedClientConn struct{ net.Conn }

func (c fragmentedClientConn) Write(b []byte) (int, error) {
	written := 0
	for len(b) > 0 {
		n := 16
		if n > len(b) {
			n = len(b)
		}
		n, err := c.Conn.Write(b[:n])
		written += n
		if err != nil {
			return written, err
		}
		b = b[n:]
	}
	return written, nil
}

func TestMitmPrefilterReadsFragmentedClientHello(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		tlsConn := tls.Client(fragmentedClientConn{client}, &tls.Config{ServerName: "example.com"})
		_ = tlsConn.Handshake()
	}()
	conn := N.NewBufferedConn(server)
	got := sniffMitmPrefilterHost(conn)
	prefix, err := conn.Peek(3)
	if got.host != "example.com" || err != nil || prefix[0] != 0x16 {
		t.Fatalf("host %q, buffered TLS prefix %x, error %v", got.host, prefix, err)
	}
}

func TestGetMitmConfigMatchesHTTPHostDomainFilter(t *testing.T) {
	defer restoreMitmConfigForTest(setMitmConfigForTest(&C.MitmConfig{
		Enable:         true,
		Ports:          []uint16{80},
		DomainMatchers: testMitmDomainMatchers(t, "example.com"),
	}))(t)

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	go func() {
		_, _ = client.Write([]byte("GET / HTTP/1.1\r\nHost: ads.example.com\r\n\r\n"))
	}()

	metadata := &C.Metadata{NetWork: C.TCP, Type: C.HTTP, DstPort: 80}
	cfg, decision := getMitmConfig(N.NewBufferedConn(server), metadata)
	if cfg == nil || decision != mitmDecisionHandle {
		t.Fatalf("expected MITM handle decision, got cfg=%v decision=%d", cfg, decision)
	}
	if metadata.SniffHost != "ads.example.com" {
		t.Fatalf("expected sniffed host to be recorded, got %q", metadata.SniffHost)
	}
}

func TestGetMitmConfigSkipsHTTPHostOutsideDomainFilter(t *testing.T) {
	defer restoreMitmConfigForTest(setMitmConfigForTest(&C.MitmConfig{
		Enable:         true,
		Ports:          []uint16{80},
		DomainMatchers: testMitmDomainMatchers(t, "example.com"),
	}))(t)

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	go func() {
		_, _ = client.Write([]byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"))
	}()

	metadata := &C.Metadata{NetWork: C.TCP, Type: C.HTTP, DstPort: 80}
	cfg, decision := getMitmConfig(N.NewBufferedConn(server), metadata)
	if cfg != nil || decision != mitmDecisionSkip {
		t.Fatalf("expected MITM skip decision, got cfg=%v decision=%d", cfg, decision)
	}
}

func TestGetMitmConfigMatchesTLSSNIDomainFilter(t *testing.T) {
	defer restoreMitmConfigForTest(setMitmConfigForTest(&C.MitmConfig{
		Enable:         true,
		Ports:          []uint16{443},
		DomainMatchers: testMitmDomainMatchers(t, "example.com"),
	}))(t)

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	go func() {
		tlsConn := tls.Client(client, &tls.Config{
			ServerName:         "ads.example.com",
			InsecureSkipVerify: true,
		})
		_ = tlsConn.HandshakeContext(context.Background())
	}()

	metadata := &C.Metadata{NetWork: C.TCP, Type: C.HTTP, DstPort: 443}
	cfg, decision := getMitmConfig(N.NewBufferedConn(server), metadata)
	if cfg == nil || decision != mitmDecisionHandle {
		t.Fatalf("expected MITM handle decision, got cfg=%v decision=%d", cfg, decision)
	}
	if metadata.SniffHost != "ads.example.com" {
		t.Fatalf("expected sniffed host to be recorded, got %q", metadata.SniffHost)
	}
}

func setMitmConfigForTest(cfg *C.MitmConfig) *C.MitmConfig {
	configMux.Lock()
	defer configMux.Unlock()
	old := mitmConfig
	mitmConfig = cfg
	return old
}

func restoreMitmConfigForTest(old *C.MitmConfig) func(*testing.T) {
	return func(t *testing.T) {
		t.Helper()
		configMux.Lock()
		defer configMux.Unlock()
		mitmConfig = old
	}
}

func testMitmDomainMatchers(t *testing.T, domains ...string) []C.DomainMatcher {
	t.Helper()
	tree := trie.New[struct{}]()
	for _, domain := range domains {
		if err := tree.Insert("+."+domain, struct{}{}); err != nil {
			t.Fatal(err)
		}
	}
	return []C.DomainMatcher{tree.NewDomainSet()}
}
