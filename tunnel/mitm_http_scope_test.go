package tunnel

import (
	"io"
	"net"
	"testing"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/tls"
)

func TestPlainHTTPModuleRequiresConfirmedHTTP(t *testing.T) {
	layer := &C.MitmConfig{Enable: true, HTTPOnly: true, Ports: []uint16{8080}, DomainMatchers: testMitmDomainMatchers(t, "news.example.test")}
	defer restoreMitmConfigForTest(setMitmConfigForTest(&C.MitmConfig{Enable: true, Ports: layer.Ports, Layers: []*C.MitmConfig{layer}}))(t)
	for _, tc := range []struct {
		name, request string
		want          mitmDecision
	}{
		{"http", "GET / HTTP/1.1\r\nHost: news.example.test:8080\r\n\r\n", mitmDecisionHandle},
		{"other", "GET / HTTP/1.1\r\nHost: other.example.test:8080\r\n\r\n", mitmDecisionSkip},
		{"tls", "", mitmDecisionSkip},
		{"unknown", "\x16\x03", mitmDecisionSkip},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer server.Close()
			go func() {
				defer client.Close()
				if tc.request != "" {
					io.WriteString(client, tc.request)
					return
				}
				_ = tls.Client(client, &tls.Config{ServerName: "news.example.test"}).Handshake()
			}()
			meta := &C.Metadata{NetWork: C.TCP, Type: C.HTTP, Host: "news.example.test", DstPort: 8080}
			if _, got := getMitmConfig(N.NewBufferedConn(server), meta); got != tc.want {
				t.Fatalf("decision %v, want %v", got, tc.want)
			}
		})
	}
}
