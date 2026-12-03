package tunnel_test

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/memorypressure"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"
)

func TestPressureSaturationAllowsNewTCPStream(t *testing.T) {
	server, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	deadline := time.Now().Add(3 * time.Second)
	server.SetDeadline(deadline)
	client, inbound := net.Pipe()
	defer client.Close()
	client.SetDeadline(deadline)
	dest := server.Addr().(*net.TCPAddr).AddrPort()
	const name = "pressure-test-direct"
	tunnel.Proxies()[name] = adapter.NewProxy(outbound.NewDirect())
	defer delete(tunnel.Proxies(), name)
	done := make(chan struct{})
	old := tunnel.Status()
	tunnel.OnRunning()
	defer func() {
		switch old {
		case tunnel.Suspend:
			tunnel.OnSuspend()
		case tunnel.Inner:
			tunnel.OnInnerLoading()
		}
	}()
	memorypressure.SetLevel(2)
	defer memorypressure.Reset()
	for i := 0; i < 16; i++ {
		if _, ok := memorypressure.ReserveSession(); !ok {
			break
		}
	}
	go func() {
		defer close(done)
		tunnel.Tunnel.HandleTCPConn(inbound, &C.Metadata{
			NetWork: C.TCP, DstIP: dest.Addr(), DstPort: dest.Port(), SpecialProxy: name,
		})
	}()
	defer func() {
		client.Close()
		<-done
	}()
	upstream, err := server.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	upstream.SetDeadline(deadline)
	if _, err := upstream.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	var reply [2]byte
	if _, err := io.ReadFull(client, reply[:]); err != nil || string(reply[:]) != "ok" {
		t.Fatalf("reply %q, error %v", reply, err)
	}
}
