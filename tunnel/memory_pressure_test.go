package tunnel

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/common/memorypressure"
	C "github.com/metacubex/mihomo/constant"
)

type pressurePacket struct {
	C.UDPPacket
	addr    *net.UDPAddr
	dropped bool
}

func (p *pressurePacket) LocalAddr() net.Addr { return p.addr }
func (p *pressurePacket) Drop()               { p.dropped = true }

func TestPressureSaturationPreservesEstablishedUDP(t *testing.T) {
	saturatePressureQueue(t)
	existing := &pressurePacket{addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10000}}
	newFlow := &pressurePacket{addr: &net.UDPAddr{IP: existing.addr.IP, Port: 10001}}
	metadata := &C.Metadata{NetWork: C.UDP, DstIP: netip.MustParseAddr("192.0.2.1"), DstPort: 443}

	sender := newPacketSender().(*packetSender)
	defer sender.Close()
	defer natTable.Delete(existing.addr.String())
	natTable.GetOrCreate(existing.addr.String(), func() C.PacketSender { return sender })

	handleUDPConn(C.NewPacketAdapter(existing, metadata))
	if sender.queue.Len() != 1 || existing.dropped {
		t.Fatal("existing UDP sender did not receive its packet")
	}
	handleUDPConn(C.NewPacketAdapter(newFlow, metadata))
	if !newFlow.dropped {
		t.Fatal("excess new flow retained its packet")
	}
	defer natTable.Delete(newFlow.addr.String())
	if _, loaded := natTable.GetOrCreate(newFlow.addr.String(), func() C.PacketSender { return sender }); loaded {
		t.Fatal("refused flow left a stale NAT entry")
	}
}

func saturatePressureQueue(t *testing.T) {
	t.Helper()
	old := Status()
	OnRunning()
	t.Cleanup(func() { status.Store(old) })
	memorypressure.SetLevel(2)
	t.Cleanup(memorypressure.Reset)
	for i := 0; i < 100; i++ {
		if _, ok := memorypressure.ReserveSession(); !ok {
			return
		}
	}
	t.Fatal("session wait queue did not fill")
}

type countedPacket struct {
	C.PacketAdapter
	drops atomic.Int32
}

func (p *countedPacket) Drop() { p.drops.Add(1) }

func TestPacketSenderTeardownReleasesConcurrentPackets(t *testing.T) {
	for i := 0; i < 500; i++ {
		s := newPacketSender()
		p := new(countedPacket)
		started := make(chan struct{})
		done := make(chan struct{})
		go func() {
			s.Send(p)
			close(started)
			for j := 1; j < 256; j++ {
				s.Send(p)
			}
			close(done)
		}()
		<-started
		s.Close()
		<-done
		if n := p.drops.Load(); n != 256 {
			t.Fatalf("returned %d of 256 packet buffers", n)
		}
	}
}
