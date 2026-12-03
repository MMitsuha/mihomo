package tunnel

import (
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
)

func TestTCPRelayReleasesPeekBuffer(t *testing.T) {
	for _, tc := range []struct {
		name     string
		grow     int
		consumed bool
	}{
		{"ordinary", 0, false},
		{"sniffed", 64 << 10, false},
		{"early handshake", 64 << 10, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, inbound := net.Pipe()
			outbound, upstream := net.Pipe()
			defer client.Close()
			defer upstream.Close()
			deadline := time.Now().Add(3 * time.Second)
			_ = client.SetDeadline(deadline)
			_ = upstream.SetDeadline(deadline)

			conn := N.NewBufferedConn(inbound)
			conn.Grow(tc.grow)
			go func() {
				_, _ = io.WriteString(client, "prefix")
				_, _ = io.WriteString(client, "tail")
			}()
			if _, err := conn.Peek(len("prefix")); err != nil {
				t.Fatal(err)
			}
			want := "prefixtail"
			if tc.consumed {
				_, _ = conn.Discard(len("prefix"))
				want = "tail"
			}
			done := make(chan struct{})
			go func() {
				handleSocket(conn, outbound)
				close(done)
			}()
			defer func() {
				client.Close()
				upstream.Close()
				<-done
			}()
			got := make([]byte, len(want))
			if _, err := io.ReadFull(upstream, got); err != nil || string(got) != want {
				t.Fatalf("upload %q, want %q, error %v", got, want, err)
			}
			go func() { _, _ = io.WriteString(upstream, "reply") }()
			got = make([]byte, len("reply"))
			if _, err := io.ReadFull(client, got); err != nil || string(got) != "reply" {
				t.Fatalf("download %q, error %v", got, err)
			}
			if reader := conn.Reader(); reader != nil {
				t.Errorf("open relay still holds %d bytes of peek buffer", reader.Size())
			}
		})
	}
}

type sequencePacket struct {
	C.PacketAdapter
	metadata *C.Metadata
	data     []byte
	drops    atomic.Int32
}

func (p *sequencePacket) Metadata() *C.Metadata { return p.metadata }
func (p *sequencePacket) Data() []byte          { return p.data }
func (p *sequencePacket) Drop()                 { p.drops.Add(1) }

type packetRecorder struct {
	C.PacketConn
	writes chan byte
}

func (r *packetRecorder) WriteTo(p []byte, _ net.Addr) (int, error) {
	r.writes <- p[0]
	return len(p), nil
}

func (r *packetRecorder) SetReadDeadline(time.Time) error { return nil }

func TestPacketSenderBurstAndIdleClose(t *testing.T) {
	metadata := &C.Metadata{DstIP: netip.MustParseAddr("192.0.2.1"), NetWork: C.UDP}
	sender := newPacketSender()
	defer sender.Close()
	sender.AddMapping(metadata, metadata)
	packets := make([]*sequencePacket, senderCapacity+1)
	for i := range packets {
		packets[i] = &sequencePacket{metadata: metadata, data: []byte{byte(i)}}
		sender.Send(packets[i])
	}
	if packets[senderCapacity].drops.Load() != 1 {
		t.Fatal("excess packet was not dropped")
	}
	recorder := &packetRecorder{writes: make(chan byte, senderCapacity)}
	done := make(chan struct{})
	go func() { sender.Process(recorder, nil); close(done) }()
	timeout := time.After(3 * time.Second)
	for i := 0; i < senderCapacity; i++ {
		select {
		case got := <-recorder.writes:
			if int(got) != i {
				t.Fatalf("write %d got packet %d", i, got)
			}
		case <-timeout:
			t.Fatalf("timed out waiting for write %d", i)
		}
	}
	sender.Close()
	select {
	case <-done:
	case <-timeout:
		t.Fatal("idle packet sender did not exit")
	}
	for i, packet := range packets {
		if n := packet.drops.Load(); n != 1 {
			t.Fatalf("packet %d dropped %d times", i, n)
		}
	}
}

func BenchmarkPacketSenderSingleDestination(b *testing.B) {
	metadata := &C.Metadata{NetWork: C.UDP, DstIP: netip.MustParseAddr("192.0.2.1"), DstPort: 443}
	packet := &sequencePacket{metadata: metadata}
	b.ReportAllocs()
	for b.Loop() {
		s := newPacketSender()
		s.AddMapping(metadata, metadata)
		s.Send(packet)
		s.Close()
	}
}

// batchWriter acknowledges each batch without doing socket I/O.
type batchWriter struct {
	C.PacketConn
	count, batchSize int
	batchDone        chan struct{}
}

func (w *batchWriter) WriteTo(p []byte, _ net.Addr) (int, error) {
	w.count++
	if w.count == w.batchSize {
		w.count = 0
		w.batchDone <- struct{}{}
	}
	return len(p), nil
}
func (w *batchWriter) SetReadDeadline(time.Time) error { return nil }

func BenchmarkPacketSenderForward(b *testing.B) {
	for _, batch := range []int{1, 16, senderCapacity} {
		b.Run(strconv.Itoa(batch), func(b *testing.B) {
			metadata := &C.Metadata{NetWork: C.UDP, DstIP: netip.MustParseAddr("192.0.2.1"), DstPort: 443}
			packet := &sequencePacket{metadata: metadata, data: make([]byte, 1200)}
			s := newPacketSender()
			s.AddMapping(metadata, metadata)
			w := &batchWriter{batchSize: batch, batchDone: make(chan struct{})}
			done := make(chan struct{})
			go func() { s.Process(w, nil); close(done) }()
			b.SetBytes(int64(batch * len(packet.data)))
			b.ReportAllocs()
			for b.Loop() {
				for range batch {
					s.Send(packet)
				}
				<-w.batchDone
			}
			s.Close()
			<-done
		})
	}
}
