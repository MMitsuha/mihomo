//go:build with_low_memory

package sing_tun

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/sing/common/buf"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
	D "github.com/miekg/dns"
)

type delayedDNS struct {
	started chan struct{}
	reply   chan struct{}
}

func (d delayedDNS) ServeMsg(ctx context.Context, request *D.Msg) (*D.Msg, error) {
	d.started <- struct{}{}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-d.reply:
		return new(D.Msg).SetReply(request), nil
	}
}

type dnsReplies chan uint16

func (w dnsReplies) WritePacket(packet *buf.Buffer, _ M.Socksaddr) error {
	defer packet.Release()
	msg := new(D.Msg)
	if err := msg.Unpack(packet.Bytes()); err != nil {
		return err
	}
	w <- msg.Id
	return nil
}

// oneDNSPacketConn returns one datagram followed by a closed connection.
type oneDNSPacketConn struct {
	N.PacketConn
	query  []byte
	dest   M.Socksaddr
	buffer *buf.Buffer
}

func (c *oneDNSPacketConn) SetReadDeadline(time.Time) error { return nil }
func (c *oneDNSPacketConn) Close() error                    { return nil }
func (c *oneDNSPacketConn) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	if c.buffer != nil {
		return M.Socksaddr{}, net.ErrClosed
	}
	c.buffer = b
	_, err := b.Write(c.query)
	return c.dest, err
}

func TestDNSRelayDropsExcessWhileUpstreamIsStalled(t *testing.T) {
	const slots = 64
	d := delayedDNS{make(chan struct{}, slots+1), make(chan struct{})}
	old := resolver.DefaultService
	resolver.DefaultService = d
	defer func() { resolver.DefaultService = old }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dest := netip.MustParseAddrPort("192.0.2.2:53")
	h := &ListenerHandler{DnsAddrPorts: []netip.AddrPort{dest}}
	meta := M.Metadata{Destination: M.SocksaddrFromNetIP(dest)}
	replies := make(dnsReplies, slots+1)
	pack := func(id uint16) []byte {
		query := new(D.Msg).SetQuestion("relay.example.", D.TypeA)
		query.Id = id
		raw, err := query.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	send := func(id uint16) {
		raw := pack(id)
		b := buf.NewSize(len(raw))
		b.Write(raw)
		h.NewPacket(ctx, netip.AddrPort{}, b, meta, func(N.PacketConn) N.PacketWriter { return replies })
	}
	for i := uint16(0); i < slots; i++ {
		send(i)
	}
	for i := 0; i < slots; i++ {
		select {
		case <-d.started:
		case <-time.After(time.Second):
			t.Fatal("admitted query never reached resolver")
		}
	}
	send(slots)
	conn := &oneDNSPacketConn{query: pack(slots + 1), dest: meta.Destination}
	if err := h.NewPacketConnection(ctx, conn, meta); err != nil {
		t.Fatal(err)
	}
	if conn.buffer.Cap() != 0 {
		t.Error("packet connection retained its excess datagram")
	}
	select {
	case <-d.started:
		t.Error("excess datagram reached stalled resolver")
	case <-time.After(50 * time.Millisecond):
	}
	close(d.reply)
	seen := make(map[uint16]bool)
	for len(seen) < slots {
		select {
		case id := <-replies:
			seen[id] = true
		case <-time.After(time.Second):
			t.Fatal("missing DNS responses after upstream recovered")
		}
	}
	for i := uint16(0); i < slots; i++ {
		if !seen[i] {
			t.Errorf("missing admitted query %d", i)
		}
	}

	send(slots + 2)
	select {
	case id := <-replies:
		if id != slots+2 {
			t.Errorf("expected next query after recovery, got %d", id)
		}
	case <-time.After(time.Second):
		t.Fatal("relay did not recover capacity")
	}
}
