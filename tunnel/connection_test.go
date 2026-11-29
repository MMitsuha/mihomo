package tunnel

import (
	"io"
	"net"
	"testing"
	"time"

	N "github.com/metacubex/mihomo/common/net"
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
