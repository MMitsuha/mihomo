package mitm

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"time"

	"github.com/metacubex/http"
	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/tls"
)

func HandleConn(c net.Conn, metadata *C.Metadata, tunnel C.Tunnel, opt *Option) {
	if opt == nil {
		_ = c.Close()
		return
	}

	if opt.Handler == nil {
		options := *opt
		options.Handler = NoopHandler{}
		opt = &options
	}

	sourceAddr := sourceAddrFromMetadata(metadata, c.RemoteAddr())
	conn, connState, err := prepareClientConn(N.NewBufferedConn(c), metadata, opt)
	defer conn.Close()
	if err != nil {
		opt.Handler.HandleError(nil, err)
		return
	}
	http2 := connState != nil && connState.NegotiatedProtocol == http.Http2NextProtoTLS
	if connState == nil {
		http2 = isBufferedHTTP2(conn)
	}
	if !http2 && !isBufferedHTTP(conn) {
		request := rawRelayRequest(metadata, connState)
		upstream, err := dialRelayConn(request, sourceAddr, metadata, tunnel)
		if err != nil {
			opt.Handler.HandleError(&Session{request: request}, err)
			return
		}
		N.Relay(upstream, conn)
		return
	}

	transport, err := newServerTransport(sourceAddr, metadata, tunnel, http2)
	if err != nil {
		opt.Handler.HandleError(nil, err)
		return
	}
	defer transport.CloseIdleConnections()

	p := httpProxy{state: connState, source: sourceAddr, metadata: metadata, handler: opt.Handler, upstream: transport}
	if http2 {
		p.serveHTTP2(conn)
	} else {
		p.serveHTTP1(conn)
	}
}

func prepareClientConn(conn *N.BufferedConn, metadata *C.Metadata, opt *Option) (*N.BufferedConn, *tls.ConnectionState, error) {
	_ = conn.SetReadDeadline(time.Now().Add(C.DefaultTLSTimeout))
	b, err := conn.Peek(1)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		return conn, nil, err
	}
	if b[0] != 0x16 {
		return conn, nil, nil
	}

	if opt.Authority == nil {
		return conn, nil, fmt.Errorf("MITM certificate authority is unavailable")
	}
	tlsConn := tls.Server(conn, opt.Authority.NewTLSConfigForHost(metadata.String()))
	ctx, cancel := context.WithTimeout(context.Background(), C.DefaultTLSTimeout)
	defer cancel()
	if err = tlsConn.HandshakeContext(ctx); err != nil {
		return conn, nil, fmt.Errorf("handshake failed: %w", err)
	}

	cs := tlsConn.ConnectionState()
	return N.NewBufferedConn(tlsConn), &cs, nil
}

func isBufferedHTTP(conn *N.BufferedConn) bool {
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf, err := conn.Peek(7)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil && err != bufio.ErrBufferFull && !os.IsTimeout(err) {
		return false
	}
	return isHTTPTraffic(buf)
}

func isBufferedHTTP2(conn *N.BufferedConn) bool {
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf, err := conn.Peek(len(http.Http2ClientPreface))
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		return false
	}
	return string(buf) == http.Http2ClientPreface
}

func rawRelayRequest(metadata *C.Metadata, connState *tls.ConnectionState) *http.Request {
	scheme := "http"
	if connState != nil {
		scheme = "https"
	}
	requestURL := &url.URL{Scheme: scheme, Host: metadata.RemoteAddress()}
	return &http.Request{
		Method: http.MethodConnect,
		URL:    requestURL,
		Host:   requestURL.Host,
		Header: http.Header{},
		TLS:    connState,
	}
}
