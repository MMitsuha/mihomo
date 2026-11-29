package mitm

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/http"
	N "github.com/metacubex/mihomo/common/net"
)

func (p *httpProxy) serveHTTP1(conn *N.BufferedConn) {
	for {
		if err := conn.SetReadDeadline(time.Now().Add(65 * time.Second)); err != nil {
			return
		}
		req, err := http.ReadRequest(conn.Reader())
		if err != nil {
			return
		}
		session := p.session(req)
		reuse, err := p.handleHTTP1(conn, session)
		if err != nil {
			p.handler.HandleError(session, err)
		}
		if !reuse {
			// Closing the connection first also unblocks a client which is
			// waiting for a local rejection before sending its request body.
			_ = conn.Close()
		}
		if session.inboundBody.Close() != nil || !reuse {
			return
		}
	}
}

func (p *httpProxy) handleHTTP1(conn *N.BufferedConn, session *Session) (bool, error) {
	req := session.request
	if req.Method == http.MethodConnect {
		_, err := fmt.Fprintf(conn, "HTTP/%d.%d 200 Connection established\r\n\r\n", req.ProtoMajor, req.ProtoMinor)
		return err == nil, err
	}
	if req.ProtoAtLeast(1, 1) && req.Body != http.NoBody && strings.EqualFold(req.Header.Get("Expect"), "100-continue") {
		if _, err := io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return false, err
		}
		req.Header.Del("Expect")
	}

	p.exchange(session)
	res := session.response
	if res.StatusCode == http.StatusSwitchingProtocols {
		if upstream, ok := res.Body.(io.ReadWriteCloser); ok && isWebsocketUpgrade(session.request.Header) && isWebsocketUpgrade(res.Header) {
			return false, relayWebsocket(conn, res, upstream)
		}
		if res.Body != nil {
			_ = res.Body.Close()
		}
		res = session.NewErrorResponse(ErrInvalidResponse)
		session.response = res
	}
	res.Close = res.Close || req.Close
	// Without a length or chunked framing, the client reads until EOF.
	if res.ContentLength < 0 && len(res.TransferEncoding) == 0 && shouldWriteHTTPResponseBody(req, res) {
		res.Close = true
	}
	err := writeHTTP1Response(conn, res)
	return err == nil && !res.Close, err
}

func writeHTTP1Response(w io.Writer, res *http.Response) error {
	if res.Header == nil {
		res.Header = make(http.Header)
	}
	removeHopByHopHeaders(res.Header)
	if !res.Close {
		res.Header.Set("Connection", "keep-alive")
		res.Header.Set("Keep-Alive", "timeout=60")
	}

	// Response.Write closes the body on successful writes but can return
	// before doing so on a header error. Give it a non-owning reader.
	wire := *res
	if res.Body == nil || res.Body == http.NoBody {
		return wire.Write(w)
	}
	wire.Body = io.NopCloser(res.Body)
	writeErr := wire.Write(w)
	closeErr := res.Body.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func relayWebsocket(client *N.BufferedConn, response *http.Response, upstream io.ReadWriteCloser) error {
	var once sync.Once
	closeUpstream := func() { once.Do(func() { _ = upstream.Close() }) }
	defer closeUpstream()
	// Transport's 101 body owns the upgraded connection, including any
	// frames it buffered along with the handshake headers.
	response.Body = nil
	removeHopByHopHeaders(response.Header)
	setWebsocketUpgrade(response.Header)
	if err := response.Write(client); err != nil {
		return err
	}
	_ = client.SetReadDeadline(time.Time{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := io.Copy(upstream, client)
		if cw, ok := upstream.(interface{ CloseWrite() error }); err == nil && ok && cw.CloseWrite() == nil {
			return
		}
		closeUpstream()
	}()
	_, err := io.Copy(client, upstream)
	_ = client.Close()
	closeUpstream()
	<-done
	return err
}
