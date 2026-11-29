package mitm

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/http"
	"github.com/metacubex/tls"
	"golang.org/x/net/http/httpguts"
)

func HandleConn(c net.Conn, metadata *C.Metadata, tunnel C.Tunnel, opt *Option) {
	if opt == nil {
		_ = c.Close()
		return
	}

	sourceAddr := sourceAddrFromMetadata(metadata, c.RemoteAddr())
	conn, connState, err := prepareClientConn(N.NewBufferedConn(c), metadata, opt)
	defer conn.Close()
	if err != nil {
		handleError(opt, nil, err)
		return
	}
	if connState != nil && connState.NegotiatedProtocol == http.Http2NextProtoTLS {
		handleHTTP2Conn(conn, connState, sourceAddr, metadata, tunnel, opt)
		return
	}
	if connState == nil && isBufferedHTTP2(conn) {
		handleHTTP2Conn(conn, nil, sourceAddr, metadata, tunnel, opt)
		return
	}

	if !isBufferedHTTP(conn) {
		request := rawRelayRequest(metadata, connState)
		serverConn, err := dialRelayConn(request, sourceAddr, metadata, tunnel)
		if err == nil {
			N.Relay(serverConn, conn)
		} else {
			handleError(opt, newSession(conn, request, nil), err)
		}
		return
	}

	transport, err := newServerTransport(sourceAddr, metadata, tunnel, false)
	if err != nil {
		handleError(opt, nil, err)
		return
	}
	defer transport.CloseIdleConnections()

	for {
		if err = conn.SetReadDeadline(time.Now().Add(65 * time.Second)); err != nil {
			break
		}

		request, err := http.ReadRequest(conn.Reader())
		if err != nil {
			break
		}

		session := newSession(conn, request, nil)
		request.RemoteAddr = sourceAddr.String()
		prepareRequest(connState, request, metadata)

		if request.Method == http.MethodConnect {
			if err = handleConnect(session); err != nil {
				handleError(opt, session, err)
				break
			}
			continue
		}

		if request.ProtoAtLeast(1, 1) && request.Body != http.NoBody && strings.EqualFold(request.Header.Get("Expect"), "100-continue") {
			if _, err := io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
				handleError(opt, session, err)
				return
			}
			request.Header.Del("Expect")
		}

		processRequest(session, opt, transport)
		if session.response.StatusCode == http.StatusSwitchingProtocols {
			if upstream, ok := session.response.Body.(io.ReadWriteCloser); ok && isWebsocketUpgrade(session.request.Header) && isWebsocketUpgrade(session.response.Header) {
				if err := relayWebsocket(conn, session.response, upstream); err != nil {
					opt.Handler.HandleError(session, err)
				}
				return
			}
			session.response.Body.Close()
			session.response = session.NewErrorResponse(ErrInvalidResponse)
		}

		session.response.Close = session.response.Close || request.Close
		if err = writeResponse(session); err != nil {
			handleError(opt, session, err)
			break
		}
		if session.response.Close || request.Body.Close() != nil {
			break
		}
	}
}

func handleHTTP2Conn(conn *N.BufferedConn, connState *tls.ConnectionState, sourceAddr net.Addr, metadata *C.Metadata, tunnel C.Tunnel, opt *Option) {
	transport, err := newServerTransport(sourceAddr, metadata, tunnel, true)
	if err != nil {
		handleError(opt, nil, err)
		return
	}
	defer transport.CloseIdleConnections()

	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
			handleHTTP2Request(w, request, connState, sourceAddr, metadata, opt, transport)
		}),
	}
	http2Server := &http.Http2Server{}
	_ = http.Http2ConfigureServer(server, http2Server)
	http2Server.ServeConn(conn, &http.Http2ServeConnOpts{BaseConfig: server})
}

func handleHTTP2Request(w http.ResponseWriter, request *http.Request, connState *tls.ConnectionState, sourceAddr net.Addr, metadata *C.Metadata, opt *Option, transport *http.Transport) {
	session := newSession(nil, request, nil)
	defer request.Body.Close()

	request.RemoteAddr = sourceAddr.String()
	prepareRequest(connState, request, metadata)
	if request.Method == http.MethodConnect {
		session.response = session.NewResponse(http.StatusMethodNotAllowed, nil)
		session.response.Close = true
	} else {
		processRequest(session, opt, transport)
	}
	if err := writeHTTPResponse(w, session); err != nil {
		handleError(opt, session, err)
	}
}

func processRequest(session *Session, opt *Option, transport *http.Transport) {
	request := session.request
	if isCertificateRequest(request) {
		if err := prepareCertificateResponse(session); err != nil {
			session.response = session.NewErrorResponse(err)
		}
		return
	}

	upgrade := request.ProtoMajor == 1 && isWebsocketUpgrade(request.Header)
	removeHopByHopHeaders(request.Header)
	if upgrade {
		setWebsocketUpgrade(request.Header)
	}
	removeExtraHTTPHostPort(request)

	newReq, newRes := opt.Handler.HandleRequest(session)
	if newReq != nil {
		session.request = newReq
		request = newReq
	}
	if newRes != nil {
		session.response = newRes
		return
	}

	request.RequestURI = ""
	if request.URL.Host == "" {
		session.response = session.NewErrorResponse(ErrInvalidURL)
	} else {
		ctx := context.WithValue(request.Context(), mitmUserAgentContextKey{}, request.Header.Get("User-Agent"))
		request = request.WithContext(ctx)
		session.request = request
		response, err := transport.RoundTrip(request)
		if err != nil {
			session.response = session.NewErrorResponse(err)
		} else {
			session.response = response
		}
	}

	if res := opt.Handler.HandleResponse(session); res != nil {
		session.response = res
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

func prepareRequest(connState *tls.ConnectionState, request *http.Request, metadata *C.Metadata) {
	host := request.Header.Get("Host")
	if host != "" {
		request.Host = host
	}
	if request.URL.Host == "" {
		request.URL.Host = request.Host
	}
	if request.URL.Host == "" {
		request.URL.Host = metadata.RemoteAddress()
		request.Host = request.URL.Host
	}

	if request.URL.Scheme == "" {
		request.URL.Scheme = "http"
	}
	if connState != nil {
		request.TLS = connState
		request.URL.Scheme = "https"
	}

	if httpguts.HeaderValuesContainsToken(request.Header.Values("Accept-Encoding"), "gzip") {
		request.Header.Set("Accept-Encoding", "gzip")
	}
}

func handleConnect(session *Session) error {
	if session.request.ProtoMajor > 1 {
		session.request.ProtoMajor = 1
		session.request.ProtoMinor = 1
	}
	_, err := fmt.Fprintf(session.conn, "HTTP/%d.%d %03d %s\r\n\r\n", session.request.ProtoMajor, session.request.ProtoMinor, http.StatusOK, "Connection established")
	return err
}

func isCertificateRequest(request *http.Request) bool {
	host := strings.ToLower(request.URL.Hostname())
	if host != "mitm.mihomo" && host != "mitm.clash" {
		return false
	}
	return strings.EqualFold(request.URL.Path, "/cert.crt")
}

func prepareCertificateResponse(session *Session) error {
	b, err := RootCAPEM()
	if err != nil {
		return err
	}

	session.response = session.NewResponse(http.StatusOK, bytes.NewReader(b))
	session.response.Close = true
	session.response.Header.Set("Content-Type", "application/x-x509-ca-cert")
	session.response.ContentLength = int64(len(b))
	session.response.Header.Set("Content-Length", fmt.Sprintf("%d", len(b)))
	return nil
}

func writeResponse(session *Session) error {
	if session.response == nil {
		return ErrInvalidResponse
	}

	removeHopByHopHeaders(session.response.Header)
	if !session.response.Close {
		session.response.Header.Set("Connection", "keep-alive")
		session.response.Header.Set("Keep-Alive", "timeout=60")
	}

	return session.writeResponse()
}

func relayWebsocket(client *N.BufferedConn, response *http.Response, upstream io.ReadWriteCloser) error {
	defer upstream.Close()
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
		_ = upstream.Close()
	}()
	_, err := io.Copy(client, upstream)
	_ = client.Close()
	_ = upstream.Close()
	<-done
	return err
}

func writeHTTPResponse(w http.ResponseWriter, session *Session) error {
	if session.response == nil {
		return ErrInvalidResponse
	}
	defer session.response.Body.Close()

	removeHopByHopHeaders(session.response.Header)
	if session.response.ContentLength >= 0 && session.response.Header.Get("Content-Length") == "" {
		session.response.Header.Set("Content-Length", strconv.FormatInt(session.response.ContentLength, 10))
	}
	for key, values := range session.response.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(session.response.StatusCode)
	if !shouldWriteHTTPResponseBody(session.request, session.response) {
		return nil
	}
	_, err := io.Copy(w, session.response.Body)
	return err
}

func shouldWriteHTTPResponseBody(request *http.Request, response *http.Response) bool {
	if request != nil && request.Method == http.MethodHead {
		return false
	}
	if response.StatusCode >= 100 && response.StatusCode <= 199 {
		return false
	}
	switch response.StatusCode {
	case http.StatusNoContent, http.StatusNotModified:
		return false
	}
	return true
}

func handleError(opt *Option, session *Session, err error) {
	if session != nil && session.response != nil && session.response.Body != nil {
		defer func() {
			_, _ = io.Copy(io.Discard, session.response.Body)
			_ = session.response.Body.Close()
		}()
	}
	opt.Handler.HandleError(session, err)
}
