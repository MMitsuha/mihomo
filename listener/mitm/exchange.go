package mitm

import (
	"bytes"
	"context"
	"net"
	"strconv"
	"strings"

	"github.com/metacubex/http"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/tls"
	"golang.org/x/net/http/httpguts"
)

// Shared by all requests on one downstream connection. HTTP/2 can call
// exchange concurrently; mutable request state belongs to Session.
type httpProxy struct {
	state    *tls.ConnectionState
	source   net.Addr
	metadata *C.Metadata
	handler  Handler
	upstream http.RoundTripper
}

func (p *httpProxy) session(request *http.Request) *Session {
	request.RemoteAddr = p.source.String()
	prepareRequest(p.state, request, p.metadata)
	s := &Session{request: request, inboundBody: http.NoBody}
	if request.Body != nil && request.Body != http.NoBody {
		body := &inboundBody{ReadCloser: request.Body}
		s.inboundBody = body
		request.Body = body
	}
	return s
}

func (p *httpProxy) exchange(session *Session) {
	request := session.request
	if isCertificateRequest(request) {
		if err := prepareCertificateResponse(session); err != nil {
			session.response = session.NewErrorResponse(err)
		}
		return
	}

	upgrade := request.ProtoMajor == 1 && isWebsocketUpgrade(request.Header)
	acceptTrailers := httpguts.HeaderValuesContainsToken(request.Header.Values("Te"), "trailers")
	removeHopByHopHeaders(request.Header)
	if upgrade {
		setWebsocketUpgrade(request.Header)
	}
	if acceptTrailers {
		request.Header.Set("Te", "trailers")
	}
	removeExtraHTTPHostPort(request)

	newReq, newRes := p.handler.HandleRequest(session)
	if session.dropped {
		return
	}
	if newReq != nil {
		session.request = newReq
		request = newReq
	}
	if newRes != nil {
		session.response = newRes
		return
	}

	request.RequestURI = ""
	if request.URL == nil || request.URL.Host == "" {
		session.response = session.NewErrorResponse(ErrInvalidURL)
	} else {
		ctx := context.WithValue(request.Context(), mitmUserAgentContextKey{}, request.Header.Get("User-Agent"))
		request = request.WithContext(ctx)
		session.request = request
		response, err := p.upstream.RoundTrip(request)
		if err != nil {
			// Transport errors can include the contents of malformed responses.
			log.Warnln("[MITM] upstream request failed host=%s", LogHostname(request.URL.Hostname()))
			session.response = session.NewErrorResponse(err)
		} else {
			session.response = response
		}
	}

	if res := p.handler.HandleResponse(session); res != nil {
		session.response = res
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
	session.response.Header.Set("Content-Length", strconv.Itoa(len(b)))
	return nil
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
