package mitm

import (
	"io"
	"net"
	"strconv"

	"github.com/metacubex/http"
)

func (p *httpProxy) serveHTTP2(conn net.Conn) {
	server := &http.Server{Handler: http.HandlerFunc(p.handleHTTP2)}
	h2 := &http.Http2Server{}
	if err := http.Http2ConfigureServer(server, h2); err != nil {
		p.handler.HandleError(nil, err)
		return
	}
	h2.ServeConn(conn, &http.Http2ServeConnOpts{BaseConfig: server})
}

func (p *httpProxy) handleHTTP2(w http.ResponseWriter, req *http.Request) {
	session := p.session(req)
	defer session.inboundBody.Close()
	if req.Method == http.MethodConnect {
		session.response = session.NewResponse(http.StatusMethodNotAllowed, nil)
		session.response.Close = true
	} else {
		p.exchange(session)
	}
	if err := writeHTTPResponse(w, session); err != nil {
		p.handler.HandleError(session, err)
		// Headers may already be on the wire. Signal an incomplete stream.
		panic(http.ErrAbortHandler)
	}
}

func writeHTTPResponse(w http.ResponseWriter, session *Session) error {
	if session.response == nil {
		return ErrInvalidResponse
	}
	if session.response.Body != nil {
		defer session.response.Body.Close()
	}

	removeHopByHopHeaders(session.response.Header)
	if session.response.ContentLength >= 0 && session.response.Header.Get("Content-Length") == "" {
		w.Header().Set("Content-Length", strconv.FormatInt(session.response.ContentLength, 10))
	}
	for key, values := range session.response.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(session.response.StatusCode)
	if session.response.Body == nil || !shouldWriteHTTPResponseBody(session.request, session.response) {
		return nil
	}
	_, err := io.Copy(w, session.response.Body)
	return err
}
