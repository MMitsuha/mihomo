package mitm

import (
	"io"
	"mime"
	"net"
	"strconv"
	"strings"

	"github.com/metacubex/http"
	"golang.org/x/net/http/httpguts"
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
		if session.dropped {
			// Abort only the rejected stream, not the multiplexed connection.
			panic(http.ErrAbortHandler)
		}
	}
	if err := writeHTTPResponse(w, session); err != nil {
		p.handler.HandleError(session, err)
		// Headers may already be on the wire. Signal an incomplete stream.
		panic(http.ErrAbortHandler)
	}
}

func writeHTTPResponse(w http.ResponseWriter, session *Session) error {
	res := session.response
	if res == nil {
		return ErrInvalidResponse
	}
	if res.Body != nil {
		defer res.Body.Close()
	}

	header := w.Header()
	removeHopByHopHeaders(res.Header)
	if res.ContentLength >= 0 && res.Header.Get("Content-Length") == "" {
		header.Set("Content-Length", strconv.FormatInt(res.ContentLength, 10))
	}
	for key, values := range res.Header {
		for _, value := range values {
			header.Add(key, value)
		}
	}
	if res.Body == nil || !shouldWriteHTTPResponseBody(session.request, res) {
		w.WriteHeader(res.StatusCode)
		return nil
	}
	announced := make(map[string]struct{}, len(res.Trailer))
	for key := range res.Trailer {
		if validResponseTrailer(key) {
			announced[key] = struct{}{}
			header.Add("Trailer", key)
		}
	}
	w.WriteHeader(res.StatusCode)
	var dst io.Writer = w
	mediaType, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.ContentLength < 0 || mediaType == "text/event-stream" {
		flush := http.NewResponseController(w).Flush
		if err := flush(); err != nil {
			return err
		}
		dst = flushWriter{w, flush}
	}
	if _, err := io.Copy(dst, res.Body); err != nil {
		return err
	}
	// The transport populates trailers on EOF, including unannounced gRPC fields.
	for key, values := range res.Trailer {
		if len(values) == 0 || !validResponseTrailer(key) {
			continue
		}
		if _, ok := announced[key]; !ok {
			key = http.TrailerPrefix + key
		}
		header[key] = values
	}
	return nil
}

func validResponseTrailer(key string) bool {
	return !strings.EqualFold(key, "Upgrade") && httpguts.ValidHeaderFieldName(key) && httpguts.ValidTrailerHeader(key)
}

type flushWriter struct {
	io.Writer
	flush func() error
}

func (w flushWriter) Write(data []byte) (int, error) {
	n, err := w.Writer.Write(data)
	if err == nil {
		err = w.flush()
	}
	return n, err
}
