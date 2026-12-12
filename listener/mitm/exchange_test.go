package mitm_test

import (
	"bufio"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/mitm"
	"github.com/metacubex/tls"
)

type observedBody struct {
	io.Reader
	reads, closes int
}

func (b *observedBody) Read(p []byte) (int, error) {
	b.reads++
	return b.Reader.Read(p)
}

func (b *observedBody) Close() error {
	b.closes++
	return nil
}

type localHandler struct {
	mitm.NoopHandler
	body    *observedBody
	started chan struct{}
}

func (h localHandler) HandleRequest(s *mitm.Session) (*http.Request, *http.Response) {
	close(h.started)
	res := s.NewResponse(http.StatusOK, h.body)
	res.ContentLength = 4
	return nil, res
}

func TestLocalResponseOwnership(t *testing.T) {
	for _, failWrite := range []bool{false, true} {
		name := "complete"
		if failWrite {
			name = "client disconnect"
		}
		t.Run(name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			body := &observedBody{Reader: strings.NewReader("body")}
			done := make(chan struct{})
			started := make(chan struct{})
			go func() {
				defer close(done)
				mitm.HandleConn(server, &C.Metadata{}, nil, &mitm.Option{Handler: localHandler{body: body, started: started}})
			}()
			client.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.WriteString(client, "GET / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			select {
			case <-started:
			case <-time.After(3 * time.Second):
				t.Fatal("request not handled")
			}
			if !failWrite {
				response, err := http.ReadResponse(bufio.NewReader(client), nil)
				if err != nil {
					t.Fatal(err)
				}
				data, err := io.ReadAll(response.Body)
				response.Body.Close()
				if err != nil || string(data) != "body" {
					t.Fatalf("response = %q, %v", data, err)
				}
			}
			client.Close()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("connection did not finish")
			}
			if body.closes != 1 {
				t.Errorf("body closed %d times", body.closes)
			}
			if failWrite && body.reads != 0 {
				t.Errorf("read body %d times after client disconnected", body.reads)
			}
		})
	}
}

type streamHandler struct{ mitm.NoopHandler }

func (streamHandler) HandleRequest(s *mitm.Session) (*http.Request, *http.Response) {
	// A handler can legally strip or replace the body of its request.
	s.Request().Body = nil
	s.Request().ContentLength = 0
	if s.Request().URL.Path == "/truncated" {
		return nil, s.NewResponse(http.StatusOK, io.MultiReader(strings.NewReader("partial"), iotest.ErrReader(io.ErrUnexpectedEOF)))
	}
	return nil, s.NewResponse(http.StatusOK, io.LimitReader(strings.NewReader("stream"), 6))
}

func TestHTTP1UnknownLengthLocalResponseFinishes(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(2 * time.Second))
	go mitm.HandleConn(server, &C.Metadata{}, nil, &mitm.Option{Handler: streamHandler{}})
	if _, err := io.WriteString(client, "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil || string(data) != "stream" {
		t.Fatalf("incomplete local response %q: %v", data, err)
	}
}

func TestHTTP2TruncatedResponseAbortsOnlyItsStream(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	go mitm.HandleConn(server, &C.Metadata{}, nil, &mitm.Option{Handler: streamHandler{}})
	h2, err := (&http.Http2Transport{}).NewClientConn(client)
	if err != nil {
		t.Fatal(err)
	}
	defer h2.Close()
	read := func(path string) (string, error) {
		req, err := http.NewRequest(http.MethodGet, "http://example.test"+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := h2.RoundTrip(req)
		if err != nil {
			return "", err
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		return string(data), err
	}
	if data, err := read("/truncated"); err == nil {
		t.Fatalf("incomplete stream reported success: %q", data)
	}
	if data, err := read("/"); err != nil || data != "stream" {
		t.Fatalf("next stream = %q, %v", data, err)
	}
}

func newHTTP2ProxyClient(t *testing.T, handler http.HandlerFunc) *http.Http2ClientConn {
	t.Helper()
	const host = "stream.example"
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	if err := ca.GenerateAndSaveMitmCA(certPath, keyPath); err != nil {
		t.Fatal(err)
	}
	root, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := ca.AddCertificate(string(root)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ca.ResetCertificate)
	authority, err := ca.LoadMitmAuthority(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	tunnel := tunnelFunc(func(conn net.Conn, _ *C.Metadata) {
		defer conn.Close()
		upstream := tls.Server(conn, authority.NewTLSConfigForHost(host))
		if upstream.Handshake() != nil {
			return
		}
		h2 := &http.Http2Server{}
		h2.ServeConn(upstream, &http.Http2ServeConnOpts{Handler: handler})
	})
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	go mitm.HandleConn(server, &C.Metadata{Host: host, DstPort: 443}, tunnel, &mitm.Option{Authority: authority})
	secure := tls.Client(client, &tls.Config{
		RootCAs: ca.GetCertPool(), ServerName: host, NextProtos: []string{http.Http2NextProtoTLS},
	})
	if err := secure.Handshake(); err != nil {
		t.Fatal(err)
	}
	h2, err := (&http.Http2Transport{}).NewClientConn(secure)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h2.Close() })
	return h2
}

func TestHTTP2ForwardsTrailers(t *testing.T) {
	te := make(chan string, 1)
	h2 := newHTTP2ProxyClient(t, func(w http.ResponseWriter, req *http.Request) {
		te <- req.Header.Get("Te")
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		_, _ = io.WriteString(w, "message")
		w.(http.Flusher).Flush()
		w.Header().Set("Grpc-Status", "3")
		w.Header().Set(http.TrailerPrefix+"Grpc-Message", "invalid%20argument")
	})
	req, err := http.NewRequest(http.MethodGet, "https://stream.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Te", "trailers")
	res, err := h2.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil || string(body) != "message" {
		t.Fatalf("response body = %q, %v", body, err)
	}
	if res.Trailer.Get("Grpc-Status") != "3" || res.Trailer.Get("Grpc-Message") != "invalid%20argument" {
		t.Errorf("response trailers = %v", res.Trailer)
	}
	if got := <-te; got != "trailers" {
		t.Errorf("upstream Te = %q", got)
	}
}

func TestHTTP2FlushesEventBeforeUpstreamFinishes(t *testing.T) {
	const event = "data: ready\n\n"
	release := make(chan struct{})
	h2 := newHTTP2ProxyClient(t, func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, event)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-req.Context().Done():
		}
	})
	defer close(release)
	req, err := http.NewRequest(http.MethodGet, "https://stream.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := h2.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data := make([]byte, len(event))
	if _, err := io.ReadFull(res.Body, data); err != nil || string(data) != event {
		t.Fatalf("first event = %q, %v", data, err)
	}
}

func TestHTTP1DisconnectCancelsPendingResponse(t *testing.T) {
	for _, body := range []string{"", "payload"} {
		t.Run("body="+body, func(t *testing.T) {
			originStarted, originClosed, proxyClosed := make(chan struct{}), make(chan struct{}), make(chan struct{})
			client, server := net.Pipe()
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(3 * time.Second))
			tunnel := tunnelFunc(func(conn net.Conn, _ *C.Metadata) {
				defer conn.Close()
				defer close(originClosed)
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				request, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, request.Body)
				_ = request.Body.Close()
				close(originStarted)
				_, _ = conn.Read(make([]byte, 1))
			})
			go func() {
				defer close(proxyClosed)
				mitm.HandleConn(server, &C.Metadata{Host: "cancel.example", DstPort: 80}, tunnel, &mitm.Option{})
			}()
			request, err := http.NewRequest(http.MethodPost, "http://cancel.example/", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			if err := request.Write(client); err != nil {
				t.Fatal(err)
			}
			select {
			case <-originStarted:
			case <-time.After(time.Second):
				t.Fatal("origin did not receive request")
			}
			_ = client.Close()
			for _, done := range []<-chan struct{}{originClosed, proxyClosed} {
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Fatal("disconnect did not cancel upstream exchange")
				}
			}
		})
	}
}

func TestHTTP1TimesOutWaitingForUpstreamHeaders(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		_ = client.SetDeadline(time.Now().Add(2 * time.Minute))
		tunnel := tunnelFunc(func(conn net.Conn, _ *C.Metadata) {
			defer conn.Close()
			request, err := http.ReadRequest(bufio.NewReader(conn))
			if err != nil {
				return
			}
			_ = request.Body.Close()
			_, _ = conn.Read(make([]byte, 1))
		})
		go mitm.HandleConn(server, &C.Metadata{Host: "timeout.example", DstPort: 80}, tunnel, &mitm.Option{})
		_, err := io.WriteString(client, "GET / HTTP/1.1\r\nHost: timeout.example\r\n\r\n")
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.ReadResponse(bufio.NewReader(client), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusBadGateway || !strings.Contains(res.Header.Get("Warning"), "timeout awaiting response headers") {
			t.Fatalf("response = %s, warning = %s", res.Status, res.Header.Get("Warning"))
		}
	})
}
