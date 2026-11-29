package mitm_test

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/metacubex/http"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/mitm"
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
