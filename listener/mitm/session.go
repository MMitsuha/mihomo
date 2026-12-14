package mitm

import (
	"io"
	"sync"

	"github.com/metacubex/http"
)

type Session struct {
	request  *http.Request
	response *http.Response
	dropped  bool

	inboundBody io.Closer
	props       map[string]any
}

// Drop terminates this exchange without dialing upstream or writing a reply.
func (s *Session) Drop() {
	s.dropped = true
}

func (s *Session) Request() *http.Request {
	return s.request
}

func (s *Session) Response() *http.Response {
	return s.response
}

func (s *Session) GetProperties(key string) (any, bool) {
	v, ok := s.props[key]
	return v, ok
}

func (s *Session) SetProperties(key string, val any) {
	if s.props == nil {
		s.props = make(map[string]any)
	}
	s.props[key] = val
}

func (s *Session) NewResponse(code int, body io.Reader) *http.Response {
	return NewResponse(code, body, s.request)
}

func (s *Session) NewErrorResponse(err error) *http.Response {
	return NewErrorResponse(s.request, err)
}

// Both the HTTP transport and the downstream session may finish the same
// request body. Keep the original closer even if a handler replaces req.Body.
type inboundBody struct {
	io.ReadCloser
	readDone func(error)
	once     sync.Once
	err      error
}

func (b *inboundBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && b.readDone != nil {
		b.readDone(err)
	}
	return n, err
}

func (b *inboundBody) Close() error {
	b.once.Do(func() { b.err = b.ReadCloser.Close() })
	return b.err
}
