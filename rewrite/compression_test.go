package rewrite

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/metacubex/http"
	C "github.com/metacubex/mihomo/constant"
)

func encodedBody(t *testing.T, format, text string) []byte {
	t.Helper()
	var buf bytes.Buffer
	var w io.WriteCloser
	switch format {
	case "gzip":
		w = gzip.NewWriter(&buf)
	case "br":
		w = brotli.NewWriter(&buf)
	case "deflate":
		w = zlib.NewWriter(&buf)
	case "raw":
		var err error
		w, err = flate.NewWriter(&buf, flate.DefaultCompression)
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := io.WriteString(w, text); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestCompressedRewrite(t *testing.T) {
	for _, format := range []string{"gzip", "br", "deflate", "raw"} {
		t.Run(format, func(t *testing.T) {
			wire := encodedBody(t, format, "before")
			encoding := format
			if format == "raw" {
				encoding = "deflate"
			}
			header := http.Header{"Content-Type": {"text/plain"}, "Content-Encoding": {encoding}}
			pattern := "before"
			for _, action := range []C.RewriteType{C.MitmRequestBody, C.MitmResponseBody} {
				rule, err := ParseRewrite(RawMitmRule{Action: action, Old: &pattern, New: "after"})
				if err != nil {
					t.Fatal(err)
				}
				h := header.Clone()
				var outcome string
				var body io.ReadCloser = io.NopCloser(bytes.NewReader(wire))
				if action == C.MitmRequestBody {
					req := &http.Request{Body: body, ContentLength: int64(len(wire)), Header: h}
					outcome, err = rewriteRequestBody(req, rule, nil)
					body = req.Body
				} else {
					res := &http.Response{Body: body, ContentLength: -1, Header: h}
					outcome, err = rewriteResponseBody(res, rule, nil)
					body = res.Body
				}
				got, readErr := io.ReadAll(body)
				_ = body.Close()
				if err != nil || readErr != nil || outcome != outcomeApplied || string(got) != "after" ||
					h.Get("Content-Length") != "5" || h.Get("Content-Encoding") != "" {
					t.Errorf("%s: %s, %q %v %v %v", action, outcome, got, h, err, readErr)
				}
			}
			for _, action := range []C.RewriteType{C.MitmRequestJS, C.MitmResponseJS, C.MitmRequestJSBinary, C.MitmResponseJSBinary} {
				h := header.Clone()
				if action == C.MitmRequestJSBinary || action == C.MitmResponseJSBinary {
					h.Set("Content-Type", "application/octet-stream")
				}
				var body io.ReadCloser = io.NopCloser(bytes.NewReader(wire))
				got, ok, err := scriptBody(context.Background(), &body, int64(len(wire)), h, scriptLog{action: action})
				unchanged, readErr := io.ReadAll(body)
				_ = body.Close()
				if !ok || err != nil || readErr != nil || string(got) != "before" || !bytes.Equal(unchanged, wire) {
					t.Errorf("%s: got %q (ok %v) %v %v", action, got, ok, err, readErr)
				}
			}
		})
	}
}

func TestCompressedRewritePreservesUndecodableBodies(t *testing.T) {
	rule, err := ParseRewrite(RawMitmRule{Action: C.MitmRequestBody, New: "changed"})
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"br", "deflate", "raw"} {
		t.Run(format, func(t *testing.T) {
			valid := encodedBody(t, format, "before")
			oversized := encodedBody(t, format, strings.Repeat("x", maxRewriteBodySize+1))
			encoding := format
			if format == "raw" {
				encoding = "deflate"
			}
			for _, wire := range [][]byte{valid[:len(valid)-1], oversized} {
				h := http.Header{"Content-Type": {"text/plain"}, "Content-Encoding": {encoding}}
				req := &http.Request{Body: io.NopCloser(bytes.NewReader(wire)), ContentLength: int64(len(wire)), Header: h}
				outcome, err := rewriteRequestBody(req, rule, nil)
				got, readErr := io.ReadAll(req.Body)
				_ = req.Body.Close()
				if err != nil || readErr != nil || outcome != outcomeSkipped || !bytes.Equal(got, wire) || h.Get("Content-Encoding") != encoding {
					t.Errorf("length %d: %s, %d bytes %v %v %v", len(wire), outcome, len(got), h, err, readErr)
				}
			}
		})
	}
}
