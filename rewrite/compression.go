package rewrite

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"

	"github.com/andybalholm/brotli"
)

func supportedContentEncoding(encoding string) bool {
	switch encoding {
	case "", "identity", "gzip", "x-gzip", "br", "deflate":
		return true
	default:
		return false
	}
}

func decodeRewriteBody(wire []byte, encoding string) ([]byte, bool) {
	input := bytes.NewReader(wire)
	var reader io.ReadCloser
	var err error
	switch encoding {
	case "", "identity":
		return wire, true
	case "gzip", "x-gzip":
		reader, err = gzip.NewReader(input)
	case "deflate":
		reader, err = zlib.NewReader(input)
		// Some servers send raw DEFLATE without the HTTP zlib wrapper. Never
		// reinterpret a recognized but corrupt zlib stream as raw data.
		if err == zlib.ErrHeader {
			input.Reset(wire)
			reader, err = flate.NewReader(input), nil
		}
	case "br":
		reader = io.NopCloser(brotli.NewReader(input))
	default:
		return nil, false
	}
	if err != nil || len(wire) == 0 {
		return nil, false
	}
	decoded, err := readRewriteBody(reader)
	if reader.Close() != nil || err != nil || input.Len() != 0 || len(decoded) > maxRewriteBodySize {
		return nil, false
	}
	return decoded, true
}
