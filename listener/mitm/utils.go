package mitm

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/metacubex/http"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/idna"
)

var (
	ErrInvalidResponse = errors.New("invalid response")
	ErrInvalidURL      = errors.New("invalid URL")
)

// LogHostname formats a destination for diagnostics without allowing raw
// authority strings, IPv6 zone identifiers or control characters into logs.
func LogHostname(host string) string {
	if host == "" || len(host) > 254 {
		return "<unknown>"
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.WithZone("").String()
	}
	name, err := idna.Lookup.ToASCII(host)
	if err != nil || name == "" || len(name) > 254 {
		return "<unknown>"
	}
	return name
}

func NewResponse(code int, body io.Reader, req *http.Request) *http.Response {
	var length int64 = -1
	switch reader := body.(type) {
	case nil:
		body = http.NoBody
		length = 0
	case *bytes.Buffer:
		length = int64(reader.Len())
	case *bytes.Reader:
		length = int64(reader.Len())
	case *strings.Reader:
		length = int64(reader.Len())
	}
	if body == http.NoBody {
		length = 0
	}

	rc, ok := body.(io.ReadCloser)
	if !ok {
		rc = io.NopCloser(body)
	}

	res := &http.Response{
		StatusCode:    code,
		Status:        fmt.Sprintf("%d %s", code, http.StatusText(code)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{},
		Body:          rc,
		ContentLength: length,
		Request:       req,
	}

	if req != nil {
		res.Close = req.Close
		res.Proto = req.Proto
		res.ProtoMajor = req.ProtoMajor
		res.ProtoMinor = req.ProtoMinor
	}

	return res
}

func NewErrorResponse(req *http.Request, err error) *http.Response {
	res := NewResponse(http.StatusBadGateway, nil, req)
	res.Close = true

	date := res.Header.Get("Date")
	if date == "" {
		date = time.Now().Format(http.TimeFormat)
	}

	res.Header.Add("Warning", fmt.Sprintf(`199 "mihomo" %q %q`, err.Error(), date))
	return res
}

func ReadDecompressedBody(res *http.Response) ([]byte, error) {
	return ReadDecompressedBodyLimit(res, math.MaxInt64)
}

// ReadDecompressedBodyLimit reads at most limit bytes of the decoded body.
func ReadDecompressedBodyLimit(res *http.Response, limit int64) ([]byte, error) {
	rBody := res.Body
	if strings.EqualFold(strings.TrimSpace(res.Header.Get("Content-Encoding")), "gzip") {
		gzReader, err := gzip.NewReader(rBody)
		if err != nil {
			return nil, err
		}
		defer gzReader.Close()
		rBody = gzReader
	}
	return io.ReadAll(io.LimitReader(rBody, limit))
}

func removeProxyHeaders(header http.Header) {
	header.Del("Proxy-Connection")
	header.Del("Proxy-Authenticate")
	header.Del("Proxy-Authorization")
}

func removeHopByHopHeaders(header http.Header) {
	removeProxyHeaders(header)

	header.Del("TE")
	header.Del("Trailer")
	header.Del("Keep-Alive")
	header.Del("Transfer-Encoding")
	header.Del("Upgrade")

	connections := header.Values("Connection")
	header.Del("Connection")
	for _, connection := range connections {
		for _, h := range strings.Split(connection, ",") {
			header.Del(strings.TrimSpace(h))
		}
	}
}

func removeExtraHTTPHostPort(req *http.Request) {
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}

	defaultPort := "80"
	if req.TLS != nil || req.URL.Scheme == "https" {
		defaultPort = "443"
	}
	if pHost, port, err := net.SplitHostPort(host); err == nil && port == defaultPort {
		host = pHost
		if ip, err := netip.ParseAddr(pHost); err == nil && ip.Is6() {
			host = "[" + host + "]"
		}
	}

	req.Host = host
	req.URL.Host = host
}

func isWebsocketUpgrade(header http.Header) bool {
	return httpguts.HeaderValuesContainsToken(header.Values("Connection"), "Upgrade") && strings.EqualFold(header.Get("Upgrade"), "websocket")
}

func setWebsocketUpgrade(header http.Header) {
	header.Set("Connection", "Upgrade")
	header.Set("Upgrade", "websocket")
}

func isHTTPTraffic(buf []byte) bool {
	method, _, _ := strings.Cut(string(buf), " ")
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions, http.MethodTrace, http.MethodConnect:
		return true
	default:
		return false
	}
}
