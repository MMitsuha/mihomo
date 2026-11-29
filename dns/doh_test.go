package dns

import (
	"bytes"
	"context"
	"io"
	"net/url"
	"strings"
	"testing"

	"github.com/metacubex/http"
	D "github.com/miekg/dns"
)

type dohTestTransport struct{ response *http.Response }

func (tr dohTestTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return tr.response, nil
}

func TestDoHResponseBody(t *testing.T) {
	req := new(D.Msg).SetQuestion("example.test.", D.TypeA)
	reply := new(D.Msg).SetReply(req)
	wire, err := reply.Pack()
	if err != nil {
		t.Fatal(err)
	}

	reply.SetEdns0(1232, false)
	padding := &D.EDNS0_PADDING{}
	reply.IsEdns0().Option = []D.EDNS0{padding}
	padding.Padding = make([]byte, 65535-reply.Len())
	maxWire, err := reply.Pack()
	if err != nil || len(maxWire) != 65535 {
		t.Fatalf("packing maximum-size reply: length %d, error %v", len(maxWire), err)
	}

	const malformed = "bad-reply"
	for _, tc := range []struct {
		name      string
		status    int
		body      []byte
		wantError string
		maxRead   int
	}{
		{"ordinary", 200, wire, "", len(wire)},
		{"maximum", 200, maxWire, "", len(maxWire)},
		{"oversized", 200, append(maxWire, 0, 0), "65535", 65536},
		{"http error", 503, []byte("service unavailable"), "503", 0},
		{"malformed", 200, []byte(malformed), "unpacking", len(malformed)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := bytes.NewReader(tc.body)
			client := &http.Client{Transport: dohTestTransport{&http.Response{
				StatusCode:    tc.status,
				ContentLength: -1,
				Body:          io.NopCloser(reader),
			}}}
			doh := dnsOverHTTPS{url: &url.URL{Scheme: "https", Host: "example.test"}}
			resp, err := doh.exchangeHTTPS(context.Background(), client, req)
			if n := len(tc.body) - reader.Len(); n > tc.maxRead {
				t.Errorf("read %d bytes, maximum %d", n, tc.maxRead)
			}
			if tc.wantError == "" {
				if err != nil || resp == nil || !resp.Response || resp.Id != req.Id {
					t.Fatalf("expected a DNS reply with ID %d, got error %v", req.Id, err)
				}
				return
			}
			if resp != nil || err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("expected error containing %q, got %v", tc.wantError, err)
			}
			if strings.Contains(err.Error(), malformed) {
				t.Error("error includes raw response body")
			}
		})
	}
}
