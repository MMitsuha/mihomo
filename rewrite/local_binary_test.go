package rewrite

import (
	"bytes"
	"encoding/base64"
	"io"
	"testing"
)

func TestLocalResponseBinary(t *testing.T) {
	payload := []byte{0xff, 0x00, 0x80, 0x61}
	text := base64.StdEncoding.EncodeToString(payload)
	local, err := parseLocalRule(nil, RawMitmRule{BodyBase64: text, Headers: map[string]string{"Content-Type": "application/octet-stream"}})
	if err != nil {
		t.Fatal(err)
	}
	reply, err := localReply(nil, local.status, local.header, local.body)
	if err != nil {
		t.Fatal(err)
	}
	defer reply.Body.Close()
	got, err := io.ReadAll(reply.Body)
	if err != nil || !bytes.Equal(got, payload) || reply.Header.Get("Content-Length") != "4" {
		t.Fatalf("response: %x, %v, %v", got, reply.Header, err)
	}
	for _, bad := range []RawMitmRule{
		{BodyBase64: "???"},
		{BodyBase64: text, New: "ambiguous"},
		{BodyBase64: text, Status: 204},
		{BodyBase64: base64.StdEncoding.EncodeToString(make([]byte, maxRewriteBodySize+1))},
	} {
		if _, err := parseLocalRule(nil, bad); err == nil {
			t.Fatal("invalid local body accepted")
		}
	}
}
