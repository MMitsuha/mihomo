package rewrite

import (
	"bytes"
	"compress/gzip"
	"io"
	"testing"

	"github.com/metacubex/http"
	C "github.com/metacubex/mihomo/constant"
)

func binaryResponseProgram(t *testing.T, body string) *scriptProgram {
	t.Helper()
	action, ok := C.RewriteTypeMapping["response-js-binary"]
	if !ok {
		t.Fatal("missing binary response action")
	}
	rule, err := ParseRewrite(RawMitmRule{Url: ".*", Action: action, Script: "function rewrite(m) {" + body + "}"})
	if err != nil {
		t.Fatal(err)
	}
	return rule.(*scriptRule).program
}

func TestResponseScriptReceivesForwardedRequest(t *testing.T) {
	req := testScriptRequest(t, "private request body")
	req.Header["x-trace"] = []string{"one", "two"}
	res := &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody}
	program := httpScript(t, `
		if (m.request.url !== m.url || m.request.method !== "POST" || "body" in m.request) throw Error();
		m.headers["X-Copy"] = m.request.headers["X-Trace"];
		return m;
	`)
	outcome, err := rewriteScriptResponse(req, res, program, nil)
	if outcome != outcomeApplied || err != nil || res.Header.Get("X-Copy") != "one" || len(res.Header.Values("X-Copy")) != 2 {
		t.Fatalf("forwarded request context missing, headers %v, outcome %s, error %v", res.Header, outcome, err)
	}
	b, err := io.ReadAll(req.Body)
	if err != nil || string(b) != "private request body" {
		t.Fatalf("read forwarded request: %q, %v", b, err)
	}

	req.Header = nil
	outcome, err = rewriteScriptResponse(req, res, httpScript(t, `m.status = Object.keys(m.request.headers).length === 0 ? 202 : 400; return m`), nil)
	if outcome != outcomeApplied || err != nil || res.StatusCode != 202 {
		t.Fatalf("empty request header map: status %d, outcome %s, error %v", res.StatusCode, outcome, err)
	}
}

func TestResponseScriptsAcceptRequestHeadersWithObsText(t *testing.T) {
	for _, tc := range []struct {
		name    string
		program func(*testing.T, string) *scriptProgram
	}{
		{"text", httpScript},
		{"binary", binaryResponseProgram},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := testScriptRequest(t, "")
			req.Header["x-label"] = []string{"first", "caf\xe9", "最後"}
			res := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/octet-stream"}}, Body: http.NoBody}
			program := tc.program(t, `m.headers["X-Copy"] = m.request.headers["X-Label"]; return m`)
			outcome, err := rewriteScriptResponse(req, res, program, nil)
			if outcome != outcomeApplied || err != nil {
				t.Fatalf("response rewrite with obs-text request header: outcome %s, error %v", outcome, err)
			}
			values := res.Header.Values("X-Copy")
			if len(values) != 3 || values[0] != "first" || values[1] != "caf\uFFFD" || values[2] != "最後" {
				t.Fatalf("request header snapshot received by script: %q", values)
			}
			if req.Header["x-label"][1] != "caf\xe9" {
				t.Fatalf("forwarded header bytes changed: %q", req.Header["x-label"])
			}
		})
	}
}

func TestBinaryResponseScriptWireBody(t *testing.T) {
	original := []byte{0x08, 0xff, 0x01}
	var wire bytes.Buffer
	writer := gzip.NewWriter(&wire)
	if _, err := writer.Write(original); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, script, outcome string
		replaced              bool
		trailers              bool
	}{
		{name: "unchanged", outcome: outcomeUnchanged, script: `return m`},
		{name: "header only", outcome: outcomeApplied, script: `m.headers["X-Changed"] = ["yes"]; return m`},
		{name: "binary replacement", outcome: outcomeApplied, script: `m.bodyBytes = m.bodyBytes.subarray(1); m.headers["X-Changed"] = ["yes"]; return m`, replaced: true},
		{name: "invalid output", outcome: outcomeFailed, script: `m.bodyBytes = "bad"; m.headers["X-Changed"] = ["yes"]; return m`},
		{name: "trailers preclude replacement", outcome: outcomeFailed, script: `m.bodyBytes[0] = 42; m.headers["X-Changed"] = ["yes"]; return m`, trailers: true},
		{name: "status precludes body", outcome: outcomeFailed, script: `m.status = 204; m.headers["X-Changed"] = ["yes"]; return m`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := testScriptRequest(t, "")
			res := &http.Response{
				StatusCode: 200, Header: http.Header{"Content-Encoding": {"gzip"}, "Content-Type": {"application/x-protobuf"}},
				Body: io.NopCloser(bytes.NewReader(wire.Bytes())), ContentLength: -1, TransferEncoding: []string{"chunked"},
			}
			if tc.trailers {
				res.Trailer = http.Header{"X-Trailer": {"end"}}
			}
			outcome, err := rewriteScriptResponse(req, res, binaryResponseProgram(t, tc.script), nil)
			body, readErr := io.ReadAll(res.Body)
			if err != nil || readErr != nil || outcome != tc.outcome || res.StatusCode != 200 || (res.Header.Get("X-Changed") == "yes") != (tc.outcome == outcomeApplied) {
				t.Fatalf("outcome %s, status %v headers %v, error %v/%v", outcome, res.StatusCode, res.Header, err, readErr)
			}
			if tc.replaced {
				if !bytes.Equal(body, []byte{0xff, 1}) || res.ContentLength != 2 || res.Header.Get("Content-Length") != "2" || len(res.TransferEncoding) != 0 || res.Header.Get("Content-Encoding") != "" {
					t.Fatalf("replacement %x framing %+v", body, res)
				}
			} else if !bytes.Equal(body, wire.Bytes()) || res.ContentLength != -1 || len(res.TransferEncoding) != 1 || res.Header.Get("Content-Encoding") != "gzip" {
				t.Fatalf("original wire representation lost: %x framing %+v", body, res)
			}
		})
	}
}

func TestBinaryResponseScriptMediaType(t *testing.T) {
	program := binaryResponseProgram(t, `if (!(m.bodyBytes instanceof Uint8Array)) throw Error(); m.headers["X-Length"] = [String(m.bodyBytes.length)]; return m`)
	for _, tc := range []struct {
		mime     string
		eligible bool
	}{
		{"application/protobuf", true}, {"application/vnd.google.protobuf", true}, {"Application/Octet-Stream; x=1", true}, {"application/vnd.test+protobuf", true},
		{"image/png", false}, {"text/plain", false}, {"application/grpc+proto", false}, {"application/json", false},
	} {
		t.Run(tc.mime, func(t *testing.T) {
			req := testScriptRequest(t, "")
			res := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {tc.mime}}, Body: http.NoBody}
			outcome, err := rewriteScriptResponse(req, res, program, nil)
			if (outcome == outcomeApplied) != tc.eligible || err != nil || (res.Header.Get("X-Length") == "0") != tc.eligible {
				t.Fatalf("empty %q header %v, outcome %s err %v", tc.mime, res.Header, outcome, err)
			}
		})
	}
}
