package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testChallenge = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUV"

func newTestAgent(t *testing.T, upstream http.HandlerFunc, origins ...string) *agent {
	t.Helper()
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)
	a, err := newAgent(config{upstream: up.URL, origins: origins}, nil, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func capture(t *testing.T, a *agent, target string, origin string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("response is not JSON: %q", rec.Body.String())
	}
	return rec.Code, body
}

func TestSignsChallengedCapture(t *testing.T) {
	var gotQuery string
	a := newTestAgent(t, func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		w.Header().Set("Access-Control-Allow-Origin", "*")
		io.WriteString(w, `{"ErrorCode":0,"BMPBase64":"Qk0+/a==","ImageWidth":260,"NFIQ":1,"Hmac":"forged"}`)
	})

	code, body := capture(t, a, "/SGIFPCapture?Timeout=10000&TemplateFormat=ANSI&Challenge="+testChallenge, "")
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if strings.Contains(gotQuery, "Challenge") {
		t.Errorf("challenge forwarded upstream: %s", gotQuery)
	}
	// hash_hmac('sha256', challenge . ':' . 'Qk0+/a==', 'secret') in PHP
	want := signCapture([]byte("secret"), testChallenge, "Qk0+/a==")
	if body["Hmac"] != want {
		t.Errorf("Hmac = %v, want %s", body["Hmac"], want)
	}
	if body["BMPBase64"] != "Qk0+/a==" || body["ImageWidth"] != float64(260) {
		t.Errorf("capture fields changed: %v", body)
	}
}

func TestDoesNotSignWithoutChallengeOrOnFailure(t *testing.T) {
	a := newTestAgent(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("Timeout") == "1" {
			io.WriteString(w, `{"ErrorCode":54,"Hmac":"forged"}`)
			return
		}
		io.WriteString(w, `{"ErrorCode":0,"BMPBase64":"Qk0="}`)
	})

	_, body := capture(t, a, "/SGIFPCapture?Timeout=10000", "")
	if _, ok := body["Hmac"]; ok {
		t.Errorf("unchallenged capture was signed")
	}
	_, body = capture(t, a, "/SGIFPCapture?Timeout=1&Challenge="+testChallenge, "")
	if _, ok := body["Hmac"]; ok || body["ErrorCode"] != float64(54) {
		t.Errorf("failed capture: %v", body)
	}
}

func TestRejectsBadChallengeAndOrigin(t *testing.T) {
	a := newTestAgent(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"ErrorCode":0,"BMPBase64":"Qk0="}`)
	}, "https://pos.example.com")

	if code, _ := capture(t, a, "/SGIFPCapture?Challenge=a:b", "https://pos.example.com"); code != http.StatusBadRequest {
		t.Errorf("bad challenge status %d", code)
	}
	if code, _ := capture(t, a, "/SGIFPCapture?Challenge="+testChallenge, "https://evil.example"); code != http.StatusForbidden {
		t.Errorf("foreign origin status %d", code)
	}
	if _, body := capture(t, a, "/SGIFPCapture?Challenge="+testChallenge, "https://pos.example.com"); body["Hmac"] == nil {
		t.Errorf("allowed origin not signed")
	}
}

func TestWildcardOrigins(t *testing.T) {
	a := newTestAgent(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"ErrorCode":0,"BMPBase64":"Qk0="}`)
	}, "https://*.bizwizhosting.com", "https://bizwizhosting.com")

	for origin, want := range map[string]bool{
		"https://acme.bizwizhosting.com":         true,
		"https://pos.acme.bizwizhosting.com":     true,
		"https://ACME.BizwizHosting.com":         true,
		"https://bizwizhosting.com":              true,
		"http://acme.bizwizhosting.com":          false,
		"https://acme.bizwizhosting.com:8443":    false,
		"https://evilbizwizhosting.com":          false,
		"https://bizwizhosting.com.evil.com":     false,
		"https://acme.bizwizhosting.com.evil.io": false,
		"https://.bizwizhosting.com":             false,
	} {
		code, _ := capture(t, a, "/SGIFPCapture?Challenge="+testChallenge, origin)
		if got := code != http.StatusForbidden; got != want {
			t.Errorf("%s: allowed=%v, want %v (status %d)", origin, got, want, code)
		}
	}

	for _, bad := range []string{"https://*bizwizhosting.com", "https://a.*.com", "*.bizwizhosting.com", "https://*.*.com"} {
		if _, err := newAgent(config{upstream: "https://localhost:8443", origins: []string{bad}}, nil, []byte("s")); err == nil {
			t.Errorf("accepted bad pattern %q", bad)
		}
	}
}

func TestUpstreamMustBeLoopback(t *testing.T) {
	if _, err := newAgent(config{upstream: "https://192.168.1.20:8443"}, nil, []byte("s")); err == nil {
		t.Error("remote upstream accepted")
	}
}

type fakeScanner struct {
	code             uint32
	timeout, quality int
}

func (f *fakeScanner) Capture(_ context.Context, timeoutMs, minQuality int) (*scan, uint32) {
	f.timeout, f.quality = timeoutMs, minQuality
	if f.code != 0 {
		return nil, f.code
	}
	pix := make([]byte, 6*3)
	for i := range pix {
		pix[i] = byte(i * 10)
	}
	return &scan{Pixels: pix, Width: 6, Height: 3, DPI: 500, Quality: 80, NFIQ: 2, Serial: "H58200001"}, 0
}

func TestNativeCaptureSigned(t *testing.T) {
	dev := &fakeScanner{}
	a, err := newAgent(config{}, dev, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}

	_, body := capture(t, a, "/SGIFPCapture?Timeout=10000&Quality=50&TemplateFormat=ANSI&Challenge="+testChallenge, "")
	if body["ErrorCode"] != float64(0) || body["ImageWidth"] != float64(6) || body["NFIQ"] != float64(2) {
		t.Fatalf("unexpected capture: %v", body)
	}
	if dev.timeout != 10000 || dev.quality != 50 {
		t.Errorf("device got timeout %d quality %d", dev.timeout, dev.quality)
	}
	image := body["BMPBase64"].(string)
	if body["Hmac"] != signCapture([]byte("secret"), testChallenge, image) {
		t.Errorf("Hmac does not sign BMPBase64")
	}

	bmp, _ := base64.StdEncoding.DecodeString(image)
	le := binary.LittleEndian
	if string(bmp[:2]) != "BM" || le.Uint16(bmp[28:]) != 8 || int(le.Uint32(bmp[2:])) != len(bmp) {
		t.Fatalf("bad BMP header")
	}
	// Bottom-up rows padded to 8 bytes: first stored row is the image's last row (pixels 12..17).
	off := int(le.Uint32(bmp[10:]))
	if bmp[off] != 120 || bmp[off+5] != 170 || bmp[off+2*8] != 0 {
		t.Errorf("pixel rows misplaced: % x", bmp[off:])
	}
}

func TestNativeTimeoutUnsigned(t *testing.T) {
	a, _ := newAgent(config{}, &fakeScanner{code: errTimeout}, []byte("secret"))
	_, body := capture(t, a, "/SGIFPCapture?Timeout=1&Challenge="+testChallenge, "")
	if body["ErrorCode"] != float64(54) || body["Hmac"] != nil || body["BMPBase64"] != nil {
		t.Errorf("timeout response: %v", body)
	}
}

func TestDefaultListen(t *testing.T) {
	if got := parseConfig("run", nil); got.listen[0] != "127.0.0.1:8443" || agentURL(got) != "https://localhost:8443" {
		t.Errorf("native default %v %s", got.listen, agentURL(got))
	}
	if got := parseConfig("run", []string{"-upstream", "https://localhost:8443"}); got.listen[0] != "127.0.0.1:8444" {
		t.Errorf("upstream default %v", got.listen)
	}
	if got := parseConfig("run", []string{"-listen", "127.0.0.1:9000"}); agentURL(got) != "https://localhost:9000" {
		t.Errorf("explicit listen %s", agentURL(got))
	}
}
