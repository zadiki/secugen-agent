package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	maxRequestBytes  = 64 << 10
	maxResponseBytes = 16 << 20
)

// Laravel issues Str::random(48); anything else is not a challenge we should sign.
var challengePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

// agent serves SecuGen's WebAPI shape. Captures come from the reader directly (device),
// or, when -upstream is set, from SgiBioSrv (upstream).
type agent struct {
	device   scanner
	upstream *url.URL
	client   *http.Client
	proxy    *httputil.ReverseProxy
	secret   []byte
	origins  map[string]bool // exact origins; with wildcards empty too, any origin is allowed
	wildcard []originPattern // from entries like https://*.example.com
}

// originPattern matches any subdomain of suffix (at any depth) over scheme and port.
type originPattern struct {
	scheme, suffix, port string
}

func newAgent(cfg config, device scanner, secret []byte) (*agent, error) {
	a := &agent{device: device, secret: secret, origins: map[string]bool{}}
	for _, o := range cfg.origins {
		if !strings.Contains(o, "*") {
			a.origins[strings.ToLower(o)] = true
			continue
		}
		u, err := url.Parse(strings.Replace(o, "*.", "wildcard.", 1))
		if err != nil || !strings.HasPrefix(u.Hostname(), "wildcard.") || strings.Count(o, "*") != 1 ||
			(u.Scheme != "http" && u.Scheme != "https") || u.Path != "" {
			return nil, fmt.Errorf("invalid wildcard origin %q (want e.g. https://*.example.com)", o)
		}
		a.wildcard = append(a.wildcard, originPattern{
			scheme: u.Scheme,
			suffix: strings.ToLower(strings.TrimPrefix(u.Hostname(), "wildcard")), // ".example.com"
			port:   u.Port(),
		})
	}
	if cfg.upstream == "" {
		if device == nil {
			return nil, errors.New("no fingerprint reader and no -upstream")
		}
		return a, nil
	}

	upstream, err := url.Parse(cfg.upstream)
	if err != nil || (upstream.Scheme != "http" && upstream.Scheme != "https") || upstream.Host == "" {
		return nil, fmt.Errorf("invalid -upstream %q", cfg.upstream)
	}
	if !isLoopback(upstream.Hostname()) {
		// The capture we sign must come straight from this till's scanner.
		return nil, fmt.Errorf("-upstream must be on loopback, got %q", upstream.Host)
	}

	// SgiBioSrv serves a self-signed certificate; on loopback there is nothing to verify.
	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConnsPerHost: 4,
	}
	a.upstream = upstream
	a.client = &http.Client{Transport: transport, Timeout: 90 * time.Second}
	a.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upstream)
			pr.Out.Host = upstream.Host
		},
		Transport:      transport,
		ModifyResponse: func(res *http.Response) error { stripCORS(res.Header); return nil },
	}
	return a, nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (a *agent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin != "" && !a.originAllowed(origin) {
		writeJSON(w, http.StatusForbidden, agentError("Origin not allowed: "+origin))
		return
	}
	a.setCORS(w, r)

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	switch {
	case r.URL.Path == "/healthz":
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": version, "mode": a.mode()})
	case strings.EqualFold(r.URL.Path, "/SGIFPCapture"):
		a.handleCapture(w, r)
	case a.proxy != nil:
		// Other SecuGen WebAPI calls (SGIMatchScore, ...) pass through unsigned.
		a.proxy.ServeHTTP(w, r)
	default:
		writeJSON(w, http.StatusNotFound, agentError("Not found."))
	}
}

func (a *agent) originAllowed(origin string) bool {
	if len(a.origins) == 0 && len(a.wildcard) == 0 {
		return true
	}
	if a.origins[strings.ToLower(origin)] {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Path != "" || u.User != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	for _, p := range a.wildcard {
		if u.Scheme == p.scheme && u.Port() == p.port &&
			strings.HasSuffix(host, p.suffix) && len(host) > len(p.suffix) {
			return true
		}
	}
	return false
}

func (a *agent) mode() string {
	if a.upstream != nil {
		return "proxy"
	}
	return "native"
}

func (a *agent) setCORS(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	if origin := r.Header.Get("Origin"); origin != "" {
		h.Set("Access-Control-Allow-Origin", origin)
		h.Add("Vary", "Origin")
	}
	h.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	h.Set("Access-Control-Allow-Headers", "Content-Type")
	// Chrome's Private Network Access preflight for a public page calling localhost.
	h.Set("Access-Control-Allow-Private-Network", "true")
	h.Set("Cache-Control", "no-store")
}

func stripCORS(h http.Header) {
	for k := range h {
		if strings.HasPrefix(k, "Access-Control-") {
			h.Del(k)
		}
	}
}

func (a *agent) handleCapture(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	challenge := query.Get("Challenge")
	query.Del("Challenge")

	// SecuGen's own samples POST the parameters as a form body; accept that too.
	var body []byte
	params := query
	if r.Method == http.MethodPost {
		var err error
		body, err = io.ReadAll(io.LimitReader(r.Body, maxRequestBytes))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, agentError("Could not read request."))
			return
		}
		if form, err := url.ParseQuery(string(body)); err == nil {
			if challenge == "" {
				challenge = form.Get("Challenge")
			}
			form.Del("Challenge")
			body = []byte(form.Encode())
			for k, v := range form {
				params[k] = v
			}
		}
	}

	if challenge != "" && !challengePattern.MatchString(challenge) {
		writeJSON(w, http.StatusBadRequest, agentError("Invalid challenge."))
		return
	}

	if a.upstream != nil {
		a.captureUpstream(w, r, query, body, challenge)
		return
	}
	a.captureNative(w, r, params, challenge)
}

func (a *agent) captureNative(w http.ResponseWriter, r *http.Request, params url.Values, challenge string) {
	timeout := intParam(params, "Timeout", 10000, 1, 60000)
	quality := intParam(params, "Quality", 50, 1, 100)

	s, code := a.device.Capture(r.Context(), timeout, quality)
	out := map[string]any{"ErrorCode": code}
	if code != 0 {
		out["ErrorDescription"] = errorDescription(code)
		writeJSON(w, http.StatusOK, out)
		slog.Info("capture", "error_code", code, "challenged", challenge != "")
		return
	}

	image := base64.StdEncoding.EncodeToString(encodeBMP(s.Pixels, s.Width, s.Height, s.DPI))
	out["Manufacturer"] = "SecuGen"
	out["SerialNumber"] = s.Serial
	out["ImageWidth"] = s.Width
	out["ImageHeight"] = s.Height
	out["ImageDPI"] = s.DPI
	out["ImageQuality"] = s.Quality
	if s.NFIQ > 0 {
		out["NFIQ"] = s.NFIQ
	}
	out["BMPBase64"] = image
	if challenge != "" {
		out["Hmac"] = signCapture(a.secret, challenge, image)
	}
	writeJSON(w, http.StatusOK, out)
	slog.Info("capture", "error_code", 0, "quality", s.Quality, "nfiq", s.NFIQ, "challenged", challenge != "", "signed", challenge != "")
}

func intParam(params url.Values, name string, def, min, max int) int {
	n, err := strconv.Atoi(params.Get(name))
	if err != nil {
		return def
	}
	return clamp(n, min, max)
}

func clamp(n, min, max int) int {
	if n < min {
		return min
	}
	if n > max {
		return max
	}
	return n
}

func (a *agent) captureUpstream(w http.ResponseWriter, r *http.Request, query url.Values, body []byte, challenge string) {
	target := *a.upstream
	target.Path = strings.TrimRight(target.Path, "/") + "/SGIFPCapture"
	target.RawQuery = query.Encode()

	req, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), bytes.NewReader(body))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, agentError("Invalid request."))
		return
	}
	// SgiBioSrv applies its own allowed-domain list to these.
	for _, h := range []string{"Origin", "Referer", "Content-Type"} {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}

	res, err := a.client.Do(req)
	if err != nil {
		slog.Warn("SecuGen WebAPI unreachable", "upstream", a.upstream.Host, "error", err)
		writeJSON(w, http.StatusBadGateway, agentError("SecuGen WebAPI service is not running on this till."))
		return
	}
	defer res.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if err != nil || len(raw) > maxResponseBytes {
		writeJSON(w, http.StatusBadGateway, agentError("Unreadable response from SecuGen WebAPI."))
		return
	}

	out, signed := a.sign(raw, challenge)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(res.StatusCode)
	w.Write(out)

	slog.Info("capture", "status", res.StatusCode, "challenged", challenge != "", "signed", signed)
}

// sign adds Hmac to a successful SgiBioSrv capture made for challenge. Anything else is returned untouched.
func (a *agent) sign(raw []byte, challenge string) ([]byte, bool) {
	var capture map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&capture); err != nil {
		return raw, false
	}
	// Only this agent may sign; never forward a signature from upstream.
	_, hadHmac := capture["Hmac"]
	delete(capture, "Hmac")

	image, _ := capture["BMPBase64"].(string)
	code, _ := capture["ErrorCode"].(json.Number)
	if challenge == "" || code.String() != "0" || image == "" {
		if hadHmac {
			return marshal(capture, raw), false
		}
		return raw, false
	}

	capture["Hmac"] = signCapture(a.secret, challenge, image)
	return marshal(capture, raw), true
}

// signCapture matches FingerprintChallengeService::verifyAgentHmac in Laravel.
func signCapture(secret []byte, challenge, image string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(challenge + ":" + image))
	return hex.EncodeToString(mac.Sum(nil))
}

func marshal(v any, fallback []byte) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return fallback
	}
	return buf.Bytes()
}

// agentError uses SecuGen's response shape so the POS shows "Capture failed (error code ...)".
func agentError(message string) map[string]any {
	return map[string]any{"ErrorCode": errAgent, "ErrorDescription": message}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(marshal(v, []byte(`{}`)))
}
