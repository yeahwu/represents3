package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func basicAuthHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

type testProxyOption func(*config, *http.Server)

func withConfig(fn func(*config)) testProxyOption {
	return func(cfg *config, _ *http.Server) { fn(cfg) }
}

func withServerHTTP2(h2 *http.HTTP2Config) testProxyOption {
	return func(_ *config, srv *http.Server) { srv.HTTP2 = h2 }
}

func startTestProxy(t *testing.T, allowPrivate bool, opts ...testProxyOption) (*proxyServer, *httptest.Server) {
	t.Helper()
	cfg := config{
		Domains:              []string{"proxy.test.local"},
		ProxyUser:            "alice",
		ProxyPass:            "s3cr#tPass",
		AllowPrivateIPs:      allowPrivate,
		UpstreamDialTimeout:  5 * time.Second,
		TunnelIdleTimeout:    30 * time.Second,
		MaxConcurrentTunnels: 64,
	}
	srv := httptest.NewUnstartedServer(nil)
	srv.EnableHTTP2 = true
	srv.Config.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: 64}
	for _, opt := range opts {
		opt(&cfg, srv.Config)
	}

	ps := newProxyServer(cfg, nil)
	srv.Config.Handler = http.HandlerFunc(ps.handle)
	srv.StartTLS()
	t.Cleanup(func() {
		srv.Close()
		ps.closeActiveTunnels()
		ps.transport.CloseIdleConnections()
	})
	return ps, srv
}

func startTCPListener(t *testing.T, handler func(net.Conn)) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				handler(c)
			}(c)
		}
	}()
	return ln
}

func startFloodUpstream(t *testing.T, chunkSize int) net.Listener {
	t.Helper()
	buf := make([]byte, chunkSize)
	return startTCPListener(t, func(c net.Conn) {
		for {
			if _, err := c.Write(buf); err != nil {
				return
			}
		}
	})
}

func dialH2ClientConn(t *testing.T, addr string, h2Cfg *http.HTTP2Config) *http.ClientConn {
	t.Helper()
	var protos http.Protocols
	protos.SetHTTP2(true)
	tr := &http.Transport{
		Protocols:       &protos,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		HTTP2:           h2Cfg,
	}
	cc, err := tr.NewClientConn(context.Background(), "https", addr)
	if err != nil {
		t.Fatalf("new h2 client conn: %v", err)
	}
	t.Cleanup(func() {
		_ = cc.Close()
		tr.CloseIdleConnections()
	})
	return cc
}

func TestConnectHTTP1Tunnel(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello-over-h1-connect"))
	}))
	defer upstream.Close()

	_, proxySrv := startTestProxy(t, true)
	proxyURL, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatalf("parse proxy url: %v", err)
	}
	proxyURL.User = url.UserPassword("alice", "s3cr#tPass")

	tlsCfg := upstream.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsCfg.InsecureSkipVerify = true
	tlsCfg.NextProtos = []string{"http/1.1"}

	var protos http.Protocols
	protos.SetHTTP1(true)
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: tlsCfg,
			Protocols:       &protos,
		},
	}

	resp, err := client.Get(upstream.URL + "/ping")
	if err != nil {
		t.Fatalf("GET via H1 proxy failed: %v", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "hello-over-h1-connect" {
		t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, string(body))
	}
}

type h2StreamConn struct {
	r io.ReadCloser
	w io.WriteCloser
}

func (c *h2StreamConn) Read(b []byte) (int, error)       { return c.r.Read(b) }
func (c *h2StreamConn) Write(b []byte) (int, error)      { return c.w.Write(b) }
func (c *h2StreamConn) Close() error                     { _ = c.w.Close(); return c.r.Close() }
func (c *h2StreamConn) LocalAddr() net.Addr              { return dummyAddr("local") }
func (c *h2StreamConn) RemoteAddr() net.Addr             { return dummyAddr("remote") }
func (c *h2StreamConn) SetDeadline(time.Time) error      { return nil }
func (c *h2StreamConn) SetReadDeadline(time.Time) error  { return nil }
func (c *h2StreamConn) SetWriteDeadline(time.Time) error { return nil }

type dummyAddr string

func (a dummyAddr) Network() string { return "h2" }
func (a dummyAddr) String() string  { return string(a) }

func TestConnectHTTP2Tunnel(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello-over-h2-connect"))
	}))
	defer upstream.Close()

	_, proxySrv := startTestProxy(t, true)
	h2Conn := dialH2ClientConn(t, proxySrv.Listener.Addr().String(), nil)

	upstreamURL, _ := url.Parse(upstream.URL)
	pr, pw := io.Pipe()

	connectReq := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "https", Host: upstreamURL.Host},
		Host:   upstreamURL.Host,
		Header: http.Header{
			"Proxy-Authorization": []string{basicAuthHeader("alice", "s3cr#tPass")},
		},
		Body: pr,
	}

	connectResp, err := h2Conn.RoundTrip(connectReq)
	if err != nil {
		t.Fatalf("H2 CONNECT RoundTrip failed: %v", err)
	}
	if connectResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from H2 CONNECT, got %d", connectResp.StatusCode)
	}

	streamConn := &h2StreamConn{r: connectResp.Body, w: pw}
	innerTLS := tls.Client(streamConn, &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"http/1.1"},
	})
	if err := innerTLS.Handshake(); err != nil {
		t.Fatalf("inner TLS handshake over H2 tunnel failed: %v", err)
	}
	defer innerTLS.Close()

	if _, err := fmt.Fprintf(innerTLS, "GET /test HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", upstreamURL.Host); err != nil {
		t.Fatalf("write inner HTTP request: %v", err)
	}

	innerResp, err := http.ReadResponse(bufio.NewReader(innerTLS), nil)
	if err != nil {
		t.Fatalf("read inner HTTP response: %v", err)
	}
	defer innerResp.Body.Close()

	body, _ := io.ReadAll(innerResp.Body)
	if innerResp.StatusCode != http.StatusOK || string(body) != "hello-over-h2-connect" {
		t.Fatalf("unexpected inner response: status=%d body=%q", innerResp.StatusCode, string(body))
	}
}

func TestHTTPForwardingAndSecurity(t *testing.T) {
	var seenProxyAuth atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenProxyAuth.Store(r.Header.Get("Proxy-Authorization"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("plain-http-ok"))
	}))
	defer upstream.Close()

	_, proxySrv := startTestProxy(t, true)
	client := proxySrv.Client()

	t.Run("direct origin scan returns 404 instead of 407", func(t *testing.T) {
		for _, host := range []string{"proxy.test.local", ":443"} {
			req, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/", nil)
			req.Host = host
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("origin request (%s) failed: %v", host, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("expected 404 camouflage for direct origin request (%s), got %d", host, resp.StatusCode)
			}
		}
	})

	t.Run("Authorization header is not accepted as proxy auth", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodConnect, proxySrv.URL, nil)
		req.Host = "example.com:443"
		req.Header.Set("Authorization", basicAuthHeader("alice", "s3cr#tPass"))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("expected 407 when only Authorization is set, got %d", resp.StatusCode)
		}
	})

	t.Run("CONNECT to self host or malformed host returns 400 even when tunnelSem is full", func(t *testing.T) {
		_, fullProxy := startTestProxy(t, true, withConfig(func(c *config) {
			c.MaxConcurrentTunnels = 1
		}))
		ln := startTCPListener(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
		cc := dialH2ClientConn(t, fullProxy.Listener.Addr().String(), nil)
		pr, pw := io.Pipe()
		defer pw.Close()

		holdResp, err := cc.RoundTrip(&http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Scheme: "https", Host: ln.Addr().String()},
			Host:   ln.Addr().String(),
			Header: http.Header{"Proxy-Authorization": []string{basicAuthHeader("alice", "s3cr#tPass")}},
			Body:   pr,
		})
		if err != nil || holdResp.StatusCode != http.StatusOK {
			t.Fatalf("hold tunnel failed: err=%v resp=%v", err, holdResp)
		}
		defer holdResp.Body.Close()

		for _, badTarget := range []string{"proxy.test.local:443", "PROXY.TEST.LOCAL.:443", "example.com:99999"} {
			req, _ := http.NewRequest(http.MethodConnect, fullProxy.URL, http.NoBody)
			req.Host = badTarget
			req.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "s3cr#tPass"))
			resp, err := fullProxy.Client().Do(req)
			if err != nil {
				t.Fatalf("CONNECT check (%s) failed: %v", badTarget, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("expected 400 for invalid/loop CONNECT (%s) before tunnelSem, got %d", badTarget, resp.StatusCode)
			}
		}
	})

	t.Run("HTTP/2 plain HTTP forwarding strips Proxy-Authorization and rejects bad port", func(t *testing.T) {
		upstreamURL, _ := url.Parse(upstream.URL)
		req, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/hello", nil)
		req.Host = upstreamURL.Host
		req.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "s3cr#tPass"))

		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("H2 HTTP proxy request failed: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || string(body) != "plain-http-ok" {
			t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, string(body))
		}
		if got, _ := seenProxyAuth.Load().(string); got != "" {
			t.Fatalf("Proxy-Authorization leaked to upstream: %q", got)
		}

		badPortReq, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/hello", nil)
		badPortReq.Host = "example.com:99999"
		badPortReq.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "s3cr#tPass"))
		badResp, err := client.Do(badPortReq)
		if err != nil {
			t.Fatalf("bad port request failed: %v", err)
		}
		badResp.Body.Close()
		if badResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid H2 Host port, got %d", badResp.StatusCode)
		}
	})
}

func TestSSRFProtection(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"::1",
		"::",
		"::127.0.0.1",
		"::169.254.169.254",
		"::ffff:127.0.0.1",
		"0.0.0.0",
		"0.0.0.1",
		"10.0.0.1",
		"172.16.5.4",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.1.1",
		"192.88.99.1",
		"198.18.0.1",
		"255.255.255.255",
		"64:ff9b::7f00:1",
		"100::1",
		"2001::1",
		"2001:2::1",
		"2001:10::1",
		"2001:20::1",
		"2001:db8::1",
		"2002:7f00:1::",
		"3fff::1",
		"5f00::1",
		"fc00::1",
		"fd12:3456::1",
		"fe80::1",
		"fec0::1",
		"ff02::1",
		"::ffff:0:127.0.0.1",
	}
	for _, raw := range blocked {
		ip := netip.MustParseAddr(raw)
		if !isBlockedTargetIP(ip) {
			t.Errorf("expected IP %s to be blocked", raw)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"2606:4700:4700::1111",
		"2001:4860:4860::8888",
		"2001:1::1",
	}
	for _, raw := range allowed {
		ip := netip.MustParseAddr(raw)
		if isBlockedTargetIP(ip) {
			t.Errorf("expected public IP %s to be allowed", raw)
		}
	}

	localUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer localUpstream.Close()

	_, proxySrv := startTestProxy(t, false)
	localURL, _ := url.Parse(localUpstream.URL)

	req, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/", nil)
	req.Host = localURL.Host
	req.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "s3cr#tPass"))

	resp, err := proxySrv.Client().Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway for blocked loopback target, got %d", resp.StatusCode)
	}
}

func TestAuthRateLimiter(t *testing.T) {
	lim := newAuthLimiter()
	now := time.Now()
	ip := "203.0.113.9:51234"

	for i := 0; i < authMaxFailures-1; i++ {
		if lim.recordFailure(ip, now) {
			t.Fatalf("blocked prematurely at attempt %d", i+1)
		}
	}
	if !lim.recordFailure(ip, now) {
		t.Fatal("expected IP to become blocked at authMaxFailures")
	}
	if !lim.isBlocked("203.0.113.9:60000", now.Add(1*time.Minute)) {
		t.Fatal("expected IP to remain blocked within penalty window")
	}
	if lim.isBlocked(ip, now.Add(authBlockPenalty+time.Second)) {
		t.Fatal("expected block to expire after penalty window")
	}

	afterPenalty := now.Add(authBlockPenalty + time.Second)
	if lim.recordFailure(ip, afterPenalty) {
		t.Fatal("expected first failure after penalty expiry not to immediately re-block")
	}

	for i := 1; i < authMaxFailures; i++ {
		addr := fmt.Sprintf("[2001:db8:abcd:1234::%x]:40000", i)
		if lim.recordFailure(addr, now) {
			t.Fatalf("IPv6 /64 blocked prematurely at attempt %d", i)
		}
	}
	if !lim.recordFailure("[2001:db8:abcd:1234::ffff]:40000", now) {
		t.Fatal("expected IPv6 /64 rotation to become blocked at authMaxFailures")
	}
	if !lim.isBlocked("[2001:db8:abcd:1234::9999]:50000", now.Add(30*time.Second)) {
		t.Fatal("expected rotated IPv6 in same /64 to be blocked")
	}

	t.Run("single-attempt IP flood cannot evict active bans", func(t *testing.T) {
		guard := newAuthLimiter()
		bannedIP := "198.51.100.42:12345"
		for i := 0; i < authMaxFailures; i++ {
			guard.recordFailure(bannedIP, now)
		}
		if !guard.isBlocked(bannedIP, now.Add(10*time.Second)) {
			t.Fatal("precondition: bannedIP must be blocked")
		}

		// Flood 3x total table capacity with 1-failure distinct /64 subnets.
		for i := 0; i < authMaxEntries*3; i++ {
			floodAddr := fmt.Sprintf("[2001:db8:feed:%x::1]:50000", i)
			guard.recordFailure(floodAddr, now.Add(5*time.Second))
		}

		if !guard.isBlocked(bannedIP, now.Add(20*time.Second)) {
			t.Fatal("active ban was evicted by unblocked IP flood")
		}
	})
}

func TestNormalizeConnectTarget(t *testing.T) {
	cases := map[string]string{
		"example.com":        "example.com:443",
		"example.com:8443":   "example.com:8443",
		"example.com:00443":  "example.com:443",
		"[2001:db8::1]":      "[2001:db8::1]:443",
		"[2001:db8::1]:8443": "[2001:db8::1]:8443",
		"2001:db8::1":        "[2001:db8::1]:443",
	}
	for in, want := range cases {
		got, err := normalizeConnectTarget(in)
		if err != nil || got != want {
			t.Errorf("normalizeConnectTarget(%q) = (%q, %v), want (%q, nil)", in, got, err, want)
		}
	}
	invalid := []string{
		"",
		":443",
		"bad:host:port",
		"example.com:0",
		"example.com:65536",
		"example.com:99999",
		"example.com:abc",
		"example.com:+443",
		"user@example.com:443",
		"example.com/path",
		"[example.com]",
		"[example.com]:443",
		"[127.0.0.1]",
		"[127.0.0.1]:443",
		"[[2001:db8::1]]",
		"[2001:db8::1",
		"example.com?foo=1",
		"example.com#frag",
		"example.com:443?foo=1",
	}
	for _, in := range invalid {
		if got, err := normalizeConnectTarget(in); err == nil {
			t.Errorf("normalizeConnectTarget(%q) = %q, expected error", in, got)
		}
	}
}

func TestNewLogger(t *testing.T) {
	t.Run("json format and debug level", func(t *testing.T) {
		var buf bytes.Buffer
		l, err := newLogger("debug", "json", true, &buf)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		l.Debug("hello", "k", "v")
		out := buf.String()
		if !strings.Contains(out, `"msg":"hello"`) || !strings.Contains(out, `"source"`) {
			t.Fatalf("unexpected log output: %s", out)
		}
	})

	t.Run("text format and warning alias", func(t *testing.T) {
		var buf bytes.Buffer
		l, err := newLogger("warning", "text", false, &buf)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		l.Info("should be filtered")
		l.Warn("should appear")
		out := buf.String()
		if strings.Contains(out, "should be filtered") {
			t.Fatalf("expected info log to be filtered, got: %s", out)
		}
		if !strings.Contains(out, "should appear") {
			t.Fatalf("expected warn log, got: %s", out)
		}
	})

	t.Run("invalid level and format", func(t *testing.T) {
		if _, err := newLogger("verbose", "text", false, nil); err == nil {
			t.Fatal("expected error for invalid level")
		}
		if _, err := newLogger("info", "xml", false, nil); err == nil {
			t.Fatal("expected error for invalid format")
		}
	})
}

func TestLoadEnvFileAndValidation(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, "proxy.env")
	content := strings.Join([]string{
		"\uFEFF# Comment line",
		"export TEST_ENV_DOMAIN=proxy.yourdomain.com # inline comment",
		"TEST_ENV_PASS=Strong#Pass#123 # keep hashes inside password",
		`TEST_ENV_QUOTED="value with # and spaces"`,
		"TEST_ENV_SINGLE='literal $HOME #1'",
		"TEST_ENV_OVERRIDE=from_file",
	}, "\n")

	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write env file: %v", err)
	}

	t.Setenv("TEST_ENV_OVERRIDE", "from_process")
	t.Cleanup(func() {
		for _, k := range []string{"TEST_ENV_DOMAIN", "TEST_ENV_PASS", "TEST_ENV_QUOTED", "TEST_ENV_SINGLE"} {
			_ = os.Unsetenv(k)
		}
	})

	if err := loadEnvFile(envPath); err != nil {
		t.Fatalf("loadEnvFile failed: %v", err)
	}

	if got := os.Getenv("TEST_ENV_DOMAIN"); got != "proxy.yourdomain.com" {
		t.Errorf("TEST_ENV_DOMAIN = %q", got)
	}
	if got := os.Getenv("TEST_ENV_PASS"); got != "Strong#Pass#123" {
		t.Errorf("TEST_ENV_PASS = %q", got)
	}
	if got := os.Getenv("TEST_ENV_QUOTED"); got != "value with # and spaces" {
		t.Errorf("TEST_ENV_QUOTED = %q", got)
	}
	if got := os.Getenv("TEST_ENV_SINGLE"); got != "literal $HOME #1" {
		t.Errorf("TEST_ENV_SINGLE = %q", got)
	}
	if got := os.Getenv("TEST_ENV_OVERRIDE"); got != "from_process" {
		t.Errorf("expected process env precedence, got %q", got)
	}

	cfg := config{
		Domains:              []string{"proxy.yourdomain.com"},
		UpstreamDialTimeout:  5 * time.Second,
		MaxConcurrentTunnels: 10,
	}
	if err := cfg.validate(); err == nil {
		t.Fatal("expected error when credentials are empty and ALLOW_NO_AUTH is false")
	}
	cfg.AllowNoAuth = true
	if err := cfg.validate(); err != nil {
		t.Fatalf("expected valid config with AllowNoAuth=true, got %v", err)
	}
}

func TestConfigStrictValidation(t *testing.T) {
	t.Run("parseEnvValue rejects trailing chars after quotes but allows comments", func(t *testing.T) {
		if got, err := parseEnvValue(`"hello" # trailing comment`); err != nil || got != "hello" {
			t.Fatalf("got (%q, %v), want (\"hello\", nil)", got, err)
		}
		if got, err := parseEnvValue(`'hello' # trailing comment`); err != nil || got != "hello" {
			t.Fatalf("got (%q, %v), want (\"hello\", nil)", got, err)
		}
		if _, err := parseEnvValue(`"abc"def"`); err == nil {
			t.Fatal("expected error for trailing chars after double quote")
		}
		if _, err := parseEnvValue(`'abc'def'`); err == nil {
			t.Fatal("expected error for trailing chars after single quote")
		}
	})

	t.Run("boolEnv rejects invalid boolean typos", func(t *testing.T) {
		t.Setenv("TEST_BOOL_VALID", "Yes")
		if got, err := boolEnv("TEST_BOOL_VALID", false); err != nil || !got {
			t.Fatalf("got (%v, %v), want (true, nil)", got, err)
		}
		t.Setenv("TEST_BOOL_FALSE", "off")
		if got, err := boolEnv("TEST_BOOL_FALSE", true); err != nil || got {
			t.Fatalf("got (%v, %v), want (false, nil)", got, err)
		}
		t.Setenv("TEST_BOOL_TYPO", "ture")
		if _, err := boolEnv("TEST_BOOL_TYPO", false); err == nil {
			t.Fatal("expected error for invalid boolean typo")
		}
	})

	t.Run("parseDomains normalizes and rejects URLs or malformed entries", func(t *testing.T) {
		got, err := parseDomains("Proxy.Example.Com., proxy.example.com:443, sub.example.com")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(got) != 2 || got[0] != "proxy.example.com" || got[1] != "sub.example.com" {
			t.Fatalf("unexpected normalized domains: %v", got)
		}
		for _, bad := range []string{
			":443",
			"https://proxy.example.com",
			"http://proxy.example.com:8443",
			"proxy.example.com/path",
			"user@proxy.example.com",
			"proxy.example.com:99999",
		} {
			if parsed, err := parseDomains(bad); err == nil {
				t.Fatalf("expected error for %q, got %v", bad, parsed)
			}
		}
	})

	t.Run("validate rejects colon in PROXY_USER and reserved ACME_EMAIL", func(t *testing.T) {
		base := config{
			Domains:              []string{"proxy.yourdomain.com"},
			ProxyUser:            "alice",
			ProxyPass:            "pass",
			UpstreamDialTimeout:  5 * time.Second,
			MaxConcurrentTunnels: 10,
		}

		badUser := base
		badUser.ProxyUser = "bad:user"
		if err := badUser.validate(); err == nil {
			t.Fatal("expected error for colon in PROXY_USER")
		}

		for _, email := range []string{"admin@example.com", "ops@sub.example.org", "not-an-email", "a @b.com"} {
			badEmail := base
			badEmail.AcmeEmail = email
			if err := badEmail.validate(); err == nil {
				t.Fatalf("expected error for invalid ACME_EMAIL %q", email)
			}
		}

		goodEmail := base
		goodEmail.AcmeEmail = "ops@yourdomain.com"
		if err := goodEmail.validate(); err != nil {
			t.Fatalf("expected valid ACME_EMAIL, got %v", err)
		}
	})

	t.Run("ensureWritableDir verifies directory creation and write permissions", func(t *testing.T) {
		writable := filepath.Join(t.TempDir(), "nested", "cert-cache")
		if err := ensureWritableDir(writable); err != nil {
			t.Fatalf("expected writable dir to succeed, got %v", err)
		}
		if err := ensureWritableDir(""); err == nil {
			t.Fatal("expected empty dir to fail")
		}
		if os.Geteuid() != 0 {
			roDir := filepath.Join(t.TempDir(), "readonly")
			if err := os.MkdirAll(roDir, 0o500); err != nil {
				t.Fatalf("mkdir readonly: %v", err)
			}
			t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })
			if err := ensureWritableDir(roDir); err == nil {
				t.Fatal("expected read-only CERT_CACHE_DIR to fail")
			}
		}
	})
}

func TestTransportAndDialerDefaults(t *testing.T) {
	ps := newProxyServer(config{
		Domains:              []string{"proxy.test.local"},
		AllowNoAuth:          true,
		UpstreamDialTimeout:  5 * time.Second,
		MaxConcurrentTunnels: 16,
	}, nil)
	defer ps.transport.CloseIdleConnections()

	if !ps.dialer.MultipathTCP() {
		t.Fatal("expected outbound dialer MultipathTCP to be enabled")
	}
	if ps.transport.HTTP2 == nil {
		t.Fatal("expected client HTTP2 config to be initialized")
	}
	if ps.transport.HTTP2.MaxReceiveBufferPerConnection != 0 {
		t.Fatalf("expected client HTTP2 MaxReceiveBufferPerConnection=0 (use Go 1 GiB default), got %d",
			ps.transport.HTTP2.MaxReceiveBufferPerConnection)
	}
	if srvH2 := newHTTP2Config(true); srvH2.MaxReceiveBufferPerConnection != h2ConnRecvWindow {
		t.Fatalf("expected server HTTP2 MaxReceiveBufferPerConnection=%d, got %d",
			h2ConnRecvWindow, srvH2.MaxReceiveBufferPerConnection)
	}
}

func TestDNSCacheSingleflightAndFailoverInvalidation(t *testing.T) {
	ln1 := startTCPListener(t, func(c net.Conn) { _, _ = c.Write([]byte("ok-1")) })
	port1 := ln1.Addr().(*net.TCPAddr).Port

	var lookups atomic.Int32
	ps := newProxyServer(config{
		Domains:              []string{"proxy.test.local"},
		AllowNoAuth:          true,
		AllowPrivateIPs:      true,
		UpstreamDialTimeout:  2 * time.Second,
		MaxConcurrentTunnels: 32,
	}, nil)
	ps.dns = newDNSCache(func(ctx context.Context, host string) ([]netip.Addr, error) {
		time.Sleep(15 * time.Millisecond) // widen window to verify singleflight coalescing
		lookups.Add(1)
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	})
	defer ps.transport.CloseIdleConnections()

	target := fmt.Sprintf("upstream.example.test:%d", port1)
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := ps.dialUpstream(context.Background(), "tcp", target)
			if err != nil {
				errs <- err
				return
			}
			data, _ := io.ReadAll(c)
			_ = c.Close()
			if string(data) != "ok-1" {
				errs <- fmt.Errorf("unexpected payload %q", string(data))
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent dialUpstream failed: %v", err)
	}

	if got := lookups.Load(); got != 1 {
		t.Fatalf("expected singleflight+cache to issue 1 A lookup across 16 concurrent dials, got %d", got)
	}

	// Subsequent dial hits memory cache without another DNS query.
	c, err := ps.dialUpstream(context.Background(), "tcp", target)
	if err != nil {
		t.Fatalf("cached dial failed: %v", err)
	}
	_ = c.Close()
	if got := lookups.Load(); got != 1 {
		t.Fatalf("expected cached dial to issue 0 extra lookups, got %d", got)
	}

	// Simulate upstream failure on cached port/IP: closing ln1 triggers cache invalidation & re-lookup.
	_ = ln1.Close()
	_, _ = ps.dialUpstream(context.Background(), "tcp", target)
	if got := lookups.Load(); got < 2 {
		t.Fatalf("expected failed cached connect to invalidate cache and re-lookup, got %d lookups", got)
	}
}

func TestMissingAuthHeaderDoesNotTriggerRateLimit(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)

	_, proxySrv := startTestProxy(t, true)
	client := proxySrv.Client()

	for i := 0; i < authMaxFailures+5; i++ {
		req, _ := http.NewRequest(http.MethodConnect, proxySrv.URL, nil)
		req.Host = "example.com:443"
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("probe %d: %v", i, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("expected 407 on unauthenticated probe %d, got %d", i, resp.StatusCode)
		}
	}

	req, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/", nil)
	req.Host = u.Host
	req.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "s3cr#tPass"))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("authenticated request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with valid credentials after unauthenticated probes, got %d", resp.StatusCode)
	}

	for i := 0; i < authMaxFailures; i++ {
		badReq, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/", nil)
		badReq.Host = u.Host
		badReq.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "wrong-pass"))
		badResp, err := client.Do(badReq)
		if err != nil {
			t.Fatalf("bad auth attempt %d: %v", i, err)
		}
		badResp.Body.Close()
	}

	blockedReq, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/", nil)
	blockedReq.Host = u.Host
	blockedReq.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "wrong-pass"))
	blockedResp, err := client.Do(blockedReq)
	if err != nil {
		t.Fatalf("blocked request failed: %v", err)
	}
	blockedResp.Body.Close()
	if blockedResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after repeated bad credentials, got %d", blockedResp.StatusCode)
	}
}

func TestHTTP2ForwardingPreservesEscapedPath(t *testing.T) {
	var gotURI string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURI = r.RequestURI
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)

	_, proxySrv := startTestProxy(t, true)
	targetPath := "/api/v1/a%2Fb%20c?key=1%2F2"
	req, _ := http.NewRequest(http.MethodGet, proxySrv.URL+targetPath, nil)
	req.Host = u.Host
	req.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "s3cr#tPass"))

	resp, err := proxySrv.Client().Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if gotURI != targetPath {
		t.Fatalf("expected upstream RequestURI %q, got %q", targetPath, gotURI)
	}
}

func TestShutdownUnblocksStalledH2Tunnel(t *testing.T) {
	ln := startFloodUpstream(t, 64*1024)
	ps, proxySrv := startTestProxy(t, true)
	cc := dialH2ClientConn(t, proxySrv.Listener.Addr().String(), nil)

	pr, pw := io.Pipe()
	defer pw.Close()

	resp, err := cc.RoundTrip(&http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "https", Host: ln.Addr().String()},
		Host:   ln.Addr().String(),
		Header: http.Header{"Proxy-Authorization": []string{basicAuthHeader("alice", "s3cr#tPass")}},
		Body:   pr,
	})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("connect failed: err=%v resp=%v", err, resp)
	}

	time.Sleep(250 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	done := make(chan struct{})
	go func() {
		ps.shutdown(ctx, proxySrv.Config)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = cc.Close()
		<-done
		t.Fatal("shutdown hung on stalled H2 tunnel")
	}
}

func TestTunnelWriteIdleTimeout(t *testing.T) {
	for _, tc := range []struct {
		name      string
		chunkSize int
	}{
		{name: "large_64k_chunks", chunkSize: 64 * 1024},
		{name: "small_1k_chunks_via_bufio_flush", chunkSize: 1024},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln := startFloodUpstream(t, tc.chunkSize)
			smallWin := &http.HTTP2Config{
				MaxConcurrentStreams:          16,
				MaxReceiveBufferPerConnection: 64 * 1024,
				MaxReceiveBufferPerStream:     64 * 1024,
			}
			ps, srv := startTestProxy(t, true,
				withConfig(func(c *config) {
					c.TunnelIdleTimeout = 200 * time.Millisecond
					c.MaxConcurrentTunnels = 1
				}),
				withServerHTTP2(smallWin),
			)
			cc := dialH2ClientConn(t, srv.Listener.Addr().String(), &http.HTTP2Config{
				MaxReceiveBufferPerConnection: 64 * 1024,
				MaxReceiveBufferPerStream:     64 * 1024,
			})

			pr, pw := io.Pipe()
			defer pw.Close()

			resp, err := cc.RoundTrip(&http.Request{
				Method: http.MethodConnect,
				URL:    &url.URL{Scheme: "https", Host: ln.Addr().String()},
				Host:   ln.Addr().String(),
				Header: http.Header{"Proxy-Authorization": []string{basicAuthHeader("alice", "s3cr#tPass")}},
				Body:   pr,
			})
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("connect failed: err=%v resp=%v", err, resp)
			}

			deadline := time.Now().Add(3 * time.Second)
			for len(ps.tunnelSem) > 0 && time.Now().Before(deadline) {
				time.Sleep(25 * time.Millisecond)
			}
			if len(ps.tunnelSem) != 0 {
				t.Fatal("stalled H2 tunnel was not reclaimed after write idle timeout")
			}
		})
	}
}

func TestConcurrentConnectDuringShutdownRace(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)

	ps, proxySrv := startTestProxy(t, true)
	client := proxySrv.Client()

	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				req, _ := http.NewRequest(http.MethodConnect, proxySrv.URL, http.NoBody)
				req.Host = u.Host
				req.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "s3cr#tPass"))
				resp, err := client.Do(req)
				if err == nil {
					resp.Body.Close()
				}
			}
		}()
	}

	time.Sleep(10 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	ps.waitTunnels(ctx)
	wg.Wait()

	req, _ := http.NewRequest(http.MethodConnect, proxySrv.URL, http.NoBody)
	req.Host = u.Host
	req.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "s3cr#tPass"))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("post-shutdown request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 after closing, got %d", resp.StatusCode)
	}
}

func TestConnectHTTP2DownlinkEOFReturnsImmediately(t *testing.T) {
	ln := startTCPListener(t, func(c net.Conn) {
		_, _ = c.Write([]byte("eof-delimited-payload"))
	})

	_, proxySrv := startTestProxy(t, true)
	cc := dialH2ClientConn(t, proxySrv.Listener.Addr().String(), nil)

	pr, pw := io.Pipe()
	defer pw.Close()

	start := time.Now()
	resp, err := cc.RoundTrip(&http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "https", Host: ln.Addr().String()},
		Host:   ln.Addr().String(),
		Header: http.Header{"Proxy-Authorization": []string{basicAuthHeader("alice", "s3cr#tPass")}},
		Body:   pr,
	})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("H2 CONNECT failed: err=%v resp=%v", err, resp)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read H2 tunnel body: %v", err)
	}
	if string(body) != "eof-delimited-payload" {
		t.Fatalf("unexpected payload: %q", string(body))
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("H2 downlink EOF stalled for %v (expected immediate END_STREAM)", elapsed)
	}
}

func TestHTTP1PlainProxyAndSchemeValidation(t *testing.T) {
	var seenProxyAuth atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenProxyAuth.Store(r.Header.Get("Proxy-Authorization"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("h1-plain-ok"))
	}))
	defer upstream.Close()

	_, proxySrv := startTestProxy(t, true)
	proxyURL, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatalf("parse proxy url: %v", err)
	}
	proxyURL.User = url.UserPassword("alice", "s3cr#tPass")

	var protos http.Protocols
	protos.SetHTTP1(true)
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}},
			Protocols:       &protos,
		},
	}

	resp, err := client.Get(upstream.URL + "/plain")
	if err != nil {
		t.Fatalf("H1 plain HTTP proxy failed: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != "h1-plain-ok" {
		t.Fatalf("unexpected response: status=%d body=%q err=%v", resp.StatusCode, string(body), err)
	}
	if got, _ := seenProxyAuth.Load().(string); got != "" {
		t.Fatalf("Proxy-Authorization leaked to upstream: %q", got)
	}

	rawConn, err := tls.Dial("tcp", proxySrv.Listener.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("tls dial proxy: %v", err)
	}
	defer rawConn.Close()
	br := bufio.NewReader(rawConn)

	for _, targetURL := range []string{
		"ftp://example.com/file",
		"https://example.com/no-mitm",
		"http://proxy.test.local/loop",
		"http://:80/empty-host",
		"http://user:pass@example.com/userinfo",
		"http://example.com:99999/bad-port",
	} {
		_, err := fmt.Fprintf(rawConn, "GET %s HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: %s\r\n\r\n",
			targetURL, basicAuthHeader("alice", "s3cr#tPass"))
		if err != nil {
			t.Fatalf("write request (%s): %v", targetURL, err)
		}
		rawResp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("read response (%s): %v", targetURL, err)
		}
		_, _ = io.Copy(io.Discard, rawResp.Body)
		rawResp.Body.Close()
		if rawResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d", targetURL, rawResp.StatusCode)
		}
	}
}

func TestWebSocketUpgradeTunnelLimitsAndShutdown(t *testing.T) {
	wsUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "expected upgrade", http.StatusBadRequest)
			return
		}
		conn, bufrw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = bufrw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_ = bufrw.Flush()
		_, _ = io.Copy(conn, bufrw)
	}))
	defer wsUpstream.Close()

	ps, proxySrv := startTestProxy(t, true, withConfig(func(c *config) {
		c.MaxConcurrentTunnels = 1
		c.TunnelIdleTimeout = 200 * time.Millisecond
	}))

	dialUpgrade := func() (*tls.Conn, *http.Response) {
		t.Helper()
		conn, err := tls.Dial("tcp", proxySrv.Listener.Addr().String(), &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"http/1.1"},
		})
		if err != nil {
			t.Fatalf("tls dial proxy: %v", err)
		}
		_, err = fmt.Fprintf(conn,
			"GET %s/ws HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
			wsUpstream.URL, strings.TrimPrefix(wsUpstream.URL, "http://"), basicAuthHeader("alice", "s3cr#tPass"),
		)
		if err != nil {
			conn.Close()
			t.Fatalf("write upgrade: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			conn.Close()
			t.Fatalf("read upgrade resp: %v", err)
		}
		return conn, resp
	}

	c1, r1 := dialUpgrade()
	defer c1.Close()
	if r1.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 Switching Protocols, got %d", r1.StatusCode)
	}

	// Second concurrent WebSocket upgrade should hit MaxConcurrentTunnels (503).
	c2, r2 := dialUpgrade()
	c2.Close()
	if r2.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when WebSocket upgrades exceed MaxConcurrentTunnels, got %d", r2.StatusCode)
	}

	// Idle watchdog should reclaim silent WebSocket upgrade within TunnelIdleTimeout.
	deadline := time.Now().Add(2 * time.Second)
	for len(ps.tunnelSem) > 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if len(ps.tunnelSem) != 0 {
		t.Fatal("silent WebSocket upgrade was not reclaimed after TunnelIdleTimeout")
	}

	// Active WebSocket upgrade must also be forcefully closed when shutdown times out.
	psLong, srvLong := startTestProxy(t, true, withConfig(func(c *config) {
		c.TunnelIdleTimeout = 30 * time.Second
	}))
	c3Conn, err := tls.Dial("tcp", srvLong.Listener.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("tls dial srvLong: %v", err)
	}
	defer c3Conn.Close()
	_, _ = fmt.Fprintf(c3Conn,
		"GET %s/ws HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		wsUpstream.URL, strings.TrimPrefix(wsUpstream.URL, "http://"), basicAuthHeader("alice", "s3cr#tPass"),
	)
	r3, err := http.ReadResponse(bufio.NewReader(c3Conn), nil)
	if err != nil || r3.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("srvLong upgrade failed: err=%v resp=%v", err, r3)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		psLong.shutdown(ctx, srvLong.Config)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown hung on active WebSocket upgrade")
	}
	if len(psLong.tunnelSem) != 0 {
		t.Fatalf("expected WebSocket tunnel slot released after shutdown, got %d", len(psLong.tunnelSem))
	}
}

func TestMaxConcurrentTunnelsLimit(t *testing.T) {
	ln := startTCPListener(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	_, srv := startTestProxy(t, true, withConfig(func(c *config) {
		c.TunnelIdleTimeout = 5 * time.Second
		c.MaxConcurrentTunnels = 1
	}))

	cc := dialH2ClientConn(t, srv.Listener.Addr().String(), nil)
	pr1, pw1 := io.Pipe()
	defer pw1.Close()

	resp1, err := cc.RoundTrip(&http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "https", Host: ln.Addr().String()},
		Host:   ln.Addr().String(),
		Header: http.Header{"Proxy-Authorization": []string{basicAuthHeader("alice", "s3cr#tPass")}},
		Body:   pr1,
	})
	if err != nil || resp1.StatusCode != http.StatusOK {
		t.Fatalf("first CONNECT failed: err=%v resp=%v", err, resp1)
	}
	defer resp1.Body.Close()

	resp2, err := cc.RoundTrip(&http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "https", Host: ln.Addr().String()},
		Host:   ln.Addr().String(),
		Header: http.Header{"Proxy-Authorization": []string{basicAuthHeader("alice", "s3cr#tPass")}},
		Body:   http.NoBody,
	})
	if err != nil {
		t.Fatalf("second CONNECT failed: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when max concurrent tunnels reached, got %d", resp2.StatusCode)
	}
}

func TestTunnelReadIdleTimeoutAndDisabled(t *testing.T) {
	ln := startTCPListener(t, func(c net.Conn) {
		buf := make([]byte, 64)
		for {
			n, err := c.Read(buf)
			if n > 0 {
				_, _ = c.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	})

	t.Run("silent tunnel reclaimed on idle timeout", func(t *testing.T) {
		ps, srv := startTestProxy(t, true, withConfig(func(c *config) {
			c.TunnelIdleTimeout = 150 * time.Millisecond
			c.MaxConcurrentTunnels = 1
		}))

		cc := dialH2ClientConn(t, srv.Listener.Addr().String(), nil)
		pr, pw := io.Pipe()
		defer pw.Close()

		resp, err := cc.RoundTrip(&http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Scheme: "https", Host: ln.Addr().String()},
			Host:   ln.Addr().String(),
			Header: http.Header{"Proxy-Authorization": []string{basicAuthHeader("alice", "s3cr#tPass")}},
			Body:   pr,
		})
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT failed: err=%v resp=%v", err, resp)
		}
		defer resp.Body.Close()

		deadline := time.Now().Add(2 * time.Second)
		for len(ps.tunnelSem) > 0 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if len(ps.tunnelSem) != 0 {
			t.Fatal("silent tunnel was not reclaimed after idle timeout")
		}
	})

	t.Run("idle timeout disabled transfers cleanly", func(t *testing.T) {
		_, srv := startTestProxy(t, true, withConfig(func(c *config) {
			c.TunnelIdleTimeout = 0
			c.MaxConcurrentTunnels = 4
		}))

		cc := dialH2ClientConn(t, srv.Listener.Addr().String(), nil)
		pr, pw := io.Pipe()
		resp, err := cc.RoundTrip(&http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Scheme: "https", Host: ln.Addr().String()},
			Host:   ln.Addr().String(),
			Header: http.Header{"Proxy-Authorization": []string{basicAuthHeader("alice", "s3cr#tPass")}},
			Body:   pr,
		})
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT failed: err=%v resp=%v", err, resp)
		}
		defer resp.Body.Close()

		go func() {
			_, _ = pw.Write([]byte("ping"))
			_ = pw.Close()
		}()
		got, err := io.ReadAll(resp.Body)
		if err != nil || string(got) != "ping" {
			t.Fatalf("got (%q, %v), want (\"ping\", nil)", string(got), err)
		}
	})
}

func TestShutdownClosesHTTP1HijackedTunnel(t *testing.T) {
	ln := startTCPListener(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	ps, proxySrv := startTestProxy(t, true)
	conn, err := tls.Dial("tcp", proxySrv.Listener.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("tls dial proxy: %v", err)
	}
	defer conn.Close()

	_, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n",
		ln.Addr().String(), ln.Addr().String(), basicAuthHeader("alice", "s3cr#tPass"))
	if err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("H1 CONNECT failed: err=%v resp=%v", err, resp)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	done := make(chan struct{})
	go func() {
		ps.shutdown(ctx, proxySrv.Config)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown hung on active HTTP/1.1 hijacked tunnel")
	}
	if len(ps.tunnelSem) != 0 {
		t.Fatalf("expected all tunnel slots released after shutdown, got %d", len(ps.tunnelSem))
	}
}

func TestUnsolicitedAndInvalid101NoConnectionLeak(t *testing.T) {
	var openUpstreamConns atomic.Int32
	rogueLn := startTCPListener(t, func(c net.Conn) {
		openUpstreamConns.Add(1)
		defer openUpstreamConns.Add(-1)

		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		proto := "websocket"
		if req.URL.Path == "/mismatch" {
			proto = "bogus-proto"
		}
		_, _ = fmt.Fprintf(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", proto)
		_, _ = io.Copy(io.Discard, c)
	})

	for _, idleTimeout := range []time.Duration{0, 30 * time.Second} {
		ps, proxySrv := startTestProxy(t, true, withConfig(func(c *config) {
			c.TunnelIdleTimeout = idleTimeout
			c.MaxConcurrentTunnels = 2
		}))

		// 1. Plain HTTP GET (no Upgrade header) receiving unsolicited 101 from upstream.
		req, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/unsolicited", nil)
		req.Host = rogueLn.Addr().String()
		req.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "s3cr#tPass"))
		resp, err := proxySrv.Client().Do(req)
		if err != nil {
			t.Fatalf("unsolicited 101 request failed: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("expected 502 for unsolicited 101, got %d", resp.StatusCode)
		}

		// 2. HTTP/1.1 Upgrade request receiving mismatched protocol in 101 response.
		conn, err := tls.Dial("tcp", proxySrv.Listener.Addr().String(), &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"http/1.1"},
		})
		if err != nil {
			t.Fatalf("tls dial proxy: %v", err)
		}
		_, _ = fmt.Fprintf(conn,
			"GET http://%s/mismatch HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
			rogueLn.Addr().String(), rogueLn.Addr().String(), basicAuthHeader("alice", "s3cr#tPass"),
		)
		upResp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		_ = conn.Close()
		if err != nil {
			t.Fatalf("read mismatch upgrade response: %v", err)
		}
		upResp.Body.Close()
		if upResp.StatusCode != http.StatusBadGateway {
			t.Fatalf("expected 502 for mismatched 101 Upgrade protocol, got %d", upResp.StatusCode)
		}

		// 3. Synthetic HTTP/2 request carrying HTTP/1.1 Upgrade headers is rejected upfront.
		rec := httptest.NewRecorder()
		h2Req := httptest.NewRequest(http.MethodGet, "https://proxy.test.local/ws", nil)
		h2Req.Proto, h2Req.ProtoMajor, h2Req.ProtoMinor = "HTTP/2.0", 2, 0
		h2Req.URL.Scheme, h2Req.URL.Host = "", ""
		h2Req.Host = rogueLn.Addr().String()
		h2Req.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "s3cr#tPass"))
		h2Req.Header.Set("Connection", "Upgrade")
		h2Req.Header.Set("Upgrade", "websocket")
		ps.handle(rec, h2Req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for Upgrade over HTTP/2, got %d", rec.Code)
		}

		deadline := time.Now().Add(time.Second)
		for openUpstreamConns.Load() > 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if got := openUpstreamConns.Load(); got != 0 {
			t.Fatalf("leaked %d upstream connection(s) on failed 101 (idleTimeout=%v)", got, idleTimeout)
		}
		if len(ps.tunnelSem) != 0 {
			t.Fatalf("expected 0 held tunnel slots, got %d", len(ps.tunnelSem))
		}
	}
}

func TestDialUpstreamSkipsIdenticalRedialAndSupportsFailover(t *testing.T) {
	ln1 := startTCPListener(t, func(c net.Conn) { _, _ = c.Write([]byte("v1")) })
	port := ln1.Addr().(*net.TCPAddr).Port

	var (
		lookups atomic.Int32
		dials   atomic.Int32
	)
	ps := newProxyServer(config{
		Domains:              []string{"proxy.test.local"},
		AllowNoAuth:          true,
		AllowPrivateIPs:      true,
		UpstreamDialTimeout:  500 * time.Millisecond,
		MaxConcurrentTunnels: 16,
	}, nil)
	defer ps.transport.CloseIdleConnections()

	// Disable MPTCP in this unit test so a single failed DialContext does not
	// trigger Linux's automatic MPTCP -> plain-TCP socket fallback (2 Control calls).
	ps.dialer.SetMultipathTCP(false)
	ps.dialer.Control = func(_, _ string, _ syscall.RawConn) error {
		dials.Add(1)
		return nil
	}
	ps.dns = newDNSCache(func(ctx context.Context, host string) ([]netip.Addr, error) {
		lookups.Add(1)
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	})

	target := fmt.Sprintf("same-ip.example.test:%d", port)
	c, err := ps.dialUpstream(context.Background(), "tcp", target)
	if err != nil {
		t.Fatalf("initial dial failed: %v", err)
	}
	_ = c.Close()

	// Close upstream listener; DNS still returns identical [127.0.0.1], so dialUpstream
	// must invalidate & re-query DNS once without re-dialing the identical dead IP.
	_ = ln1.Close()
	dials.Store(0)
	if _, err := ps.dialUpstream(context.Background(), "tcp", target); err == nil {
		t.Fatal("expected dial error after closing listener")
	}
	if got := lookups.Load(); got != 2 {
		t.Fatalf("expected 2 DNS lookups after cache invalidation, got %d", got)
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("expected 1 dial attempt (skip duplicate re-dial of identical IP), got %d", got)
	}
}

func TestCanonicalHTTPHostAndMalformedAuthority(t *testing.T) {
	httpHost, target, err := canonicalHTTPHost("2001:4860:4860::8888")
	if err != nil || httpHost != "[2001:4860:4860::8888]" || target != "[2001:4860:4860::8888]:80" {
		t.Fatalf("canonicalHTTPHost bare IPv6 = (%q, %q, %v)", httpHost, target, err)
	}

	ps, proxySrv := startTestProxy(t, true)
	for _, badHost := range []string{"[example.com]:80", "[127.0.0.1]:80"} {
		req, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/check", nil)
		req.Host = badHost
		req.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "s3cr#tPass"))
		resp, err := proxySrv.Client().Do(req)
		if err != nil {
			t.Fatalf("request (%s) failed: %v", badHost, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for malformed Host %q, got %d", badHost, resp.StatusCode)
		}
	}

	for _, badHost := range []string{"example.com?leak=1", "example.com#frag"} {
		rec := httptest.NewRecorder()
		h2Req := httptest.NewRequest(http.MethodGet, "https://proxy.test.local/check", nil)
		h2Req.Proto, h2Req.ProtoMajor, h2Req.ProtoMinor = "HTTP/2.0", 2, 0
		h2Req.URL.Scheme, h2Req.URL.Host = "", ""
		h2Req.Host = badHost
		h2Req.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "s3cr#tPass"))
		ps.handle(rec, h2Req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for malformed H2 authority %q, got %d", badHost, rec.Code)
		}
	}
}

func TestSmallTunnelIdleTimeoutKeepsActiveStreamAlive(t *testing.T) {
	ln := startTCPListener(t, func(c net.Conn) {
		buf := make([]byte, 32)
		for {
			n, err := c.Read(buf)
			if n > 0 {
				if _, werr := c.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	})

	// 25ms is smaller than the default 50ms activityGranularity.
	_, srv := startTestProxy(t, true, withConfig(func(c *config) {
		c.TunnelIdleTimeout = 25 * time.Millisecond
		c.MaxConcurrentTunnels = 4
	}))

	cc := dialH2ClientConn(t, srv.Listener.Addr().String(), nil)
	pr, pw := io.Pipe()
	resp, err := cc.RoundTrip(&http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "https", Host: ln.Addr().String()},
		Host:   ln.Addr().String(),
		Header: http.Header{"Proxy-Authorization": []string{basicAuthHeader("alice", "s3cr#tPass")}},
		Body:   pr,
	})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT failed: err=%v resp=%v", err, resp)
	}
	defer resp.Body.Close()

	go func() {
		for i := 0; i < 16; i++ {
			_, _ = pw.Write([]byte("x"))
			time.Sleep(5 * time.Millisecond)
		}
		_ = pw.Close()
	}()

	got, err := io.ReadAll(resp.Body)
	if err != nil || len(got) != 16 {
		t.Fatalf("active tunnel killed prematurely under 25ms idle timeout: len=%d err=%v", len(got), err)
	}
}

func BenchmarkAuthorizedFastPath(b *testing.B) {
	ps := newProxyServer(config{
		Domains:              []string{"proxy.test.local"},
		ProxyUser:            "alice",
		ProxyPass:            "s3cr#tPass-long-password-1234567890",
		UpstreamDialTimeout:  5 * time.Second,
		MaxConcurrentTunnels: 64,
	}, nil)
	hdr := basicAuthHeader("alice", "s3cr#tPass-long-password-1234567890")

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !ps.authorized(hdr) {
			b.Fatal("expected authorized")
		}
	}
}

func BenchmarkCheckAuthParallelWithActiveScanners(b *testing.B) {
	ps := newProxyServer(config{
		Domains:              []string{"proxy.test.local"},
		ProxyUser:            "alice",
		ProxyPass:            "s3cr#tPass-long-password-1234567890",
		UpstreamDialTimeout:  5 * time.Second,
		MaxConcurrentTunnels: 64,
	}, nil)
	ps.authGuard.recordFailure("198.51.100.99:44444", time.Now())

	req := &http.Request{
		Method:     http.MethodConnect,
		Host:       "example.com:443",
		RemoteAddr: "203.0.113.10:52000",
		Header: http.Header{
			"Proxy-Authorization": []string{basicAuthHeader("alice", "s3cr#tPass-long-password-1234567890")},
		},
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if !ps.checkAuth(nil, req) {
				b.Fatal("expected checkAuth true")
			}
		}
	})
}

func BenchmarkCopyStream64K(b *testing.B) {
	payload := bytes.Repeat([]byte("x"), 1<<20) // 1 MiB per op
	var (
		act = tunnelActivity{start: time.Now()}
		r   bytes.Reader
	)

	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.Reset(payload)
		if _, err := copyStream(io.Discard, &r, &act, true); err != nil {
			b.Fatal(err)
		}
	}
}
