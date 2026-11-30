package main

import (
	"bufio"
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
	"testing"
	"time"

	"golang.org/x/net/http2"
)

func basicAuthHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func startTestProxy(t *testing.T, allowPrivate bool) (*proxyServer, *httptest.Server) {
	t.Helper()
	cfg := config{
		ProxyDomains:         "proxy.test.local",
		ProxyUser:            "alice",
		ProxyPass:            "s3cr#tPass",
		AllowPrivateIPs:      allowPrivate,
		UpstreamDialTimeout:  5 * time.Second,
		TunnelIdleTimeout:    30 * time.Second,
		MaxConcurrentTunnels: 64,
	}
	ps := newProxyServer(cfg, []string{"proxy.test.local"})

	srv := httptest.NewUnstartedServer(http.HandlerFunc(ps.handle))
	srv.EnableHTTP2 = true
	h2Srv := &http2.Server{MaxConcurrentStreams: 64}
	if err := http2.ConfigureServer(srv.Config, h2Srv); err != nil {
		t.Fatalf("configure http2: %v", err)
	}
	srv.StartTLS()
	t.Cleanup(func() {
		srv.Close()
		ps.closeActiveTunnels()
		ps.transport.CloseIdleConnections()
	})
	return ps, srv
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

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			TLSClientConfig:   tlsCfg,
			ForceAttemptHTTP2: false,
			TLSNextProto:      make(map[string]func(string, *tls.Conn) http.RoundTripper),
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

	tlsConn, err := tls.Dial("tcp", proxySrv.Listener.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2"},
	})
	if err != nil {
		t.Fatalf("tls dial proxy: %v", err)
	}
	defer tlsConn.Close()

	if proto := tlsConn.ConnectionState().NegotiatedProtocol; proto != "h2" {
		t.Fatalf("expected negotiated protocol h2, got %q", proto)
	}

	h2Tr := &http2.Transport{}
	h2Conn, err := h2Tr.NewClientConn(tlsConn)
	if err != nil {
		t.Fatalf("new h2 client conn: %v", err)
	}

	upstreamURL, _ := url.Parse(upstream.URL)
	pr, pw := io.Pipe()

	connectReq := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: upstreamURL.Host},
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
	var seenProxyAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenProxyAuth = r.Header.Get("Proxy-Authorization")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("plain-http-ok"))
	}))
	defer upstream.Close()

	_, proxySrv := startTestProxy(t, true)
	client := proxySrv.Client()

	t.Run("direct origin scan returns 404 instead of 407", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/", nil)
		req.Host = "proxy.test.local"
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("origin request failed: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 camouflage for direct origin request, got %d", resp.StatusCode)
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

	t.Run("HTTP/2 plain HTTP forwarding strips Proxy-Authorization", func(t *testing.T) {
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
		if seenProxyAuth != "" {
			t.Fatalf("Proxy-Authorization leaked to upstream: %q", seenProxyAuth)
		}
	})
}

func TestSSRFProtection(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"::1",
		"::ffff:127.0.0.1",
		"10.0.0.1",
		"172.16.5.4",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.1.1",
		"0.0.0.0",
	}
	for _, raw := range blocked {
		ip := netip.MustParseAddr(raw)
		if !isBlockedTargetIP(ip) {
			t.Errorf("expected IP %s to be blocked", raw)
		}
	}

	allowed := []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"}
	for _, raw := range allowed {
		ip := netip.MustParseAddr(raw)
		if isBlockedTargetIP(ip) {
			t.Errorf("expected public IP %s to be allowed", raw)
		}
	}

	// End-to-end check: AllowPrivateIPs=false blocks dialing 127.0.0.1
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
	ip := "203.0.113.9"

	for i := 0; i < authMaxFailures-1; i++ {
		if lim.recordFailure(ip, now) {
			t.Fatalf("blocked prematurely at attempt %d", i+1)
		}
	}
	if !lim.recordFailure(ip, now) {
		t.Fatal("expected IP to become blocked at authMaxFailures")
	}
	if !lim.isBlocked(ip, now.Add(1*time.Minute)) {
		t.Fatal("expected IP to remain blocked within penalty window")
	}
	if lim.isBlocked(ip, now.Add(authBlockPenalty+time.Second)) {
		t.Fatal("expected block to expire after penalty window")
	}
}

func TestNormalizeConnectTarget(t *testing.T) {
	cases := map[string]string{
		"example.com":        "example.com:443",
		"example.com:8443":   "example.com:8443",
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

	// Open-proxy guard check
	cfg := config{
		ProxyDomains:         "proxy.yourdomain.com",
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
