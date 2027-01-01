package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/acme/autocert"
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

		_, ownPort, _ := net.SplitHostPort(fullProxy.Listener.Addr().String())
		for _, badTarget := range []string{"proxy.test.local:" + ownPort, "PROXY.TEST.LOCAL.:" + ownPort, "example.com:99999"} {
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

func (l *authLimiter) isBlocked(addr string, now time.Time) bool {
	key, ok := parseAuthKey(addr)
	if !ok || !l.hasEntries() {
		return false
	}
	blocked, _ := l.check(key, now)
	return blocked
}

var rejectedCredentials atomic.Int64

// recordFailure rejects a credential that has not been used before.
func (l *authLimiter) recordFailure(addr string, now time.Time) bool {
	key, ok := parseAuthKey(addr)
	return l != nil && ok && l.recordFailureKey(key, fmt.Sprint("guess-", rejectedCredentials.Add(1)), now)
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

	t.Run("repeating one credential counts once", func(t *testing.T) {
		guard := newAuthLimiter()
		addr := "198.51.100.43:12345"
		key, _ := parseAuthKey(addr)
		// fill stops one different credential short of a block.
		fill := func(name string, at time.Time) {
			t.Helper()
			for i := 1; i < authMaxFailures; i++ {
				for range authMaxFailures {
					if guard.recordFailureKey(key, fmt.Sprint(name, i), at) {
						t.Fatalf("blocked by %d different credentials", i)
					}
				}
			}
		}
		fill("first", now)
		later := now.Add(authFailWindow + time.Second)
		fill("second", later) // a new window counts from zero
		if !guard.recordFailure(addr, later) || !guard.isBlocked(addr, later) {
			t.Fatalf("not blocked by %d different credentials", authMaxFailures)
		}
	})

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

	t.Run("global sweep clears untouched shards and restores fast path", func(t *testing.T) {
		guard := newAuthLimiter()
		t0 := guard.start
		scannerAddr := "198.51.100.77:40000"
		scannerKey, _ := parseAuthKey(scannerAddr)
		scannerShard := authShardIndex(scannerKey)

		// Pick a legitimate client IP that hashes to a DIFFERENT shard.
		var clientKey netip.Addr
		for i := 1; i < 255; i++ {
			cand := netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", i))
			if authShardIndex(cand) != scannerShard {
				clientKey = cand
				break
			}
		}
		if !clientKey.IsValid() {
			t.Fatal("failed to find client IP in distinct shard")
		}

		guard.recordFailure(scannerAddr, t0)
		if !guard.hasEntries() {
			t.Fatal("expected active entries > 0 after failure")
		}

		// Advance past authFailWindow AND authGlobalSweepPeriod, then check only clientKey's shard.
		later := t0.Add(authGlobalSweepPeriod + authFailWindow + time.Second)
		guard.check(clientKey, later)
		if guard.hasEntries() {
			t.Fatalf("expected global sweep from another shard to clear stale entry and restore fast path, active=%d",
				guard.active.Load())
		}
	})
}

// One device that still has an old password must not lock out the others behind its IP.
func TestOutdatedPasswordDoesNotLockOutOthers(t *testing.T) {
	target := "127.0.0.1:" + startEchoUpstream(t)
	forEachProtocol(t, func(t *testing.T, proto string) {
		_, srv := startTestProxy(t, true)
		tr := &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			ForceAttemptHTTP2: proto == "HTTP/2",
		}
		defer tr.CloseIdleConnections()
		connect := func(pass string, want int) {
			t.Helper()
			req, _ := http.NewRequest(http.MethodConnect, srv.URL, http.NoBody)
			req.Host = target
			req.Header.Set("Proxy-Authorization", basicAuthHeader("alice", pass))
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatalf("CONNECT with password %q: %v", pass, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != want {
				t.Fatalf("CONNECT with password %q: status %d, want %d", pass, resp.StatusCode, want)
			}
		}

		for range 3 * authMaxFailures {
			connect("outdated", http.StatusProxyAuthRequired)
		}
		expectEcho(t, openTestTunnel(t, srv, proto, target), "ping")

		// Guessing still blocks the IP, even for the right password.
		for i := range authMaxFailures {
			connect(fmt.Sprint("guess-", i), http.StatusProxyAuthRequired)
		}
		connect("s3cr#tPass", http.StatusTooManyRequests)
	})
}

func TestNormalizeConnectTarget(t *testing.T) {
	cases := map[string]string{
		"example.com":        "example.com:443",
		"example.com:8443":   "example.com:8443",
		"example.com:00443":  "example.com:443",
		"example.com.:443":   "example.com.:443",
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
		".",
		"...",
		"...:443",
		"example.com..",
		"example.com..:443",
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
		"\uFEFF  # Comment line",
		"export TEST_ENV_DOMAIN=proxy.yourdomain.com # inline comment",
		"TEST_ENV_PASS=Strong#Pass#123 # keep hashes inside password",
		`TEST_ENV_QUOTED="value with # and spaces"`,
		"TEST_ENV_SINGLE='literal $HOME #1'",
		"TEST_ENV_OVERRIDE=from_file",
		"TEST_ENV_EMPTY= # leave empty",
		"TEST_ENV_HASH=#literal",
		"TEST_ENV_SPACED = padded # comment",
		"TEST_ENV_DUP=first",
		"TEST_ENV_DUP=second",
		"TEST_ENV_OVERRIDE=from_file_again",
	}, "\n")

	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write env file: %v", err)
	}

	t.Setenv("TEST_ENV_OVERRIDE", "from_process")
	t.Cleanup(func() {
		for _, k := range []string{"TEST_ENV_DOMAIN", "TEST_ENV_PASS", "TEST_ENV_QUOTED", "TEST_ENV_SINGLE", "TEST_ENV_EMPTY", "TEST_ENV_HASH", "TEST_ENV_SPACED", "TEST_ENV_DUP"} {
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
	if got, ok := os.LookupEnv("TEST_ENV_EMPTY"); !ok || got != "" {
		t.Errorf("TEST_ENV_EMPTY = %q (set=%v), expected the comment to be ignored", got, ok)
	}
	if got := os.Getenv("TEST_ENV_HASH"); got != "#literal" {
		t.Errorf("TEST_ENV_HASH = %q, expected # directly after = to be kept", got)
	}
	if got := os.Getenv("TEST_ENV_SPACED"); got != "padded" {
		t.Errorf("TEST_ENV_SPACED = %q", got)
	}
	if got := os.Getenv("TEST_ENV_OVERRIDE"); got != "from_process" {
		t.Errorf("expected process env precedence, got %q", got)
	}
	if got := os.Getenv("TEST_ENV_DUP"); got != "second" {
		t.Errorf("expected last definition in file to win, got %q", got)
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

	parseDomains := func(raw string) ([]string, error) { return normalizeDomainSlice(strings.Split(raw, ",")) }
	t.Run("normalizeDomainSlice normalizes and rejects URLs or malformed entries", func(t *testing.T) {
		got, err := parseDomains("Proxy.Example.Com., proxy.example.com:443, sub.example.com")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(got) != 2 || got[0] != "proxy.example.com" || got[1] != "sub.example.com" {
			t.Fatalf("unexpected normalized domains: %v", got)
		}
		for _, bad := range []string{
			":443",
			".",
			"...",
			"1.2.3.4",
			"203.0.113.10:443",
			"[2001:db8::1]",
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

	if ps.dialer.MultipathTCP() {
		t.Fatal("expected outbound dialer MultipathTCP to be disabled to avoid Linux double-dial fallback")
	}
	var lc net.ListenConfig
	if !lc.MultipathTCP() {
		t.Fatal("expected inbound ListenConfig MultipathTCP to remain enabled by default")
	}
	if ps.transport.ForceAttemptHTTP2 || ps.transport.TLSClientConfig != nil || ps.transport.HTTP2 != nil {
		t.Fatal("expected plain-HTTP upstream transport to omit unused TLS and HTTP/2 client config")
	}
	if ps.transport.ResponseHeaderTimeout != 0 || ps.transport.MaxConnsPerHost != 0 {
		t.Fatal("expected slow answers and connection counts to be limited by the idle timeout and tunnel limit only")
	}
	srvH2 := newHTTP2Config()
	if srvH2.MaxReceiveBufferPerConnection != h2ConnRecvWindow || srvH2.MaxReceiveBufferPerStream != h2StreamRecvWindow {
		t.Fatalf("unexpected server HTTP2 windows: conn=%d stream=%d",
			srvH2.MaxReceiveBufferPerConnection, srvH2.MaxReceiveBufferPerStream)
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
		badReq.Header.Set("Proxy-Authorization", basicAuthHeader("alice", fmt.Sprint("guess-", i)))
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
	ps.markClosing()
	tunnelsDone := make(chan struct{})
	go func() {
		ps.tunnelWG.Wait()
		close(tunnelsDone)
	}()
	select {
	case <-tunnelsDone:
	case <-time.After(200 * time.Millisecond):
	}
	ps.closeActiveTunnels()
	<-tunnelsDone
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

	_, ownPort, _ := net.SplitHostPort(proxySrv.Listener.Addr().String())
	for _, targetURL := range []string{
		"ftp://example.com/file",
		"https://example.com/no-mitm",
		"http://proxy.test.local:" + ownPort + "/loop",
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

// Regression: when no tunnels are active but the HTTPS server's graceful
// Shutdown outlives ctx + tunnelForceCloseGrace, the forced-close path must
// still return instead of competing with the allDone waiter for Shutdown's result.
func TestShutdownForcedCloseReturnsWhenServerStalls(t *testing.T) {
	block := make(chan struct{})
	entered := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-block // ignores cancellation, so graceful Shutdown can never finish on its own
	}))
	defer srv.Close()
	defer close(block)

	ps := newProxyServer(config{UpstreamDialTimeout: time.Second, MaxConcurrentTunnels: 4}, nil)

	go func() {
		resp, err := srv.Client().Get(srv.URL)
		if err == nil {
			resp.Body.Close()
		}
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("stalled request never reached handler")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	done := make(chan struct{})
	go func() {
		ps.shutdown(ctx, srv.Config)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(tunnelForceCloseGrace + 3*time.Second):
		t.Fatal("shutdown hung in forced-close path while HTTPS server Shutdown was stalled")
	}
	if ps.forceCtx.Err() == nil {
		t.Fatal("expected forceCtx to be cancelled after shutdown timeout")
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

func TestDialUpstreamIgnoresDNSAnswerOrder(t *testing.T) {
	const host = "reordered.example.test"
	ln := startTCPListener(t, func(c net.Conn) { _, _ = c.Write([]byte("ok")) })
	port := ln.Addr().(*net.TCPAddr).Port
	v4, v6 := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")
	unused := netip.MustParseAddr("127.0.0.9")

	// The first lookup seeds the cache with answers[0]; later lookups return answers[1].
	setup := func(t *testing.T, timeout time.Duration, answers [2][]netip.Addr, control func(ctx context.Context, address string) error) *proxyServer {
		t.Helper()
		ps := newProxyServer(config{
			Domains:              []string{"proxy.test.local"},
			AllowNoAuth:          true,
			AllowPrivateIPs:      true,
			UpstreamDialTimeout:  timeout,
			MaxConcurrentTunnels: 16,
		}, nil)
		t.Cleanup(ps.transport.CloseIdleConnections)
		ps.dialer.SetMultipathTCP(false)
		ps.dialer.ControlContext = func(ctx context.Context, _, address string, _ syscall.RawConn) error {
			return control(ctx, address)
		}
		var lookups atomic.Int32
		ps.dns = newDNSCache(func(context.Context, string) ([]netip.Addr, error) {
			return answers[min(lookups.Add(1)-1, 1)], nil
		})
		if _, _, err := ps.dns.lookup(context.Background(), host, time.Second); err != nil {
			t.Fatalf("seed lookup failed: %v", err)
		}
		return ps
	}
	target := net.JoinHostPort(host, fmt.Sprint(port))

	t.Run("slow dial survives a refresh that only reorders the addresses", func(t *testing.T) {
		ps := setup(t, 600*time.Millisecond, [2][]netip.Addr{{v6, v4}, {v6, v4}}, func(ctx context.Context, address string) error {
			if strings.HasPrefix(address, "[") {
				return syscall.ECONNREFUSED
			}
			select {
			case <-time.After(380 * time.Millisecond): // > half (300ms), < full timeout (600ms)
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		// Cached order is now v4, v6. Forget the preference so that a refresh returns v6, v4.
		ps.dns.promote(host, v4)
		ps.dns.mu.Lock()
		e := ps.dns.entries[host]
		e.preferredUntil = time.Time{}
		ps.dns.entries[host] = e
		ps.dns.mu.Unlock()

		c, err := ps.dialUpstream(context.Background(), "tcp", target)
		if err != nil {
			t.Fatalf("slow dial was cancelled although the IP set is unchanged: %v", err)
		}
		_ = c.Close()
	})

	t.Run("refused addresses are not dialed again in another order", func(t *testing.T) {
		var dials atomic.Int32
		ps := setup(t, time.Second, [2][]netip.Addr{{v4, unused}, {unused, v4}}, func(context.Context, string) error {
			dials.Add(1)
			return syscall.ECONNREFUSED
		})
		if _, err := ps.dialUpstream(context.Background(), "tcp", target); err == nil {
			t.Fatal("expected dial error")
		}
		if got := dials.Load(); got != 2 {
			t.Fatalf("expected each of the 2 addresses to be dialed once, got %d dials", got)
		}
	})

	t.Run("known address is retried when a new one appears", func(t *testing.T) {
		var v4Dials atomic.Int32
		ps := setup(t, 600*time.Millisecond, [2][]netip.Addr{{v4}, {v4, unused}}, func(ctx context.Context, address string) error {
			if strings.HasPrefix(address, v4.String()+":") && v4Dials.Add(1) > 1 {
				return nil
			}
			<-ctx.Done()
			return ctx.Err()
		})
		c, err := ps.dialUpstream(context.Background(), "tcp", target)
		if err != nil {
			t.Fatalf("expected the known address to be retried next to the new one: %v", err)
		}
		_ = c.Close()
	})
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

	hdr := basicAuthHeader("alice", "s3cr#tPass-long-password-1234567890")
	req := &http.Request{
		Method:     http.MethodConnect,
		Host:       "example.com:443",
		RemoteAddr: "203.0.113.10:52000",
		Header:     http.Header{"Proxy-Authorization": []string{hdr}},
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if !ps.checkAuth(nil, req, hdr) {
				b.Fatal("expected checkAuth true")
			}
		}
	})
}

func BenchmarkCopyStream64K(b *testing.B) {
	payload := bytes.Repeat([]byte("x"), 1<<20) // 1 MiB per op
	var (
		act tunnelActivity
		r   bytes.Reader
	)

	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.Reset(payload)
		if _, err := copyStream(io.Discard, &r, &act.up); err != nil {
			b.Fatal(err)
		}
	}
}

func TestAntiProbingAndBrowserPreflightCompatibility(t *testing.T) {
	_, proxySrv := startTestProxy(t, false)
	client := proxySrv.Client()
	proxyAddr := proxySrv.Listener.Addr().String()
	proxyIP, _, _ := net.SplitHostPort(proxyAddr)

	t.Run("unauthenticated H2 Host-header and Upgrade probes return 404 without Proxy-Authenticate", func(t *testing.T) {
		for _, host := range []string{
			"proxy.test.local",
			"PROXY.TEST.LOCAL:8443",
			proxyIP,
			proxyAddr,
			"127.0.0.1",
			"169.254.169.254",
			"10.0.0.1",
			"localhost",
			"admin.localhost",
			"internal",
			"bad:99999",
		} {
			req, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/", nil)
			req.Host = host
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("H2 probe (%s) failed: %v", host, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("expected 404 for unauthenticated H2 probe Host=%q, got %d", host, resp.StatusCode)
			}
			if got := resp.Header.Get("Proxy-Authenticate"); got != "" {
				t.Fatalf("leaked Proxy-Authenticate %q on H2 probe Host=%q", got, host)
			}
		}

		// H2 request with HTTP/1.1 Upgrade header and no auth should return 404, not 407.
		upReq, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/ws", nil)
		upReq.Host = "example.com"
		upReq.Header.Set("Connection", "Upgrade")
		upReq.Header.Set("Upgrade", "websocket")
		upResp, err := client.Do(upReq)
		if err != nil {
			t.Fatalf("H2 upgrade probe failed: %v", err)
		}
		upResp.Body.Close()
		if upResp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 for unauthenticated H2 Upgrade probe, got %d", upResp.StatusCode)
		}
	})

	t.Run("unauthenticated H1 self-targeted or non-http absolute-URI and loop CONNECT probes return 404", func(t *testing.T) {
		probes := []struct {
			method string
			target string
			host   string
		}{
			{http.MethodGet, "https://proxy.test.local/", "proxy.test.local"},
			{http.MethodGet, "http://proxy.test.local/", "proxy.test.local"},
			{http.MethodGet, "https://example.com/", "example.com"},
			{http.MethodGet, "ftp://example.com/file", "example.com"},
			{http.MethodGet, "http://127.0.0.1/admin", "127.0.0.1"},
			{http.MethodGet, "http://localhost/admin", "localhost"},
			{http.MethodConnect, "proxy.test.local:443", "proxy.test.local:443"},
			{http.MethodConnect, proxyAddr, proxyAddr},
			{http.MethodConnect, "127.0.0.1:22", "127.0.0.1:22"},
			{http.MethodConnect, "bad:99999", "bad:99999"},
		}
		for _, p := range probes {
			rawConn, err := tls.Dial("tcp", proxyAddr, &tls.Config{
				InsecureSkipVerify: true,
				NextProtos:         []string{"http/1.1"},
			})
			if err != nil {
				t.Fatalf("tls dial proxy: %v", err)
			}
			_, err = fmt.Fprintf(rawConn, "%s %s HTTP/1.1\r\nHost: %s\r\n\r\n", p.method, p.target, p.host)
			if err != nil {
				rawConn.Close()
				t.Fatalf("write probe (%s %s): %v", p.method, p.target, err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(rawConn), &http.Request{Method: p.method})
			if err != nil {
				rawConn.Close()
				t.Fatalf("read probe (%s %s): %v", p.method, p.target, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			rawConn.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("expected 404 for probe (%s %s), got %d", p.method, p.target, resp.StatusCode)
			}
			if got := resp.Header.Get("Proxy-Authenticate"); got != "" {
				t.Fatalf("leaked Proxy-Authenticate on probe (%s %s): %q", p.method, p.target, got)
			}
		}
	})

	t.Run("cold-start browser receives 407 challenge for both HTTPS CONNECT and plain HTTP over H1 and H2", func(t *testing.T) {
		// 1. H2 CONNECT preflight without Proxy-Authorization
		cc := dialH2ClientConn(t, proxyAddr, nil)
		h2ConnectResp, err := cc.RoundTrip(&http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Scheme: "https", Host: "www.example.com:443"},
			Host:   "www.example.com:443",
			Header: make(http.Header),
			Body:   http.NoBody,
		})
		if err != nil {
			t.Fatalf("H2 CONNECT preflight failed: %v", err)
		}
		h2ConnectResp.Body.Close()
		if h2ConnectResp.StatusCode != http.StatusProxyAuthRequired || h2ConnectResp.Header.Get("Proxy-Authenticate") == "" {
			t.Fatalf("expected 407 with Proxy-Authenticate for H2 CONNECT, got %d", h2ConnectResp.StatusCode)
		}

		// 2. H2 plain HTTP GET (:scheme=http, :authority=neverssl.com) without Proxy-Authorization
		h2HTTPResp, err := cc.RoundTrip(&http.Request{
			Method: http.MethodGet,
			URL:    &url.URL{Scheme: "http", Host: "neverssl.com", Path: "/"},
			Host:   "neverssl.com",
			Header: make(http.Header),
		})
		if err != nil {
			t.Fatalf("H2 plain-HTTP preflight failed: %v", err)
		}
		h2HTTPResp.Body.Close()
		if h2HTTPResp.StatusCode != http.StatusProxyAuthRequired || h2HTTPResp.Header.Get("Proxy-Authenticate") == "" {
			t.Fatalf("expected 407 with Proxy-Authenticate for H2 plain-HTTP browser request, got %d", h2HTTPResp.StatusCode)
		}

		// 3. H1 plain HTTP GET http://neverssl.com/ without Proxy-Authorization
		rawConn, err := tls.Dial("tcp", proxyAddr, &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"http/1.1"},
		})
		if err != nil {
			t.Fatalf("tls dial H1: %v", err)
		}
		defer rawConn.Close()
		_, _ = fmt.Fprintf(rawConn, "GET http://neverssl.com/ HTTP/1.1\r\nHost: neverssl.com\r\n\r\n")
		h1Resp, err := http.ReadResponse(bufio.NewReader(rawConn), nil)
		if err != nil {
			t.Fatalf("read H1 preflight: %v", err)
		}
		_, _ = io.Copy(io.Discard, h1Resp.Body)
		h1Resp.Body.Close()
		if h1Resp.StatusCode != http.StatusProxyAuthRequired || h1Resp.Header.Get("Proxy-Authenticate") == "" {
			t.Fatalf("expected 407 with Proxy-Authenticate for H1 plain-HTTP browser request, got %d", h1Resp.StatusCode)
		}
	})

	t.Run("bad credentials targeting loopback still trigger brute-force rate limit", func(t *testing.T) {
		_, rlSrv := startTestProxy(t, false)
		rlClient := rlSrv.Client()
		for i := 0; i < authMaxFailures; i++ {
			req, _ := http.NewRequest(http.MethodConnect, rlSrv.URL, http.NoBody)
			req.Host = "127.0.0.1:443"
			req.Header.Set("Proxy-Authorization", basicAuthHeader("alice", fmt.Sprint("guess-", i)))
			resp, err := rlClient.Do(req)
			if err != nil {
				t.Fatalf("attempt %d: %v", i, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusProxyAuthRequired {
				t.Fatalf("expected 407 on bad password attempt %d, got %d", i, resp.StatusCode)
			}
		}
		blockedReq, _ := http.NewRequest(http.MethodConnect, rlSrv.URL, http.NoBody)
		blockedReq.Host = "127.0.0.1:443"
		blockedReq.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "wrong-pass"))
		blockedResp, err := rlClient.Do(blockedReq)
		if err != nil {
			t.Fatalf("blocked attempt: %v", err)
		}
		blockedResp.Body.Close()
		if blockedResp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("expected 429 after brute-force attempts against loopback target, got %d", blockedResp.StatusCode)
		}
	})
}

// With ALLOW_PRIVATE_IPS only the listener's exact address:port counts as this
// server, so an HTTP/2 visit to https://<our IP>/ is recognized by its default port.
func TestWrongPasswordOnPortlessOwnIPStaysHidden(t *testing.T) {
	ps, _ := startTestProxy(t, true)
	req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
	req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/2.0", 2, 0
	req.Host = "1.1.1.2"
	req.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "wrong-pass"))
	req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey,
		net.Addr(&net.TCPAddr{IP: net.IPv4(1, 1, 1, 2), Port: 443})))
	rec := httptest.NewRecorder()
	ps.handle(rec, req)
	if rec.Code != http.StatusNotFound || rec.Header().Get("Proxy-Authenticate") != "" {
		t.Fatalf("got status %d, Proxy-Authenticate %q; want a plain 404", rec.Code, rec.Header().Get("Proxy-Authenticate"))
	}
}

// Services on the proxy's own server, such as SSH, are ordinary targets for users
// with valid credentials. Everyone else still gets the camouflage 404.
func TestOwnServerIsReachableThroughProxy(t *testing.T) {
	const good, bad = "s3cr#tPass", "wrong-pass"

	forEachProtocol(t, func(t *testing.T, proto string) {
		ps, srv := startTestProxy(t, false)
		_, ownPort, _ := net.SplitHostPort(srv.Listener.Addr().String())
		ownIP := netip.MustParseAddr("1.1.1.2")
		ps.selfIPs = append(ps.selfIPs, ownIP)
		ps.dns = newDNSCache(func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{ownIP}, nil
		})
		// Stop each dial once the real address check has let it through, so that
		// nothing leaves this machine.
		dialed := make(chan string, 8)
		ps.dialer.ControlContext = func(_ context.Context, network, address string, c syscall.RawConn) error {
			if err := ps.dialControl(network, address, c); err != nil {
				return err
			}
			dialed <- address
			return errors.New("stopped by test")
		}

		tr := &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			ForceAttemptHTTP2: proto == "HTTP/2",
		}
		defer tr.CloseIdleConnections()

		for _, tc := range []struct {
			method, target, pass string
			status               int
			dialed               string
		}{
			{http.MethodConnect, "1.1.1.2:22", good, http.StatusBadGateway, "1.1.1.2:22"},
			{http.MethodConnect, "1.1.1.2:443", good, http.StatusBadGateway, "1.1.1.2:443"},
			{http.MethodConnect, "proxy.test.local:22", good, http.StatusBadGateway, "1.1.1.2:22"},
			{http.MethodConnect, "other-name.example:22", good, http.StatusBadGateway, "1.1.1.2:22"},
			{http.MethodGet, "1.1.1.2:8080", good, http.StatusBadGateway, "1.1.1.2:8080"},
			{http.MethodGet, "proxy.test.local", good, http.StatusBadGateway, "1.1.1.2:80"},

			// The proxy's own listener is still a loop.
			{http.MethodConnect, "1.1.1.2:" + ownPort, good, http.StatusBadRequest, ""},
			{http.MethodConnect, "proxy.test.local:" + ownPort, good, http.StatusBadRequest, ""},
			{http.MethodGet, "proxy.test.local:" + ownPort, good, http.StatusBadRequest, ""},

			// Loopback and private addresses stay blocked.
			{http.MethodConnect, "127.0.0.1:22", good, http.StatusBadGateway, ""},
			{http.MethodConnect, "10.0.0.5:22", good, http.StatusBadGateway, ""},

			{http.MethodConnect, "1.1.1.2:22", "", http.StatusNotFound, ""},
			{http.MethodConnect, "proxy.test.local:22", "", http.StatusNotFound, ""},
			{http.MethodGet, "1.1.1.2", "", http.StatusNotFound, ""},
			{http.MethodGet, "proxy.test.local", "", http.StatusNotFound, ""},
			{http.MethodConnect, "1.1.1.2:22", bad, http.StatusNotFound, ""},
			{http.MethodGet, "proxy.test.local", bad, http.StatusNotFound, ""},
		} {
			name := fmt.Sprintf("%s %s (password %q)", tc.method, tc.target, tc.pass)
			req, _ := http.NewRequest(tc.method, srv.URL, http.NoBody)
			req.Host = tc.target
			if proto == "HTTP/1.1" && tc.method == http.MethodGet {
				req.URL.Opaque = "http://" + tc.target + "/" // absolute-form
			}
			if tc.pass != "" {
				req.Header.Set("Proxy-Authorization", basicAuthHeader("alice", tc.pass))
			}
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.Proto != proto && resp.Proto != proto+".0" {
				t.Fatalf("%s: sent over %s, want %s", name, resp.Proto, proto)
			}
			if resp.StatusCode != tc.status {
				t.Errorf("%s: status %d, want %d", name, resp.StatusCode, tc.status)
			}
			if tc.status == http.StatusNotFound && resp.Header.Get("Proxy-Authenticate") != "" {
				t.Errorf("%s: the 404 reveals the proxy", name)
			}
			got := ""
			select {
			case got = <-dialed:
			default:
			}
			if got != tc.dialed {
				t.Errorf("%s: dialed %q, want %q", name, got, tc.dialed)
			}
			for len(dialed) > 0 {
				<-dialed
			}
		}
	})
}

func TestHappyEyeballsCachePromotionAndSingleIPTimeoutFailover(t *testing.T) {
	ln := startTCPListener(t, func(c net.Conn) { _, _ = c.Write([]byte("fast-ok")) })
	port := ln.Addr().(*net.TCPAddr).Port

	t.Run("dual-stack blackhole v6 fails over in ~250ms and promotes working v4 in cache", func(t *testing.T) {
		ps := newProxyServer(config{
			Domains:              []string{"proxy.test.local"},
			AllowNoAuth:          true,
			AllowPrivateIPs:      true,
			UpstreamDialTimeout:  4 * time.Second,
			MaxConcurrentTunnels: 16,
		}, nil)
		defer ps.transport.CloseIdleConnections()

		var blackholeDials atomic.Int32
		ps.dialer.SetMultipathTCP(false)
		ps.dialer.ControlContext = func(ctx context.Context, _, address string, _ syscall.RawConn) error {
			if strings.HasPrefix(address, "[2001:4860:") {
				blackholeDials.Add(1)
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		}
		ps.dns = newDNSCache(func(ctx context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("2001:4860:4860::9999"),
				netip.MustParseAddr("2001:4860:4860::9998"),
				netip.MustParseAddr("127.0.0.1"),
			}, nil
		})

		target := fmt.Sprintf("dualstack.example.test:%d", port)
		t0 := time.Now()
		c1, err := ps.dialUpstream(context.Background(), "tcp", target)
		if err != nil {
			t.Fatalf("first dial failed: %v", err)
		}
		got1, _ := io.ReadAll(c1)
		_ = c1.Close()
		firstElapsed := time.Since(t0)
		if string(got1) != "fast-ok" {
			t.Fatalf("unexpected payload %q", string(got1))
		}
		if firstElapsed > 1200*time.Millisecond {
			t.Fatalf("Happy Eyeballs took %v (expected ~250ms fallback, well below 1.2s)", firstElapsed)
		}

		// Second connection must use promoted 127.0.0.1 immediately without touching blackhole IPv6.
		blackholeDials.Store(0)
		t1 := time.Now()
		c2, err := ps.dialUpstream(context.Background(), "tcp", target)
		if err != nil {
			t.Fatalf("second dial failed: %v", err)
		}
		_ = c2.Close()
		if elapsed2 := time.Since(t1); elapsed2 > 150*time.Millisecond {
			t.Fatalf("promoted cached IP dial took %v (expected instant connect)", elapsed2)
		}
		if got := blackholeDials.Load(); got != 0 {
			t.Fatalf("expected 0 blackhole dials after cache promotion, got %d", got)
		}
	})

	t.Run("single cached blackhole IP times out within half budget and succeeds after DNS re-lookup", func(t *testing.T) {
		ps := newProxyServer(config{
			Domains:              []string{"proxy.test.local"},
			AllowNoAuth:          true,
			AllowPrivateIPs:      true,
			UpstreamDialTimeout:  600 * time.Millisecond,
			MaxConcurrentTunnels: 16,
		}, nil)
		defer ps.transport.CloseIdleConnections()

		ps.dialer.SetMultipathTCP(false)
		ps.dialer.ControlContext = func(ctx context.Context, _, address string, _ syscall.RawConn) error {
			if strings.HasPrefix(address, "198.51.100.1:") {
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		}

		var phase atomic.Int32
		ps.dns = newDNSCache(func(ctx context.Context, host string) ([]netip.Addr, error) {
			if phase.Add(1) == 1 {
				return []netip.Addr{netip.MustParseAddr("198.51.100.1")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		})

		target := fmt.Sprintf("rotated.example.test:%d", port)
		// Seed DNS cache with the IP that later turns into a packet blackhole.
		if _, _, err := ps.dns.lookup(context.Background(), "rotated.example.test", time.Second); err != nil {
			t.Fatalf("seed lookup failed: %v", err)
		}

		c, err := ps.dialUpstream(context.Background(), "tcp", target)
		if err != nil {
			t.Fatalf("expected cached blackhole IP to invalidate DNS and fail over on same request, got: %v", err)
		}
		got, _ := io.ReadAll(c)
		_ = c.Close()
		if string(got) != "fast-ok" {
			t.Fatalf("unexpected payload %q", string(got))
		}
	})
}

func TestDNSCacheStaleWhileRevalidateAndNegativeCache(t *testing.T) {
	t.Run("stale entry returns immediately and refreshes asynchronously", func(t *testing.T) {
		var calls atomic.Int32
		refreshDone := make(chan struct{})
		cache := newDNSCache(func(ctx context.Context, host string) ([]netip.Addr, error) {
			n := calls.Add(1)
			if n == 1 {
				return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
			}
			defer close(refreshDone)
			return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
		})

		addrs, fromCache, err := cache.lookup(context.Background(), "swr.example.test", time.Second)
		if err != nil || fromCache || len(addrs) != 1 || addrs[0] != netip.MustParseAddr("1.1.1.1") {
			t.Fatalf("initial lookup unexpected: addrs=%v fromCache=%v err=%v", addrs, fromCache, err)
		}

		// Force entry into stale-while-revalidate window (past freshAt, before expiresAt).
		cache.mu.Lock()
		e := cache.entries["swr.example.test"]
		e.freshAt = time.Now().Add(-time.Second)
		e.expiresAt = time.Now().Add(30 * time.Second)
		cache.entries["swr.example.test"] = e
		cache.mu.Unlock()

		staleAddrs, fromCache, err := cache.lookup(context.Background(), "swr.example.test", time.Second)
		if err != nil || !fromCache || staleAddrs[0] != netip.MustParseAddr("1.1.1.1") {
			t.Fatalf("expected immediate stale result, got addrs=%v fromCache=%v err=%v", staleAddrs, fromCache, err)
		}

		select {
		case <-refreshDone:
		case <-time.After(time.Second):
			t.Fatal("background SWR DNS refresh did not run")
		}

		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			cur, _, _ := cache.lookup(context.Background(), "swr.example.test", time.Second)
			if len(cur) == 1 && cur[0] == netip.MustParseAddr("8.8.8.8") {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("cache entry was not updated after background refresh")
	})

	t.Run("NXDOMAIN is cached briefly while timeout errors are not cached", func(t *testing.T) {
		var nxCalls atomic.Int32
		nxCache := newDNSCache(func(ctx context.Context, host string) ([]netip.Addr, error) {
			nxCalls.Add(1)
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		})
		for i := 0; i < 3; i++ {
			if _, _, err := nxCache.lookup(context.Background(), "missing.example.test", time.Second); err == nil {
				t.Fatal("expected NXDOMAIN error")
			}
		}
		if got := nxCalls.Load(); got != 1 {
			t.Fatalf("expected NXDOMAIN negative cache to coalesce 3 lookups into 1, got %d", got)
		}

		var tmpCalls atomic.Int32
		tmpCache := newDNSCache(func(ctx context.Context, host string) ([]netip.Addr, error) {
			if tmpCalls.Add(1) == 1 {
				return nil, &net.DNSError{Err: "i/o timeout", Name: host, IsTimeout: true, IsTemporary: true}
			}
			return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
		})
		if _, _, err := tmpCache.lookup(context.Background(), "transient.example.test", time.Second); err == nil {
			t.Fatal("expected first lookup timeout error")
		}
		if addrs, _, err := tmpCache.lookup(context.Background(), "transient.example.test", time.Second); err != nil || len(addrs) != 1 {
			t.Fatalf("expected transient DNS timeout not to be cached, got addrs=%v err=%v", addrs, err)
		}
	})
}

func TestShutdownPendingUpgradeAndPlainHTTPIdleTimeout(t *testing.T) {
	t.Run("pending Upgrade aborted by shutdown returns 503 instead of 200 OK", func(t *testing.T) {
		upstreamEntered := make(chan struct{})
		releaseUpstream := make(chan struct{})
		slowWS := startTCPListener(t, func(c net.Conn) {
			_, _ = http.ReadRequest(bufio.NewReader(c))
			close(upstreamEntered)
			<-releaseUpstream
		})
		defer close(releaseUpstream)

		ps, proxySrv := startTestProxy(t, true)
		conn, err := tls.Dial("tcp", proxySrv.Listener.Addr().String(), &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"http/1.1"},
		})
		if err != nil {
			t.Fatalf("tls dial proxy: %v", err)
		}
		defer conn.Close()

		_, err = fmt.Fprintf(conn,
			"GET http://%s/ws HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
			slowWS.Addr().String(), slowWS.Addr().String(), basicAuthHeader("alice", "s3cr#tPass"),
		)
		if err != nil {
			t.Fatalf("write upgrade: %v", err)
		}

		<-upstreamEntered
		ps.closeActiveTunnels()

		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("read response after force close: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 Service Unavailable when shutdown cancels pending Upgrade, got %d", resp.StatusCode)
		}
	})

	t.Run("malformed 101 missing Connection Upgrade header is rejected with 502", func(t *testing.T) {
		badWS := startTCPListener(t, func(c net.Conn) {
			_, _ = http.ReadRequest(bufio.NewReader(c))
			_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
			_, _ = io.Copy(io.Discard, c)
		})

		_, proxySrv := startTestProxy(t, true)
		conn, err := tls.Dial("tcp", proxySrv.Listener.Addr().String(), &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"http/1.1"},
		})
		if err != nil {
			t.Fatalf("tls dial proxy: %v", err)
		}
		defer conn.Close()

		_, _ = fmt.Fprintf(conn,
			"GET http://%s/ws HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
			badWS.Addr().String(), badWS.Addr().String(), basicAuthHeader("alice", "s3cr#tPass"),
		)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("read malformed 101 response: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("expected 502 for 101 missing Connection: Upgrade, got %d", resp.StatusCode)
		}
	})

	t.Run("stalled plain-HTTP streaming body is aborted on TunnelIdleTimeout", func(t *testing.T) {
		stalled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("head-"))
			http.NewResponseController(w).Flush()
			<-r.Context().Done()
		}))
		defer stalled.Close()
		u, _ := url.Parse(stalled.URL)

		_, proxySrv := startTestProxy(t, true, withConfig(func(c *config) {
			c.TunnelIdleTimeout = 150 * time.Millisecond
		}))

		start := time.Now()
		req, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/stream", nil)
		req.Host = u.Host
		req.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "s3cr#tPass"))
		resp, err := proxySrv.Client().Do(req)
		if err != nil {
			t.Fatalf("do stream request: %v", err)
		}
		defer resp.Body.Close()

		_, readErr := io.ReadAll(resp.Body)
		if readErr == nil {
			t.Fatal("expected stream read error when upstream body stalls past idle timeout")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("stalled plain-HTTP stream took %v to abort", elapsed)
		}
	})

	t.Run("pending plain-HTTP header wait returns 503 on shutdown and 502 on idle timeout", func(t *testing.T) {
		hdrEntered := make(chan struct{}, 2)
		hdrRelease := make(chan struct{})
		defer close(hdrRelease)
		slowHdr := startTCPListener(t, func(c net.Conn) {
			_, _ = http.ReadRequest(bufio.NewReader(c))
			hdrEntered <- struct{}{}
			<-hdrRelease
		})

		// 1. Shutdown while waiting for upstream response headers must deliver 503 (not RST_STREAM).
		psShut, srvShut := startTestProxy(t, true)
		errCh := make(chan error, 1)
		statusCh := make(chan int, 1)
		go func() {
			req, _ := http.NewRequest(http.MethodGet, srvShut.URL+"/wait-hdr", nil)
			req.Host = slowHdr.Addr().String()
			req.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "s3cr#tPass"))
			resp, err := srvShut.Client().Do(req)
			if err != nil {
				errCh <- err
				return
			}
			resp.Body.Close()
			statusCh <- resp.StatusCode
		}()
		<-hdrEntered
		psShut.closeActiveTunnels()
		select {
		case err := <-errCh:
			t.Fatalf("expected clean 503 response on shutdown before headers, got transport error: %v", err)
		case code := <-statusCh:
			if code != http.StatusServiceUnavailable {
				t.Fatalf("expected 503 on shutdown before headers, got %d", code)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for 503 on pending plain-HTTP request")
		}

		// 2. Idle timeout while waiting for upstream response headers must deliver 502.
		_, srvIdle := startTestProxy(t, true, withConfig(func(c *config) {
			c.TunnelIdleTimeout = 120 * time.Millisecond
		}))
		reqIdle, _ := http.NewRequest(http.MethodGet, srvIdle.URL+"/wait-idle", nil)
		reqIdle.Host = slowHdr.Addr().String()
		reqIdle.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "s3cr#tPass"))
		respIdle, err := srvIdle.Client().Do(reqIdle)
		if err != nil {
			t.Fatalf("expected clean 502 response on header idle timeout, got error: %v", err)
		}
		respIdle.Body.Close()
		if respIdle.StatusCode != http.StatusBadGateway {
			t.Fatalf("expected 502 on header idle timeout, got %d", respIdle.StatusCode)
		}
	})
}

func TestPlainHTTPConcurrencyLimitAndAllowNoAuthCamouflage(t *testing.T) {
	t.Run("plain HTTP requests honor MaxConcurrentTunnels", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			http.NewResponseController(w).Flush()
			close(entered)
			<-release
		}))
		defer upstream.Close()
		u, _ := url.Parse(upstream.URL)

		ps, proxySrv := startTestProxy(t, true, withConfig(func(c *config) {
			c.MaxConcurrentTunnels = 1
		}))

		done1 := make(chan struct{})
		go func() {
			defer close(done1)
			req1, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/hold", nil)
			req1.Host = u.Host
			req1.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "s3cr#tPass"))
			resp1, err := proxySrv.Client().Do(req1)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp1.Body)
				resp1.Body.Close()
			}
		}()
		<-entered

		req2, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/second", nil)
		req2.Host = u.Host
		req2.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "s3cr#tPass"))
		resp2, err := proxySrv.Client().Do(req2)
		if err != nil {
			close(release)
			t.Fatalf("second plain HTTP request failed: %v", err)
		}
		resp2.Body.Close()
		if resp2.StatusCode != http.StatusServiceUnavailable {
			close(release)
			t.Fatalf("expected 503 when plain HTTP exceeds MaxConcurrentTunnels, got %d", resp2.StatusCode)
		}

		close(release)
		<-done1
		if len(ps.tunnelSem) != 0 {
			t.Fatalf("expected tunnel slot released after plain HTTP finished, got %d", len(ps.tunnelSem))
		}
	})

	t.Run("ALLOW_NO_AUTH and fake-auth self probes return 404 camouflage", func(t *testing.T) {
		_, openSrv := startTestProxy(t, false, withConfig(func(c *config) {
			c.ProxyUser = ""
			c.ProxyPass = ""
			c.AllowNoAuth = true
		}))
		for _, badConnect := range []string{"proxy.test.local:443", "127.0.0.1:22", "bad:99999"} {
			req, _ := http.NewRequest(http.MethodConnect, openSrv.URL, http.NoBody)
			req.Host = badConnect
			resp, err := openSrv.Client().Do(req)
			if err != nil {
				t.Fatalf("open proxy probe (%s) failed: %v", badConnect, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("expected 404 camouflage on ALLOW_NO_AUTH probe %q, got %d", badConnect, resp.StatusCode)
			}
		}

		// With auth enabled, wrong credentials against self host must return 404 without Proxy-Authenticate.
		_, authSrv := startTestProxy(t, false)
		selfProbe, _ := http.NewRequest(http.MethodConnect, authSrv.URL, http.NoBody)
		selfProbe.Host = "proxy.test.local:443"
		selfProbe.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "wrong-pass"))
		resp, err := authSrv.Client().Do(selfProbe)
		if err != nil {
			t.Fatalf("fake-auth self probe failed: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound || resp.Header.Get("Proxy-Authenticate") != "" {
			t.Fatalf("expected 404 without Proxy-Authenticate on fake-auth self probe, got status=%d hdr=%q",
				resp.StatusCode, resp.Header.Get("Proxy-Authenticate"))
		}
	})
}

func TestCachedSlowDialKeepsFullTimeoutAndDualStackPromotion(t *testing.T) {
	ln := startTCPListener(t, func(c net.Conn) { _, _ = c.Write([]byte("slow-ok")) })
	port := ln.Addr().(*net.TCPAddr).Port

	ps := newProxyServer(config{
		Domains:              []string{"proxy.test.local"},
		AllowNoAuth:          true,
		AllowPrivateIPs:      true,
		UpstreamDialTimeout:  600 * time.Millisecond,
		MaxConcurrentTunnels: 16,
	}, nil)
	defer ps.transport.CloseIdleConnections()

	ps.dialer.SetMultipathTCP(false)
	ps.dialer.ControlContext = func(ctx context.Context, _, _ string, _ syscall.RawConn) error {
		select {
		case <-time.After(380 * time.Millisecond): // > half (300ms), < full timeout (600ms)
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	ps.dns = newDNSCache(func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	})

	// Seed DNS cache so the next dial takes the fromCache=true path.
	if _, _, err := ps.dns.lookup(context.Background(), "slow-unchanged.example.test", time.Second); err != nil {
		t.Fatalf("seed lookup failed: %v", err)
	}

	c, err := ps.dialUpstream(context.Background(), "tcp", fmt.Sprintf("slow-unchanged.example.test:%d", port))
	if err != nil {
		t.Fatalf("expected slow cached dial (380ms < 600ms) to succeed when DNS IP is unchanged, got: %v", err)
	}
	got, _ := io.ReadAll(c)
	_ = c.Close()
	if string(got) != "slow-ok" {
		t.Fatalf("unexpected payload %q", string(got))
	}

	// Verify promote keeps opposite address family at index 1 for Happy Eyeballs.
	cache := newDNSCache(func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{
			netip.MustParseAddr("1.1.1.1"),
			netip.MustParseAddr("2606:4700:4700::1111"),
			netip.MustParseAddr("1.0.0.1"),
			netip.MustParseAddr("2606:4700:4700::1001"),
		}, nil
	})
	addrs, _, err := cache.lookup(context.Background(), "interleave.example.test", time.Second)
	if err != nil || !addrs[0].Is6() || !addrs[1].Is4() {
		t.Fatalf("expected RFC 8305 IPv6-first interleaving, got %v (err=%v)", addrs, err)
	}
	cache.promote("interleave.example.test", netip.MustParseAddr("1.0.0.1"))
	promoted, _, _ := cache.lookup(context.Background(), "interleave.example.test", time.Second)
	if promoted[0] != netip.MustParseAddr("1.0.0.1") || !promoted[1].Is6() {
		t.Fatalf("expected promoted v4 followed by opposite-family v6 at [1], got %v", promoted)
	}
}

func TestHTTPErrorLogDemotesHandshakeNoise(t *testing.T) {
	for msg, want := range map[string]slog.Level{
		"http: TLS handshake error from 198.51.100.7:4242: EOF":                                                     slog.LevelDebug,
		"http: TLS handshake error from 198.51.100.7:4242: acme/autocert: missing server name":                      slog.LevelDebug,
		`http: TLS handshake error from 198.51.100.7:4242: acme/autocert: host "x" not configured in HostWhitelist`: slog.LevelDebug,
		"http: TLS handshake error from 198.51.100.7:4242: client sent an HTTP request to an HTTPS server":          slog.LevelDebug,
		`http: TLS handshake error from 198.51.100.7:4242: 429 urn:ietf:params:acme:error:rateLimited: too many`:    slog.LevelWarn,
		`http: TLS handshake error from 198.51.100.7:4242: acme/autocert: unable to satisfy "u" for domain "d"`:     slog.LevelWarn,
		"http: TLS handshake error from [2001:db8::7]:4242: read tcp [::1]:443->[2001:db8::7]:4242: i/o timeout":    slog.LevelDebug,
		"http: TLS handshake error from 198.51.100.7:4242: remote error: tls: bad certificate":                      slog.LevelDebug,
		"http: TLS handshake error from 198.51.100.7:4242: tls: client offered only unsupported versions: [301]":    slog.LevelDebug,
		"http: TLS handshake error from 198.51.100.7:4242: open /cert-cache/proxy.foo.com: permission denied":       slog.LevelWarn,
		"http: TLS handshake error from [2001:db8::7]:4242: open /cert-cache/proxy.foo.com: permission denied":      slog.LevelWarn,
		"http: TLS handshake error from 198.51.100.7:4242: context deadline exceeded":                               slog.LevelWarn,
		`http: TLS handshake error from 198.51.100.7:4242: Get "https://acme.test/directory": EOF`:                  slog.LevelWarn,
		"httputil: ReverseProxy read error during body copy: unexpected EOF":                                        slog.LevelWarn,
	} {
		if got := httpErrorLogLevel(msg); got != want {
			t.Errorf("httpErrorLogLevel(%q) = %v, want %v", msg, got, want)
		}
	}

	var buf bytes.Buffer
	l := newHTTPErrorLog(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	l.Printf("http: TLS handshake error from 198.51.100.7:4242: EOF")
	if buf.Len() != 0 {
		t.Fatalf("expected handshake noise to be hidden at info level, got %q", buf.String())
	}
	l.Printf("http: superfluous response.WriteHeader call")
	if out := buf.String(); !strings.Contains(out, "level=WARN") || !strings.Contains(out, "superfluous") {
		t.Fatalf("expected other server errors at warn, got %q", out)
	}
}

func TestUnreadableCachedCertIsLoggedAtWarn(t *testing.T) {
	const domain = "proxy.review.test"
	cfg := config{Domains: []string{domain}, CertCacheDir: t.TempDir()}
	// A directory in place of the certificate file makes the cache read fail even when running as root.
	if err := os.Mkdir(filepath.Join(cfg.CertCacheDir, domain), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	logged := make(chan string, 8)
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.Config.ErrorLog = newHTTPErrorLog(slog.NewTextHandler(chanWriter(logged), &slog.HandlerOptions{Level: slog.LevelInfo}))
	srv.Config.TLSConfig = newCertManager(cfg).TLSConfig()
	ln := srv.Listener
	go func() { _ = srv.Config.ServeTLS(ln, "", "") }()
	defer srv.Config.Close()

	if c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{ServerName: domain, InsecureSkipVerify: true}); err == nil {
		c.Close()
		t.Fatal("expected handshake to fail when the cached certificate is unreadable")
	}
	select {
	case line := <-logged:
		if !strings.Contains(line, "level=WARN") || !strings.Contains(line, domain) {
			t.Fatalf("expected a warning naming the unreadable certificate, got %q", line)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("certificate cache failure was not logged at info level")
	}
}

type chanWriter chan string

func (w chanWriter) Write(p []byte) (int, error) {
	w <- string(p)
	return len(p), nil
}

func TestStagingCertCacheIsSeparateFromProduction(t *testing.T) {
	const domain = "proxy.review.test"
	prod := config{Domains: []string{domain}, CertCacheDir: t.TempDir()}
	staging := prod
	staging.AcmeStaging = true

	if err := ensureWritableDir(staging.certCachePath()); err != nil {
		t.Fatalf("prepare staging cache: %v", err)
	}
	stagingMgr, prodMgr := newCertManager(staging), newCertManager(prod)
	if stagingMgr.Client == nil || stagingMgr.Client.DirectoryURL != letsEncryptStagingDirectory {
		t.Fatalf("staging manager does not use the staging directory: %+v", stagingMgr.Client)
	}
	if prodMgr.Client != nil {
		t.Fatalf("production manager must use the default ACME client, got %+v", prodMgr.Client)
	}

	ctx := context.Background()
	if err := stagingMgr.Cache.Put(ctx, domain, []byte("staging")); err != nil {
		t.Fatalf("store staging certificate: %v", err)
	}
	if data, err := prodMgr.Cache.Get(ctx, domain); err != autocert.ErrCacheMiss {
		t.Fatalf("production must not see the staging certificate, got data=%q err=%v", data, err)
	}
	if err := prodMgr.Cache.Put(ctx, domain, []byte("production")); err != nil {
		t.Fatalf("store production certificate: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(prod.CertCacheDir, domain)); err != nil || string(data) != "production" {
		t.Fatalf("production cache location changed: data=%q err=%v", data, err)
	}
	if data, err := stagingMgr.Cache.Get(ctx, domain); err != nil || string(data) != "staging" {
		t.Fatalf("staging certificate was overwritten: data=%q err=%v", data, err)
	}
}

func TestUpgradeRequestIdleTimeout(t *testing.T) {
	const idle = 200 * time.Millisecond
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		if r.Header.Get("Upgrade") == "websocket" {
			conn, bufrw, err := rc.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = bufrw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			_ = bufrw.Flush()
			_, _ = io.Copy(conn, bufrw)
			return
		}
		if r.URL.Path == "/flood" {
			buf := make([]byte, 64<<10)
			for {
				if _, err := w.Write(buf); err != nil {
					return
				}
			}
		}
		_, _ = w.Write([]byte("head-"))
		_ = rc.Flush()
		<-r.Context().Done()
	}))
	defer upstream.Close()

	start := func(t *testing.T, path, upgrade string) (*proxyServer, net.Conn, *bufio.Reader, *http.Response) {
		t.Helper()
		ps, proxySrv := startTestProxy(t, true, withConfig(func(c *config) { c.TunnelIdleTimeout = idle }))
		conn, err := tls.Dial("tcp", proxySrv.Listener.Addr().String(), &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"http/1.1"},
		})
		if err != nil {
			t.Fatalf("tls dial proxy: %v", err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = fmt.Fprintf(conn,
			"GET %s%s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n",
			upstream.URL, path, strings.TrimPrefix(upstream.URL, "http://"), basicAuthHeader("alice", "s3cr#tPass"), upgrade,
		)
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		return ps, conn, br, resp
	}
	waitReleased := func(t *testing.T, ps *proxyServer) {
		t.Helper()
		for deadline := time.Now().Add(2 * time.Second); len(ps.tunnelSem) > 0; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("tunnel slot was not released after TunnelIdleTimeout")
			}
		}
	}

	t.Run("stalled non-101 response is aborted", func(t *testing.T) {
		ps, _, _, resp := start(t, "/stall", "h2c")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected upstream 200 to pass through, got %d", resp.StatusCode)
		}
		waitReleased(t, ps)
		if body, err := io.ReadAll(resp.Body); err == nil {
			t.Fatalf("expected truncated body error, got clean EOF after %q", body)
		}
	})

	t.Run("non-101 response to a client that stops reading is aborted", func(t *testing.T) {
		ps, conn, _, resp := start(t, "/flood", "h2c")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected upstream 200 to pass through, got %d", resp.StatusCode)
		}
		// Stop reading long enough to be aborted, then drain: the endless body must have been cut short.
		// Draining also unblocks the TLS close_notify, which crypto/tls may otherwise wait on for 5s.
		time.Sleep(4 * idle)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.Copy(io.Discard, resp.Body); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("expected truncated body after the client stalled past the idle timeout, got %v", err)
		}
		waitReleased(t, ps)
	})

	t.Run("active 101 tunnel outlives the idle timeout, then is reclaimed when silent", func(t *testing.T) {
		ps, conn, br, resp := start(t, "/ws", "websocket")
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("expected 101, got %d", resp.StatusCode)
		}
		echo := make([]byte, 4)
		for began := time.Now(); time.Since(began) < 4*idle; time.Sleep(idle / 8) {
			if _, err := conn.Write([]byte("ping")); err != nil {
				t.Fatalf("active tunnel write failed after %v: %v", time.Since(began), err)
			}
			if _, err := io.ReadFull(br, echo); err != nil || string(echo) != "ping" {
				t.Fatalf("active tunnel echo failed after %v: %q %v", time.Since(began), echo, err)
			}
		}
		waitReleased(t, ps)
	})
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUpgradeAbortedBeforeHandoverIsRejected(t *testing.T) {
	upstream := startTCPListener(t, func(c net.Conn) {
		_, _ = http.ReadRequest(bufio.NewReader(c))
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_, _ = io.Copy(io.Discard, c)
	})

	for _, tc := range []struct {
		name  string
		idle  time.Duration
		abort func(*proxyServer)
		want  int
	}{
		{"shutdown", 30 * time.Second, (*proxyServer).closeActiveTunnels, http.StatusServiceUnavailable},
		{"shutdown without idle timeout", 0, (*proxyServer).closeActiveTunnels, http.StatusServiceUnavailable},
		{"idle timeout", 40 * time.Millisecond, func(*proxyServer) {}, http.StatusBadGateway},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ps := newProxyServer(config{
				Domains:              []string{"proxy.test.local"},
				AllowNoAuth:          true,
				AllowPrivateIPs:      true,
				UpstreamDialTimeout:  5 * time.Second,
				TunnelIdleTimeout:    tc.idle,
				MaxConcurrentTunnels: 4,
			}, nil)
			// Hold the upstream's 101 back until the request has been aborted.
			ps.httpProxy.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				resp, err := ps.transport.RoundTrip(r)
				tc.abort(ps)
				<-r.Context().Done()
				return resp, err
			})
			srv := httptest.NewServer(http.HandlerFunc(ps.handle))
			defer srv.Close()

			conn, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatalf("dial proxy: %v", err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = fmt.Fprintf(conn, "GET http://%[1]s/ws HTTP/1.1\r\nHost: %[1]s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", upstream.Addr())
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("expected %d for an Upgrade aborted before the handover, got %d", tc.want, resp.StatusCode)
			}
		})
	}

	t.Run("watchdog that already fired is not reported as stopped", func(t *testing.T) {
		var act tunnelActivity
		fired, release := make(chan struct{}), make(chan struct{})
		stop := act.startWatchdog(20*time.Millisecond, func() { close(fired); <-release })
		defer close(release)
		<-fired // onTimeout is still running, so the abort has not happened yet
		if stop() {
			t.Fatal("stop reported success although the timeout had already fired")
		}
		if stop := act.startWatchdog(time.Minute, func() {}); !stop() {
			t.Fatal("stop reported failure for a watchdog that had not fired")
		}

		ps := newProxyServer(config{Domains: []string{"proxy.test.local"}, AllowNoAuth: true, TunnelIdleTimeout: time.Minute, MaxConcurrentTunnels: 1}, nil)
		state := &httpReqState{isUpgrade: true, stopIdle: stop}
		req := httptest.NewRequest(http.MethodGet, "http://upstream.test/ws", nil)
		req = req.WithContext(context.WithValue(req.Context(), httpReqStateCtxKey{}, state))
		req.Header.Set("Upgrade", "websocket")
		err := ps.httpProxy.ModifyResponse(&http.Response{
			StatusCode: http.StatusSwitchingProtocols,
			Header:     http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}},
			Body:       http.NoBody,
			Request:    req,
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected the 101 to be rejected once the watchdog has fired, got %v", err)
		}
	})
}

// lateEOFBody holds back the end of a request body until release is closed.
type lateEOFBody struct {
	io.ReadCloser
	left    int64
	release <-chan struct{}
	seen    chan<- struct{}
}

func (b *lateEOFBody) Read(p []byte) (int, error) {
	if b.left == 0 {
		b.left--
		<-b.release
		defer close(b.seen)
	}
	n, err := b.ReadCloser.Read(p)
	b.left -= int64(n)
	return n, err
}

// The upstream may answer an upload before the proxy is done with the request body.
func TestHTTP1AnswerDuringUpload(t *testing.T) {
	const half = 64 << 10 // more than the transport buffers, so it is sent on without delay

	// post starts an upload of 2*half bytes and sends the first half.
	post := func(t *testing.T, srv *httptest.Server, upstream http.HandlerFunc) (*tls.Conn, *bufio.Reader) {
		up := httptest.NewServer(upstream)
		t.Cleanup(up.Close)
		conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = fmt.Fprintf(conn, "POST %s/ HTTP/1.1\r\nHost: upstream\r\nContent-Length: %d\r\nProxy-Authorization: %s\r\n\r\n%s",
			up.URL, 2*half, basicAuthHeader("alice", "s3cr#tPass"), strings.Repeat("1", half))
		return conn, bufio.NewReader(conn)
	}
	// expect reads one half of the answer.
	expect := func(t *testing.T, r io.Reader, digit string) {
		t.Helper()
		got := make([]byte, half)
		if n, err := io.ReadFull(r, got); err != nil || string(got) != strings.Repeat(digit, half) {
			t.Fatalf("answer broke off after %d of %d bytes: %v", n, half, err)
		}
	}

	t.Run("answer starts before the upload is complete", func(t *testing.T) {
		t.Parallel()
		_, srv := startTestProxy(t, true)
		conn, br := post(t, srv, func(w http.ResponseWriter, r *http.Request) {
			_ = http.NewResponseController(w).EnableFullDuplex()
			_, _ = io.CopyN(w, r.Body, half)
			w.(http.Flusher).Flush()
			_, _ = io.Copy(w, r.Body)
		})
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("no answer while the upload is open: %v", err)
		}
		expect(t, resp.Body, "1")
		_, _ = io.WriteString(conn, strings.Repeat("2", half))
		expect(t, resp.Body, "2")
	})

	// curl does this when an upload is refused.
	t.Run("client stops uploading once it is answered", func(t *testing.T) {
		t.Parallel()
		_, srv := startTestProxy(t, true)
		_, br := post(t, srv, func(w http.ResponseWriter, r *http.Request) {
			_ = http.NewResponseController(w).EnableFullDuplex()
			_, _ = io.CopyN(w, r.Body, half)
		})
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("no answer while the upload is open: %v", err)
		}
		expect(t, resp.Body, "1")
		if n, err := io.Copy(io.Discard, resp.Body); n != 0 || err != nil {
			t.Fatalf("answer does not end: %d more bytes, %v", n, err)
		}
	})

	t.Run("proxy notices the end of the upload late", func(t *testing.T) {
		t.Parallel()
		ps, srv := startTestProxy(t, true)
		released, seen := make(chan struct{}), make(chan struct{})
		release := sync.OnceFunc(func() { close(released) })
		transport := ps.httpProxy.Transport
		ps.httpProxy.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			r.Body = &lateEOFBody{ReadCloser: r.Body, left: r.ContentLength, release: released, seen: seen}
			return transport.RoundTrip(r)
		})
		conn, br := post(t, srv, func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			_, _ = w.Write(b[:half])
			w.(http.Flusher).Flush()
			select {
			case <-seen:
			case <-r.Context().Done():
			}
			time.Sleep(50 * time.Millisecond) // time for a wrongly dropped connection to close
			_, _ = w.Write(b[half:])
		})
		t.Cleanup(release)
		_, _ = io.WriteString(conn, strings.Repeat("2", half))
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("read answer: %v", err)
		}
		expect(t, resp.Body, "1")
		release()
		expect(t, resp.Body, "2")
	})
}

func TestRejectedRequestBodyTimeout(t *testing.T) {
	const timeout = 300 * time.Millisecond
	dial := func(t *testing.T, srv *httptest.Server) (*tls.Conn, *bufio.Reader) {
		conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		return conn, bufio.NewReader(conn)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(w, r.Body)
	}))
	t.Cleanup(upstream.Close)

	for name, request := range map[string]string{
		"direct visit":   "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\na",
		"no credentials": "POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1000\r\n\r\na",
		"chunked":        "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ps, srv := startTestProxy(t, false)
			ps.rejectTimeout = timeout
			conn, br := dial(t, srv)
			_, _ = io.WriteString(conn, request)
			if _, err := io.Copy(io.Discard, br); err != nil {
				t.Fatalf("connection of a stalled client was not closed: %v", err)
			}
		})
	}

	t.Run("accepted upload may pause, also after a rejection", func(t *testing.T) {
		t.Parallel()
		ps, srv := startTestProxy(t, true)
		ps.rejectTimeout = timeout
		conn, br := dial(t, srv)
		post := func(auth string) {
			_, _ = fmt.Fprintf(conn, "POST %s/ HTTP/1.1\r\nHost: upstream\r\nContent-Length: 2\r\n%s\r\na", upstream.URL, auth)
		}
		expect := func(status int, body string) {
			t.Helper()
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatalf("read answer: %v", err)
			}
			got, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != status || (body != "" && string(got) != body) {
				t.Fatalf("got status %d, body %q, error %v; want %d %q", resp.StatusCode, got, err, status, body)
			}
		}
		post("")
		_, _ = io.WriteString(conn, "b")
		expect(http.StatusProxyAuthRequired, "")
		time.Sleep(2 * timeout)
		post("Proxy-Authorization: " + basicAuthHeader("alice", "s3cr#tPass") + "\r\n")
		time.Sleep(2 * timeout)
		_, _ = io.WriteString(conn, "b")
		expect(http.StatusOK, "ab")
	})
}

func TestDNSCacheRefreshDoesNotEvictWhenFull(t *testing.T) {
	c := newDNSCache(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	})
	now := time.Now()
	for i := range dnsCacheMaxEntries {
		c.entries[fmt.Sprintf("h%d.example", i)] = dnsEntry{
			addrs:     []netip.Addr{netip.MustParseAddr("93.184.216.34")},
			freshAt:   now.Add(time.Hour),
			expiresAt: now.Add(time.Hour),
		}
	}
	if _, err := c.refresh(context.Background(), "h0.example", time.Second); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if len(c.entries) != dnsCacheMaxEntries {
		t.Fatalf("refreshing a cached key evicted another entry: have %d entries", len(c.entries))
	}
	if _, err := c.refresh(context.Background(), "new.example", time.Second); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if _, ok := c.entries["new.example"]; !ok || len(c.entries) != dnsCacheMaxEntries {
		t.Fatalf("expected new key inserted at capacity, have %d entries", len(c.entries))
	}
}

// testTunnel is an open CONNECT tunnel, independent of the protocol that carries it.
type testTunnel struct {
	io.Reader
	io.Writer
	closeWrite func() error
}

// startTunnelUpstream runs handler on every connection of a tunnel opened with proto.
func startTunnelUpstream(t *testing.T, proto string, handler func(c *net.TCPConn, r io.Reader)) (target string) {
	t.Helper()
	return startTCPListener(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		if proto == "upgrade" {
			if _, err := http.ReadRequest(br); err != nil {
				return
			}
			_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		}
		handler(c.(*net.TCPConn), br)
	}).Addr().String()
}

func expectTunnelsReleased(t *testing.T, ps *proxyServer, within time.Duration) {
	t.Helper()
	for deadline := time.Now().Add(within); len(ps.tunnelSem) > 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("tunnel slot was not released")
		}
	}
}

// openTestTunnel opens a tunnel over a new "HTTP/1.1" or "HTTP/2" proxy connection.
// "upgrade" is an HTTP/1.1 request that the target answers with 101.
func openTestTunnel(t *testing.T, srv *httptest.Server, proto, target string) *testTunnel {
	t.Helper()
	addr := srv.Listener.Addr().String()
	auth := basicAuthHeader("alice", "s3cr#tPass")

	if proto == "HTTP/2" {
		pr, pw := io.Pipe()
		resp, err := dialH2ClientConn(t, addr, nil).RoundTrip(&http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Scheme: "https", Host: target},
			Host:   target,
			Header: http.Header{"Proxy-Authorization": []string{auth}},
			Body:   pr,
		})
		if err != nil {
			t.Fatalf("%s CONNECT %s: %v", proto, target, err)
		}
		t.Cleanup(func() { _ = pw.Close(); _ = resp.Body.Close() })
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s CONNECT %s: status %d", proto, target, resp.StatusCode)
		}
		return &testTunnel{Reader: resp.Body, Writer: pw, closeWrite: pw.Close}
	}

	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	method, uri, extra, want := http.MethodConnect, target, "", http.StatusOK
	if proto == "upgrade" {
		method, uri, want = http.MethodGet, "http://"+target+"/", http.StatusSwitchingProtocols
		extra = "Connection: Upgrade\r\nUpgrade: websocket\r\n"
	}
	if _, err := fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n%s\r\n", method, uri, target, auth, extra); err != nil {
		t.Fatalf("write %s: %v", method, err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: method})
	if err != nil {
		t.Fatalf("%s %s %s: %v", proto, method, target, err)
	}
	if resp.StatusCode != want {
		t.Fatalf("%s %s %s: status %d", proto, method, target, resp.StatusCode)
	}
	return &testTunnel{Reader: br, Writer: conn, closeWrite: conn.CloseWrite}
}

func forEachProtocol(t *testing.T, fn func(t *testing.T, proto string)) {
	for _, proto := range []string{"HTTP/1.1", "HTTP/2"} {
		t.Run(proto, func(t *testing.T) { t.Parallel(); fn(t, proto) })
	}
}

func startEchoUpstream(t *testing.T) (port string) {
	t.Helper()
	ln := startTCPListener(t, func(c net.Conn) { _, _ = io.Copy(c, c) })
	_, port, _ = net.SplitHostPort(ln.Addr().String())
	return port
}

func expectEcho(t *testing.T, tun *testTunnel, msg string) {
	t.Helper()
	if _, err := io.WriteString(tun, msg); err != nil {
		t.Fatalf("write to tunnel: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(tun, got); err != nil || string(got) != msg {
		t.Fatalf("echo through tunnel: got (%q, %v), want %q", got, err, msg)
	}
}

const dnsTypeAAAA = 28

// startFakeDNS answers every name with 127.0.0.1 and ::1 unless drop, which gets the
// query type and how often that type was asked for, tells it to stay silent. Each
// call of the returned function makes a resolver that uses this server.
func startFakeDNS(t *testing.T, drop func(qtype uint16, nth int) bool) func() *net.Resolver {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		seen := make(map[uint16]int)
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			end := 12 // the question follows the header
			for end < n && buf[end] != 0 {
				end += int(buf[end]) + 1
			}
			if end += 5; end > n {
				continue
			}
			qtype := binary.BigEndian.Uint16(buf[end-4:])
			seen[qtype]++
			if drop(qtype, seen[qtype]) {
				continue
			}
			ip := netip.MustParseAddr("127.0.0.1")
			if qtype == dnsTypeAAAA {
				ip = netip.IPv6Loopback()
			}
			reply := append([]byte{buf[0], buf[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}, buf[12:end]...)
			reply = append(reply, 0xc0, 12) // name: pointer to the question
			reply = binary.BigEndian.AppendUint16(reply, qtype)
			reply = append(reply, 0, 1, 0, 0, 0, 60)
			reply = binary.BigEndian.AppendUint16(reply, uint16(len(ip.AsSlice())))
			_, _ = pc.WriteTo(append(reply, ip.AsSlice()...), from)
		}
	}()
	return func() *net.Resolver {
		return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp4", pc.LocalAddr().String())
		}}
	}
}

func dualStack() (v4, v6 bool) { return true, true }

func TestConnectSurvivesLostDNSQueries(t *testing.T) {
	port := startEchoUpstream(t)
	cases := map[string]func(qtype uint16, nth int) bool{
		"first queries lost":  func(_ uint16, nth int) bool { return nth == 1 },
		"AAAA never answered": func(qtype uint16, _ int) bool { return qtype == dnsTypeAAAA },
	}
	for name, drop := range cases {
		t.Run(name, func(t *testing.T) {
			forEachProtocol(t, func(t *testing.T, proto string) {
				ps, srv := startTestProxy(t, true)
				newResolver := startFakeDNS(t, drop)
				ps.dns = newDNSCache((&hostResolver{
					primary:    newResolver().LookupNetIP,
					backup:     newResolver().LookupNetIP,
					routes:     dualStack,
					retryDelay: 100 * time.Millisecond,
				}).lookup)

				start := time.Now()
				expectEcho(t, openTestTunnel(t, srv, proto, "lossy.example.test:"+port), "ping")
				// Go's resolver alone needs 5s to resend a query.
				if elapsed := time.Since(start); elapsed > 3*time.Second {
					t.Fatalf("tunnel took %v", elapsed)
				}
			})
		})
	}
}

func TestHostResolver(t *testing.T) {
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	notFound := &net.DNSError{Err: "no such host", IsNotFound: true}
	timeout := &net.DNSError{Err: "i/o timeout", IsTimeout: true, IsTemporary: true}

	// reply answers after delay, or never if delay is negative.
	reply := func(ctx context.Context, delay time.Duration, addr netip.Addr, err error) ([]netip.Addr, error) {
		if delay < 0 {
			<-ctx.Done()
			return nil, timeout
		}
		time.Sleep(delay)
		if err != nil {
			return nil, err
		}
		return []netip.Addr{addr}, nil
	}
	type answer struct {
		delay time.Duration
		err   error
	}
	cases := []struct {
		name         string
		hasV4, hasV6 bool
		a, aaaa      answer
		want         []netip.Addr
		wantErr      error
	}{
		{"both families", true, true, answer{}, answer{}, []netip.Addr{v6, v4}, nil},
		{"no IPv6 route skips AAAA", true, false, answer{}, answer{}, []netip.Addr{v4}, nil},
		{"AAAA missing on a dual-stack host", true, true, answer{}, answer{delay: -1}, []netip.Addr{v4}, errPartialAnswer},
		{"late AAAA is worth waiting for without an IPv4 route", false, true, answer{}, answer{delay: 4 * dnsResolutionDelay}, []netip.Addr{v6, v4}, nil},
		{"late A is worth waiting for", true, true, answer{delay: 4 * dnsResolutionDelay}, answer{}, []netip.Addr{v6, v4}, nil},
		{"IPv4-only name", true, true, answer{}, answer{err: notFound}, []netip.Addr{v4}, nil},
		{"IPv6-only name", true, true, answer{err: notFound}, answer{delay: 4 * dnsResolutionDelay}, []netip.Addr{v6}, nil},
		{"unknown name", true, true, answer{err: notFound}, answer{err: notFound}, nil, notFound},
		{"one timeout is not proof that the name is unknown", true, true, answer{err: notFound}, answer{err: timeout}, nil, timeout},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			lookup := func(ctx context.Context, network, _ string) ([]netip.Addr, error) {
				if network == "ip6" {
					return reply(ctx, tc.aaaa.delay, v6, tc.aaaa.err)
				}
				return reply(ctx, tc.a.delay, v4, tc.a.err)
			}
			h := &hostResolver{
				primary: lookup, backup: lookup, retryDelay: time.Second,
				routes: func() (bool, bool) { return tc.hasV4, tc.hasV6 },
			}
			got, err := h.lookup(context.Background(), "host.example.test")
			if !slices.Equal(got, tc.want) || err != tc.wantErr {
				t.Fatalf("got (%v, %v), want (%v, %v)", got, err, tc.want, tc.wantErr)
			}
		})
	}

	t.Run("incomplete answer is usable but refreshed soon", func(t *testing.T) {
		c := newDNSCache(func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{v4}, errPartialAnswer
		})
		addrs, _, err := c.lookup(context.Background(), "host.example.test", time.Second)
		if err != nil || !slices.Equal(addrs, []netip.Addr{v4}) {
			t.Fatalf("got (%v, %v)", addrs, err)
		}
		if ttl := time.Until(c.entries["host.example.test"].freshAt); ttl > dnsPartialTTL {
			t.Fatalf("incomplete answer stays fresh for %v", ttl)
		}
	})
}

func TestBrokenIPv6IsNotTriedFirstAgain(t *testing.T) {
	port := startEchoUpstream(t)
	forEachProtocol(t, func(t *testing.T, proto string) {
		ps, srv := startTestProxy(t, true)
		var v6Dials atomic.Int32
		ps.dialer.SetMultipathTCP(false)
		ps.dialer.ControlContext = func(ctx context.Context, _, address string, _ syscall.RawConn) error {
			if !strings.HasPrefix(address, "[") {
				return nil
			}
			v6Dials.Add(1)
			<-ctx.Done() // routed, but nothing ever answers
			return ctx.Err()
		}
		ps.dns = newDNSCache(func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("127.0.0.1")}, nil
		})
		connect := func(host string, wantV6Dials int32) {
			t.Helper()
			v6Dials.Store(0)
			expectEcho(t, openTestTunnel(t, srv, proto, host+":"+port), "ping")
			if got := v6Dials.Load(); got != wantV6Dials {
				t.Fatalf("%s: %d IPv6 dials, want %d", host, got, wantV6Dials)
			}
		}

		connect("host0.example.test", 1)
		if _, err := ps.dns.refresh(context.Background(), "host0.example.test", time.Second); err != nil {
			t.Fatal(err)
		}
		connect("host0.example.test", 0) // the refresh kept the working address in front
		for i := 1; i < v6LossLimit; i++ {
			connect(fmt.Sprintf("host%d.example.test", i), 1)
		}
		connect("new.example.test", 0) // by now IPv6 is known to be broken for every name
	})
}

func TestIPv6PreferenceRecovers(t *testing.T) {
	v4a, v4b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	v6 := netip.MustParseAddr("2001:db8::1")
	const host = "host.example.test"
	answer := []netip.Addr{v6, v4a, v4b}
	c := newDNSCache(func(context.Context, string) ([]netip.Addr, error) { return answer, nil })
	resolve := func(want ...netip.Addr) {
		t.Helper()
		got, err := c.refresh(context.Background(), host, time.Second)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("got (%v, %v), want %v", got, err, want)
		}
	}

	resolve(v6, v4a, v4b)
	c.promote(host, v4b)
	resolve(v4b, v6, v4a)
	answer = []netip.Addr{v6, v4a} // the preferred address is gone, its family stays first
	resolve(v4a, v6)
	c.mu.Lock()
	e := c.entries[host]
	e.preferredUntil = time.Now().Add(-time.Second)
	c.entries[host] = e
	c.mu.Unlock()
	resolve(v6, v4a)

	for range v6LossLimit - 1 {
		c.recordRace(v6, v4a)
	}
	c.recordRace(v6, v6) // a win in between: IPv6 works, the names were at fault
	c.recordRace(v6, v4a)
	resolve(v6, v4a)
	for range v6LossLimit {
		c.recordRace(v6, v4a)
	}
	resolve(v4a, v6)
	c.recordRace(v4a, v4a) // says nothing about IPv6
	resolve(v4a, v6)
	c.recordRace(v4a, v6)
	resolve(v6, v4a)
}

func TestTunnelIdleTimeout(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		t.Setenv("PROXY_DOMAINS", "proxy.test.local")
		t.Setenv("ALLOW_NO_AUTH", "true")
		t.Setenv("TUNNEL_IDLE_TIMEOUT", "")
		cfg, err := loadConfig()
		if err != nil || cfg.TunnelIdleTimeout != time.Hour {
			t.Fatalf("got (%v, %v), want 1h", cfg.TunnelIdleTimeout, err)
		}
	})

	port := startEchoUpstream(t)
	forEachProtocol(t, func(t *testing.T, proto string) {
		const idle = 400 * time.Millisecond
		ps, srv := startTestProxy(t, true, withConfig(func(c *config) { c.TunnelIdleTimeout = idle }))
		tun := openTestTunnel(t, srv, proto, "127.0.0.1:"+port)
		for range 8 { // twice the timeout, with pauses that stay below it
			expectEcho(t, tun, "keep-alive")
			time.Sleep(idle / 4)
		}
		start := time.Now()
		_, _ = io.Copy(io.Discard, tun)
		if silent := time.Since(start); silent > 10*idle {
			t.Fatalf("silent tunnel stayed open for %v", silent)
		}
		for deadline := time.Now().Add(2 * time.Second); len(ps.tunnelSem) > 0; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("tunnel slot was not released")
			}
		}
	})
}

// scriptedReader returns the given sizes one Read at a time and records the buffers.
type scriptedReader struct {
	sizes   []int
	buffers []int
}

func (r *scriptedReader) Read(p []byte) (int, error) {
	r.buffers = append(r.buffers, len(p))
	if len(r.sizes) == 0 {
		return 0, io.EOF
	}
	n := r.sizes[0]
	r.sizes = r.sizes[1:]
	return n, nil
}

func TestCopyStreamBufferFollowsTraffic(t *testing.T) {
	const small, medium, large = 4 << 10, 16 << 10, 64 << 10
	r := &scriptedReader{sizes: []int{100, small, medium, large, 30000, 5000, 100, small, small - 1}}
	n, err := copyStream(io.Discard, r, nil)
	if want := int64(100 + small + medium + large + 30000 + 5000 + 100 + small + small - 1); n != want || err != nil {
		t.Fatalf("copied (%d, %v), want %d", n, err, want)
	}
	want := []int{small, small, medium, large, large, medium, medium, small, medium, small}
	if !slices.Equal(r.buffers, want) {
		t.Fatalf("buffer sizes %v, want %v", r.buffers, want)
	}
}

func TestTunnelTransfersIntactInBothDirections(t *testing.T) {
	const size = 6 << 20
	payload := func(seed uint64) []byte {
		b := make([]byte, size)
		_, _ = mathrand.NewChaCha8([32]byte{byte(seed)}).Read(b)
		return b
	}
	up, down := payload(1), payload(2)
	// send writes b in uneven pieces so that every buffer size is used.
	send := func(w io.Writer, b []byte, seed uint64) error {
		rnd := mathrand.New(mathrand.NewPCG(seed, seed))
		for len(b) > 0 {
			n := min(len(b), 1+rnd.IntN(1<<(6+rnd.IntN(12))))
			if _, err := w.Write(b[:n]); err != nil {
				return err
			}
			b = b[n:]
		}
		return nil
	}

	forEachProtocol(t, func(t *testing.T, proto string) {
		gotUp := make(chan []byte, 1)
		ln := startTCPListener(t, func(c net.Conn) {
			sent := make(chan struct{})
			go func() { defer close(sent); _ = send(c, down, 3) }()
			b, _ := io.ReadAll(c)
			<-sent
			gotUp <- b
		})
		_, srv := startTestProxy(t, true)
		tun := openTestTunnel(t, srv, proto, ln.Addr().String())
		sendErr := make(chan error, 1)
		go func() {
			err := send(tun, up, 4)
			_ = tun.closeWrite()
			sendErr <- err
		}()
		gotDown, err := io.ReadAll(tun)
		if err != nil || !bytes.Equal(gotDown, down) {
			t.Fatalf("download differs: %d of %d bytes, err=%v", len(gotDown), size, err)
		}
		if err := <-sendErr; err != nil {
			t.Fatalf("upload: %v", err)
		}
		if got := <-gotUp; !bytes.Equal(got, up) {
			t.Fatalf("upload differs: %d of %d bytes", len(got), size)
		}
	})
}

// HTTP/2 cannot do this: net/http only ends the response by ending the whole stream,
// see TestConnectHTTP2DownlinkEOFReturnsImmediately.
func TestHTTP1UploadContinuesAfterUpstreamHalfClose(t *testing.T) {
	const drain = 300 * time.Millisecond
	for _, proto := range []string{"HTTP/1.1", "upgrade"} {
		open := func(t *testing.T) (*proxyServer, *testTunnel, <-chan string) {
			received := make(chan string, 1)
			target := startTunnelUpstream(t, proto, func(c *net.TCPConn, r io.Reader) {
				_, _ = io.WriteString(c, "bye")
				_ = c.CloseWrite()
				b, _ := io.ReadAll(r)
				received <- string(b)
			})
			ps, srv := startTestProxy(t, true)
			ps.drainTimeout = drain
			tun := openTestTunnel(t, srv, proto, target)
			if b, err := io.ReadAll(tun); err != nil || string(b) != "bye" {
				t.Fatalf("download: got (%q, %v)", b, err)
			}
			return ps, tun, received
		}

		t.Run(proto+"/steady upload outlives the timeout", func(t *testing.T) {
			t.Parallel()
			ps, tun, received := open(t)
			for range 10 {
				time.Sleep(drain / 3)
				if _, err := io.WriteString(tun, "0123456789"); err != nil {
					t.Fatalf("upload cut off: %v", err)
				}
			}
			_ = tun.closeWrite()
			if got, want := <-received, strings.Repeat("0123456789", 10); got != want {
				t.Fatalf("upstream received %d bytes, want %d", len(got), len(want))
			}
			expectTunnelsReleased(t, ps, 10*drain)
		})

		t.Run(proto+"/silent client is cut off", func(t *testing.T) {
			t.Parallel()
			ps, _, received := open(t)
			select {
			case <-received:
			case <-time.After(10 * drain):
				t.Fatal("upstream connection was not closed")
			}
			expectTunnelsReleased(t, ps, 10*drain)
		})
	}

	t.Run("time spent writing to a slow upstream does not count", func(t *testing.T) {
		t.Parallel()
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		d := &drainReader{Reader: server, conn: server, timeout: drain}
		d.startDrain()
		time.Sleep(2 * drain)
		go func() { _, _ = client.Write([]byte("late")) }()
		buf := make([]byte, 8)
		if n, err := d.Read(buf); err != nil || string(buf[:n]) != "late" {
			t.Fatalf("got (%q, %v)", buf[:n], err)
		}
	})
}

// A client that has finished sending may be gone, and the upstream may not care.
func TestHalfClosedTunnelIsReclaimed(t *testing.T) {
	const halfClose = 400 * time.Millisecond

	// open runs after on the upstream once the client has finished sending.
	open := func(t *testing.T, proto string, idle time.Duration, after func(net.Conn)) (*proxyServer, *testTunnel) {
		target := startTunnelUpstream(t, proto, func(c *net.TCPConn, r io.Reader) {
			_, _ = io.Copy(io.Discard, r)
			after(c)
		})
		ps, srv := startTestProxy(t, true, withConfig(func(c *config) { c.TunnelIdleTimeout = idle }))
		ps.halfCloseIdle = halfClose
		tun := openTestTunnel(t, srv, proto, target)
		_ = tun.closeWrite()
		return ps, tun
	}

	for _, proto := range []string{"HTTP/1.1", "HTTP/2", "upgrade"} {
		for _, idle := range []time.Duration{time.Hour, 0} {
			t.Run(fmt.Sprintf("%s/silent upstream/idle=%v", proto, idle), func(t *testing.T) {
				t.Parallel()
				hold := make(chan struct{})
				t.Cleanup(func() { close(hold) })
				ps, _ := open(t, proto, idle, func(net.Conn) { <-hold })
				expectTunnelsReleased(t, ps, 10*halfClose)
			})
		}

		t.Run(proto+"/active download outlives the timeout", func(t *testing.T) {
			t.Parallel()
			ps, tun := open(t, proto, time.Hour, func(c net.Conn) {
				for range 10 {
					time.Sleep(halfClose / 4)
					_, _ = io.WriteString(c, "0123456789")
				}
			})
			got, err := io.ReadAll(tun)
			if want := strings.Repeat("0123456789", 10); err != nil || string(got) != want {
				t.Fatalf("download cut off: got %d bytes, err %v", len(got), err)
			}
			expectTunnelsReleased(t, ps, 10*halfClose)
		})
	}
}

func TestDNSCacheKeepsSimilarNamesApart(t *testing.T) {
	want := netip.MustParseAddr("93.184.216.34")
	for name, similar := range map[string][]string{
		"db":        {"db.", "db.."},
		"kiwi.test": {"k\u0130wi.test", "\u212Aiwi.test"}, // strings.ToLower makes these "kiwi.test"
	} {
		c := newDNSCache(func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == name || host == strings.ToUpper(name) {
				return []netip.Addr{want}, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		})
		for _, bad := range similar {
			if _, _, err := c.lookup(context.Background(), bad, time.Second); !isDNSNotFound(err) {
				t.Fatalf("lookup %+q: got %v, want not found", bad, err)
			}
		}
		for i, host := range []string{name, strings.ToUpper(name)} {
			addrs, cached, err := c.lookup(context.Background(), host, time.Second)
			if err != nil || !slices.Equal(addrs, []netip.Addr{want}) {
				t.Fatalf("lookup %q after failed lookups of similar names: got (%v, %v)", host, addrs, err)
			}
			if cached != (i > 0) {
				t.Fatalf("lookup %q: cached = %v", host, cached)
			}
		}
	}
}

// BuildKit ignores the requested platform if the Dockerfile gives these arguments a
// default, which puts a binary for the wrong architecture into the image.
func TestDockerfilePlatformArgsHaveNoDefault(t *testing.T) {
	data, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	declared := make(map[string]bool)
	for line := range strings.Lines(string(data)) {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], "ARG") {
			continue
		}
		for _, arg := range fields[1:] {
			name, _, hasDefault := strings.Cut(arg, "=")
			if !strings.HasPrefix(name, "TARGET") {
				continue
			}
			declared[name] = true
			if hasDefault {
				t.Errorf("%s must not have a default value: %q", name, strings.TrimSpace(line))
			}
		}
	}
	for _, name := range []string{"TARGETOS", "TARGETARCH", "TARGETVARIANT"} {
		if !declared[name] {
			t.Errorf("Dockerfile does not declare ARG %s", name)
		}
	}
}
