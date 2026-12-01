package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	applog "represents3/internal/logger"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/net/http2"
)

const (
	letsEncryptStagingDirectory = "https://acme-staging-v02.api.letsencrypt.org/directory"
	copyBufSize                 = 32 * 1024
	halfCloseDrainTimeout       = 10 * time.Second
	tunnelForceCloseGrace       = 3 * time.Second

	authFailWindow   = 1 * time.Minute
	authBlockPenalty = 3 * time.Minute
	authMaxFailures  = 15
)

var (
	version   = "dev"
	commit    = "none"
	buildTime = "unknown"
)

func init() {
	if info, ok := debug.ReadBuildInfo(); ok {
		if version == "dev" && info.Main.Version != "" && info.Main.Version != "(devel)" {
			version = info.Main.Version
		}
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				if commit == "none" && s.Value != "" {
					if len(s.Value) > 7 {
						commit = s.Value[:7]
					} else {
						commit = s.Value
					}
				}
			case "vcs.time":
				if buildTime == "unknown" && s.Value != "" {
					buildTime = s.Value
				}
			}
		}
	}
}

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, copyBufSize)
		return &b
	},
}

var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

type config struct {
	ProxyDomains         string
	ProxyUser            string
	ProxyPass            string
	AllowNoAuth          bool
	AllowPrivateIPs      bool
	AcmeEmail            string
	AcmeStaging          bool
	CertCacheDir         string
	ListenHTTP           string
	ListenHTTPS          string
	UpstreamDialTimeout  time.Duration
	TunnelIdleTimeout    time.Duration
	MaxConcurrentTunnels int
	LogLevel             string
	LogFormat            string
	LogSource            bool
}

type proxyServer struct {
	dialer      *net.Dialer
	transport   *http.Transport
	selfHosts   map[string]struct{}
	authEnabled bool
	authHash    [32]byte
	authGuard   *authLimiter
	idleTimeout time.Duration
	tunnelSem   chan struct{}
	tunnelWG    sync.WaitGroup
	activeMu    sync.Mutex
	activeConns map[io.Closer]struct{}
	closing     bool
	forceClosed bool
	forceCtx    context.Context
	forceCancel context.CancelFunc
}

type authLimiter struct {
	mu          sync.Mutex
	entries     map[string]*authAttempt
	lastCleanup time.Time
}

type authAttempt struct {
	fails        int
	windowStart  time.Time
	blockedUntil time.Time
}

func newAuthLimiter() *authLimiter {
	return &authLimiter{
		entries:     make(map[string]*authAttempt),
		lastCleanup: time.Now(),
	}
}

func (l *authLimiter) isBlocked(ip string, now time.Time) bool {
	if l == nil || ip == "" {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	l.cleanupLocked(now)
	e, ok := l.entries[ip]
	if !ok {
		return false
	}
	return now.Before(e.blockedUntil)
}

func (l *authLimiter) recordFailure(ip string, now time.Time) (justBlocked bool) {
	if l == nil || ip == "" {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	e, ok := l.entries[ip]
	if !ok {
		l.entries[ip] = &authAttempt{fails: 1, windowStart: now}
		return false
	}
	if now.Before(e.blockedUntil) {
		return false
	}
	if now.Sub(e.windowStart) > authFailWindow {
		e.fails = 1
		e.windowStart = now
		return false
	}
	e.fails++
	if e.fails >= authMaxFailures {
		e.blockedUntil = now.Add(authBlockPenalty)
		return true
	}
	return false
}

func (l *authLimiter) reset(ip string) {
	if l == nil || ip == "" {
		return
	}
	l.mu.Lock()
	delete(l.entries, ip)
	l.mu.Unlock()
}

func (l *authLimiter) cleanupLocked(now time.Time) {
	if now.Sub(l.lastCleanup) < 2*time.Minute {
		return
	}
	l.lastCleanup = now
	for ip, e := range l.entries {
		if now.After(e.blockedUntil) && now.Sub(e.windowStart) > authFailWindow {
			delete(l.entries, ip)
		}
	}
}

func main() {
	var (
		configPath  string
		showVersion bool
	)
	flag.StringVar(&configPath, "config", "", "path to env config file (e.g. /etc/represents3/env)")
	flag.StringVar(&configPath, "c", "", "shorthand for --config")
	flag.BoolVar(&showVersion, "version", false, "print version and exit")
	flag.BoolVar(&showVersion, "v", false, "shorthand for --version")
	flag.Parse()

	if showVersion {
		fmt.Printf("represents3 %s (commit=%s, built=%s, go=%s)\n",
			version, commit, buildTime, runtime.Version())
		return
	}

	if configPath != "" {
		if err := loadEnvFile(configPath); err != nil {
			log.Fatalf("load config file %q failed: %v", configPath, err)
		}
	}

	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}
	if err := cfg.validate(); err != nil {
		log.Fatalf("config error: %v", err)
	}

	logger, err := applog.New(applog.Config{
		Level:     cfg.LogLevel,
		Format:    cfg.LogFormat,
		AddSource: cfg.LogSource,
	})
	if err != nil {
		log.Fatalf("logger config error: %v", err)
	}
	slog.SetDefault(logger)

	if configPath != "" {
		slog.Info("loaded config file", "path", configPath)
	}
	if cfg.AcmeEmail == "" {
		slog.Warn("ACME_EMAIL is empty; certificate expiry notifications are disabled")
	}
	if cfg.AllowNoAuth && cfg.ProxyUser == "" {
		slog.Warn("proxy authentication is DISABLED (ALLOW_NO_AUTH=true)")
	}

	domains := splitAndTrim(cfg.ProxyDomains)
	manager := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Cache:      autocert.DirCache(cfg.CertCacheDir),
		HostPolicy: autocert.HostWhitelist(domains...),
		Email:      cfg.AcmeEmail,
	}
	if cfg.AcmeStaging {
		manager.Client = &acme.Client{DirectoryURL: letsEncryptStagingDirectory}
		slog.Info("ACME staging enabled")
	}

	ps := newProxyServer(cfg, domains)
	httpErrLog := slog.NewLogLogger(logger.Handler(), slog.LevelWarn)

	// 基于 manager.TLSConfig() 保留 acme-tls/1 (TLS-ALPN-01) 以及 h2 / http/1.1 支持
	tlsCfg := manager.TLSConfig()
	tlsCfg.MinVersion = tls.VersionTLS12

	httpsSrv := &http.Server{
		Addr:              cfg.ListenHTTPS,
		Handler:           http.HandlerFunc(ps.handle),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       120 * time.Second,
		WriteTimeout:      0,
		ErrorLog:          httpErrLog,
		TLSConfig:         tlsCfg,
	}

	h2Srv := &http2.Server{
		MaxConcurrentStreams:         256,
		MaxReadFrameSize:             256 * 1024,
		MaxUploadBufferPerConnection: 4 * 1024 * 1024,
		MaxUploadBufferPerStream:     1 * 1024 * 1024,
		IdleTimeout:                  120 * time.Second,
		ReadIdleTimeout:              30 * time.Second,
		PingTimeout:                  15 * time.Second,
	}
	if err := http2.ConfigureServer(httpsSrv, h2Srv); err != nil {
		fatal("failed to configure HTTP/2", "error", err)
	}

	var httpSrv *http.Server
	if cfg.ListenHTTP != "" && !strings.EqualFold(cfg.ListenHTTP, "off") {
		httpSrv = &http.Server{
			Addr:              cfg.ListenHTTP,
			Handler:           manager.HTTPHandler(http.NotFoundHandler()),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
			ErrorLog:          httpErrLog,
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 2)

	if httpSrv != nil {
		go func() {
			slog.Info("ACME HTTP challenge listening", "addr", cfg.ListenHTTP)
			if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("http server: %w", err)
			}
		}()
	}

	go func() {
		slog.Info("HTTPS forward proxy listening",
			"version", version,
			"commit", commit,
			"addr", cfg.ListenHTTPS,
			"domains", domains,
			"http2", true,
			"max_tunnels", cfg.MaxConcurrentTunnels,
		)
		if err := httpsSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("https server: %w", err)
		}
	}()

	exitCode := 0
	select {
	case err := <-errCh:
		slog.Error("server fatal error", "error", err)
		exitCode = 1
	case <-ctx.Done():
		slog.Info("received shutdown signal")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ps.shutdown(shutdownCtx, httpsSrv)

	if httpSrv != nil {
		httpShutdownCtx, httpCancel := context.WithTimeout(context.Background(), 3*time.Second)
		if err := httpSrv.Shutdown(httpShutdownCtx); err != nil {
			slog.Warn("HTTP server shutdown error", "error", err)
			_ = httpSrv.Close()
		}
		httpCancel()
	}
	ps.transport.CloseIdleConnections()

	slog.Info("proxy stopped")
	if exitCode != 0 {
		os.Exit(exitCode)
	}
}

func newProxyServer(cfg config, domains []string) *proxyServer {
	dialer := &net.Dialer{
		Timeout:   cfg.UpstreamDialTimeout,
		KeepAlive: 30 * time.Second,
		Control:   safeDialControl(cfg.AllowPrivateIPs),
	}

	selfHosts := make(map[string]struct{}, len(domains))
	for _, d := range domains {
		selfHosts[strings.ToLower(d)] = struct{}{}
	}

	forceCtx, forceCancel := context.WithCancel(context.Background())

	ps := &proxyServer{
		dialer:      dialer,
		selfHosts:   selfHosts,
		authGuard:   newAuthLimiter(),
		idleTimeout: cfg.TunnelIdleTimeout,
		tunnelSem:   make(chan struct{}, cfg.MaxConcurrentTunnels),
		activeConns: make(map[io.Closer]struct{}),
		forceCtx:    forceCtx,
		forceCancel: forceCancel,
		transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           dialer.DialContext,
			ForceAttemptHTTP2:     true,
			DisableCompression:    true,
			MaxIdleConns:          512,
			MaxIdleConnsPerHost:   64,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 45 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			ReadBufferSize:        copyBufSize,
			WriteBufferSize:       copyBufSize,
		},
	}

	if cfg.ProxyUser != "" || cfg.ProxyPass != "" {
		ps.authEnabled = true
		token := base64.StdEncoding.EncodeToString([]byte(cfg.ProxyUser + ":" + cfg.ProxyPass))
		ps.authHash = sha256.Sum256([]byte(token))
	}

	return ps
}

func (p *proxyServer) handle(w http.ResponseWriter, r *http.Request) {
	if !p.isProxyRequest(r) {
		http.NotFound(w, r)
		return
	}

	if p.authEnabled && !p.checkAuth(w, r) {
		return
	}

	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

func (p *proxyServer) checkAuth(w http.ResponseWriter, r *http.Request) bool {
	if strings.TrimSpace(r.Header.Get("Proxy-Authorization")) == "" {
		slog.Debug("proxy auth required",
			"client", r.RemoteAddr, "proto", r.Proto, "method", r.Method, "host", r.Host)
		requireProxyAuth(w)
		return false
	}

	clientIP := extractClientIP(r.RemoteAddr)
	now := time.Now()
	if p.authGuard.isBlocked(clientIP, now) {
		http.Error(w, "too many failed authentication attempts", http.StatusTooManyRequests)
		return false
	}

	if !p.authorized(r) {
		if p.authGuard.recordFailure(clientIP, now) {
			slog.Warn("client IP temporarily blocked after repeated auth failures",
				"client_ip", clientIP, "penalty", authBlockPenalty.String())
		} else {
			slog.Debug("proxy auth failed",
				"client", r.RemoteAddr, "proto", r.Proto, "method", r.Method, "host", r.Host)
		}
		requireProxyAuth(w)
		return false
	}

	p.authGuard.reset(clientIP)
	return true
}

func requireProxyAuth(w http.ResponseWriter) {
	w.Header().Set("Proxy-Authenticate", `Basic realm="proxy"`)
	http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
}

func (p *proxyServer) isProxyRequest(r *http.Request) bool {
	if r.Method == http.MethodConnect {
		return true
	}
	if r.URL != nil && r.URL.IsAbs() {
		return true
	}
	if r.ProtoMajor >= 2 && r.Host != "" && !p.isSelfHost(r.Host) {
		return true
	}
	return false
}

func (p *proxyServer) authorized(r *http.Request) bool {
	if !p.authEnabled {
		return true
	}

	raw := r.Header.Get("Proxy-Authorization")
	if len(raw) < 6 || !strings.EqualFold(raw[:6], "basic ") {
		return false
	}

	token := strings.TrimSpace(raw[6:])
	sum := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(sum[:], p.authHash[:]) == 1
}

func (p *proxyServer) handleConnect(w http.ResponseWriter, r *http.Request) {
	if !p.beginTunnel() {
		http.Error(w, "proxy is shutting down", http.StatusServiceUnavailable)
		return
	}
	defer p.tunnelWG.Done()

	select {
	case p.tunnelSem <- struct{}{}:
		defer func() { <-p.tunnelSem }()
	default:
		slog.Warn("max concurrent tunnels reached", "client", r.RemoteAddr, "target", r.Host)
		http.Error(w, "too many active tunnels", http.StatusServiceUnavailable)
		return
	}

	start := time.Now()
	target, err := normalizeConnectTarget(r.Host)
	if err != nil {
		http.Error(w, "invalid target host", http.StatusBadRequest)
		return
	}

	dialCtx, dialCancel := context.WithCancel(r.Context())
	stopForce := context.AfterFunc(p.forceCtx, dialCancel)
	dst, err := p.dialer.DialContext(dialCtx, "tcp", target)
	stopForce()
	dialCancel()
	if err != nil {
		slog.Warn("CONNECT dial failed", "proto", r.Proto, "client", r.RemoteAddr, "target", target, "error", err)
		http.Error(w, "upstream connection failed", http.StatusBadGateway)
		return
	}

	p.trackConn(dst)
	defer func() {
		p.untrackConn(dst)
		_ = dst.Close()
	}()

	if r.ProtoMajor >= 2 {
		p.handleConnectH2(w, r, dst, target, start)
		return
	}
	p.handleConnectH1(w, r, dst, target, start)
}

func (p *proxyServer) handleConnectH2(w http.ResponseWriter, r *http.Request, dst net.Conn, target string, start time.Time) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		slog.Error("HTTP/2 response writer does not support Flush", "client", r.RemoteAddr, "target", target)
		http.Error(w, "streaming not supported", http.StatusInternalServerError)
		return
	}

	streamCloser := &h2StreamCloser{
		rc:   http.NewResponseController(w),
		dst:  dst,
		body: r.Body,
	}
	p.trackConn(streamCloser)
	defer func() {
		p.untrackConn(streamCloser)
		streamCloser.retire()
	}()

	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	slog.Debug("CONNECT tunnel established", "proto", r.Proto, "client", r.RemoteAddr, "target", target)

	stopCancel := context.AfterFunc(r.Context(), func() {
		_ = dst.SetDeadline(time.Now())
		_ = dst.Close()
	})
	defer stopCancel()

	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())

	var (
		txBytes       int64
		closeBodyOnce sync.Once
	)
	closeBody := func() {
		closeBodyOnce.Do(func() {
			_ = r.Body.Close()
		})
	}

	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		n, err := copyReaderToConn(dst, r.Body, &lastActivity, p.idleTimeout)
		txBytes = n
		if err == nil {
			closeWrite(dst)
		} else {
			_ = dst.Close()
		}
	}()

	rxBytes, _ := copyDstToH2(w, flusher, dst, &lastActivity, p.idleTimeout, streamCloser.abortWrite)

	_ = dst.Close()
	closeBody()
	<-upDone

	slog.Info("CONNECT tunnel closed",
		"proto", r.Proto,
		"client", r.RemoteAddr,
		"target", target,
		"tx_bytes", txBytes,
		"rx_bytes", rxBytes,
		"duration", time.Since(start).String(),
	)
}

func (p *proxyServer) handleConnectH1(w http.ResponseWriter, r *http.Request, dst net.Conn, target string, start time.Time) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		slog.Error("CONNECT hijack not supported", "client", r.RemoteAddr, "target", target)
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}

	clientConn, rw, err := hj.Hijack()
	if err != nil {
		slog.Warn("CONNECT hijack failed", "client", r.RemoteAddr, "target", target, "error", err)
		return
	}
	p.trackConn(clientConn)
	defer func() {
		p.untrackConn(clientConn)
		_ = clientConn.Close()
	}()

	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		slog.Warn("CONNECT write 200 failed", "client", r.RemoteAddr, "target", target, "error", err)
		return
	}
	if err := rw.Flush(); err != nil {
		slog.Warn("CONNECT flush 200 failed", "client", r.RemoteAddr, "target", target, "error", err)
		return
	}

	slog.Debug("CONNECT tunnel established", "proto", r.Proto, "client", r.RemoteAddr, "target", target)

	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())

	var txBytes int64
	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		var src io.Reader = clientConn
		if buffered := rw.Reader.Buffered(); buffered > 0 {
			src = io.MultiReader(io.LimitReader(rw.Reader, int64(buffered)), clientConn)
		}
		n, err := copyReaderToConn(dst, src, &lastActivity, p.idleTimeout)
		txBytes = n
		if err == nil {
			closeWrite(dst)
		} else {
			_ = dst.Close()
		}
	}()

	rxBytes, err := copyDstToH1(clientConn, dst, &lastActivity, p.idleTimeout)
	if err == nil {
		closeWrite(clientConn)
		_ = clientConn.SetReadDeadline(time.Now().Add(halfCloseDrainTimeout))
	} else {
		_ = dst.Close()
		_ = clientConn.Close()
	}

	<-upDone

	slog.Info("CONNECT tunnel closed",
		"proto", r.Proto,
		"client", r.RemoteAddr,
		"target", target,
		"tx_bytes", txBytes,
		"rx_bytes", rxBytes,
		"duration", time.Since(start).String(),
	)
}

func (p *proxyServer) handleHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	removeHopHeaders(outReq.Header)

	if outReq.URL == nil || !outReq.URL.IsAbs() {
		if r.ProtoMajor < 2 || r.Host == "" || p.isSelfHost(r.Host) {
			http.Error(w, "bad proxy request", http.StatusBadRequest)
			return
		}
		if outReq.URL == nil {
			outReq.URL = &url.URL{Path: "/"}
		}
		outReq.URL.Scheme = "http"
		outReq.URL.Host = r.Host
		if outReq.URL.Path == "" && outReq.URL.Opaque == "" {
			outReq.URL.Path = "/"
		}
	} else if p.isSelfHost(outReq.URL.Host) {
		http.Error(w, "proxy loop detected", http.StatusBadRequest)
		return
	}

	targetHost := outReq.URL.Host
	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		slog.Warn("HTTP upstream error",
			"proto", r.Proto,
			"client", r.RemoteAddr,
			"method", r.Method,
			"target", targetHost,
			"duration", time.Since(start).String(),
			"error", err,
		)
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	removeHopHeaders(resp.Header)
	copyHeader(w.Header(), resp.Header)

	for k := range resp.Trailer {
		w.Header().Add("Trailer", k)
	}

	w.WriteHeader(resp.StatusCode)

	n, copyErr := copyHTTPBody(w, resp)
	for k, vv := range resp.Trailer {
		for _, v := range vv {
			w.Header().Add(http.TrailerPrefix+k, v)
		}
	}

	if copyErr != nil {
		slog.Warn("HTTP response copy error",
			"proto", r.Proto,
			"client", r.RemoteAddr,
			"method", r.Method,
			"host", targetHost,
			"status", resp.StatusCode,
			"bytes", n,
			"duration", time.Since(start).String(),
			"error", copyErr,
		)
		return
	}

	slog.Info("HTTP request proxied",
		"proto", r.Proto,
		"client", r.RemoteAddr,
		"method", r.Method,
		"host", targetHost,
		"status", resp.StatusCode,
		"bytes", n,
		"duration", time.Since(start).String(),
	)
}

func copyHTTPBody(w http.ResponseWriter, resp *http.Response) (int64, error) {
	bp := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bp)
	buf := *bp

	flusher, canFlush := w.(http.Flusher)
	isStreaming := canFlush && (resp.ContentLength == -1 ||
		strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream"))

	if !isStreaming {
		return io.CopyBuffer(w, resp.Body, buf)
	}

	var total int64
	for {
		nr, rerr := resp.Body.Read(buf)
		if nr > 0 {
			nw, werr := w.Write(buf[:nr])
			total += int64(nw)
			if werr != nil {
				return total, werr
			}
			if nw != nr {
				return total, io.ErrShortWrite
			}
			flusher.Flush()
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return total, nil
			}
			return total, rerr
		}
	}
}

func copyReaderToConn(dst net.Conn, src io.Reader, lastActivity *atomic.Int64, idleTimeout time.Duration) (int64, error) {
	bp := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bp)
	buf := *bp

	var total int64
	for {
		nr, rerr := src.Read(buf)
		if nr > 0 {
			touchActivity(lastActivity)
			if idleTimeout > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idleTimeout))
			}
			nw, werr := dst.Write(buf[:nr])
			total += int64(nw)
			if werr != nil {
				return total, werr
			}
			if nw != nr {
				return total, io.ErrShortWrite
			}
			touchActivity(lastActivity)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return total, nil
			}
			return total, rerr
		}
	}
}

func copyDstToH2(w http.ResponseWriter, flusher http.Flusher, dst net.Conn, lastActivity *atomic.Int64, idleTimeout time.Duration, onWriteStall func()) (int64, error) {
	bp := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bp)
	buf := *bp

	var writeTimer *time.Timer
	defer func() {
		if writeTimer != nil {
			writeTimer.Stop()
		}
	}()

	var total int64
	if idleTimeout > 0 {
		_ = dst.SetReadDeadline(time.Now().Add(idleTimeout))
	}
	for {
		nr, rerr := dst.Read(buf)
		if nr > 0 {
			touchActivity(lastActivity)
			if idleTimeout > 0 && onWriteStall != nil {
				if writeTimer == nil {
					writeTimer = time.AfterFunc(idleTimeout, onWriteStall)
				} else {
					writeTimer.Reset(idleTimeout)
				}
			}
			nw, werr := w.Write(buf[:nr])
			total += int64(nw)
			if werr != nil {
				return total, werr
			}
			if nw != nr {
				return total, io.ErrShortWrite
			}
			flusher.Flush()
			if writeTimer != nil {
				writeTimer.Stop()
			}
			touchActivity(lastActivity)
		}
		if rerr != nil {
			if idleTimeout > 0 && isTimeoutErr(rerr) {
				if rem := idleRemaining(lastActivity, idleTimeout); rem > 0 {
					_ = dst.SetReadDeadline(time.Now().Add(rem))
					continue
				}
				return total, rerr
			}
			if errors.Is(rerr, io.EOF) {
				return total, nil
			}
			return total, rerr
		}
	}
}

func copyDstToH1(dst net.Conn, src net.Conn, lastActivity *atomic.Int64, idleTimeout time.Duration) (int64, error) {
	bp := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bp)
	buf := *bp

	var total int64
	if idleTimeout > 0 {
		_ = src.SetReadDeadline(time.Now().Add(idleTimeout))
	}
	for {
		nr, rerr := src.Read(buf)
		if nr > 0 {
			touchActivity(lastActivity)
			if idleTimeout > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idleTimeout))
			}
			nw, werr := dst.Write(buf[:nr])
			total += int64(nw)
			if werr != nil {
				return total, werr
			}
			if nw != nr {
				return total, io.ErrShortWrite
			}
			touchActivity(lastActivity)
		}
		if rerr != nil {
			if idleTimeout > 0 && isTimeoutErr(rerr) {
				if rem := idleRemaining(lastActivity, idleTimeout); rem > 0 {
					_ = src.SetReadDeadline(time.Now().Add(rem))
					continue
				}
				return total, rerr
			}
			if errors.Is(rerr, io.EOF) {
				return total, nil
			}
			return total, rerr
		}
	}
}

func touchActivity(last *atomic.Int64) {
	now := time.Now().UnixNano()
	if now-last.Load() >= int64(time.Second) {
		last.Store(now)
	}
}

func idleRemaining(last *atomic.Int64, idleTimeout time.Duration) time.Duration {
	return idleTimeout - time.Since(time.Unix(0, last.Load()))
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func closeWrite(c any) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func extractClientIP(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}

type h2StreamCloser struct {
	mu      sync.Mutex
	rc      *http.ResponseController
	dst     net.Conn
	body    io.Closer
	retired bool
}

func (c *h2StreamCloser) abortWrite() {
	c.mu.Lock()
	if !c.retired {
		_ = c.rc.SetWriteDeadline(time.Unix(1, 0))
	}
	c.mu.Unlock()
}

func (c *h2StreamCloser) Close() error {
	c.abortWrite()
	_ = c.body.Close()
	return c.dst.Close()
}

func (c *h2StreamCloser) retire() {
	c.mu.Lock()
	c.retired = true
	c.mu.Unlock()
}

func (p *proxyServer) beginTunnel() bool {
	p.activeMu.Lock()
	defer p.activeMu.Unlock()
	if p.closing {
		return false
	}
	p.tunnelWG.Add(1)
	return true
}

func (p *proxyServer) markClosing() {
	p.activeMu.Lock()
	p.closing = true
	p.activeMu.Unlock()
}

func (p *proxyServer) trackConn(c io.Closer) {
	p.activeMu.Lock()
	forceClose := p.forceClosed
	if !forceClose {
		p.activeConns[c] = struct{}{}
	}
	p.activeMu.Unlock()
	if forceClose {
		_ = c.Close()
	}
}

func (p *proxyServer) untrackConn(c io.Closer) {
	p.activeMu.Lock()
	delete(p.activeConns, c)
	p.activeMu.Unlock()
}

func (p *proxyServer) closeActiveTunnels() {
	p.activeMu.Lock()
	p.closing = true
	p.forceClosed = true
	conns := make([]io.Closer, 0, len(p.activeConns))
	for c := range p.activeConns {
		conns = append(conns, c)
	}
	p.activeMu.Unlock()

	if p.forceCancel != nil {
		p.forceCancel()
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

func (p *proxyServer) waitTunnels(ctx context.Context) bool {
	p.markClosing()
	done := make(chan struct{})
	go func() {
		p.tunnelWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-ctx.Done():
		p.closeActiveTunnels()
		timer := time.NewTimer(tunnelForceCloseGrace)
		defer timer.Stop()
		select {
		case <-done:
			return true
		case <-timer.C:
			slog.Warn("timed out waiting for active tunnels to close")
			return false
		}
	}
}

func (p *proxyServer) shutdown(ctx context.Context, httpsSrv *http.Server) {
	p.markClosing()
	if err := httpsSrv.Shutdown(ctx); err != nil {
		slog.Warn("HTTPS server shutdown timeout, closing active tunnels", "error", err)
		p.closeActiveTunnels()
		_ = httpsSrv.Close()
	}
	p.waitTunnels(ctx)
}

func (p *proxyServer) isSelfHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	_, ok := p.selfHosts[host]
	return ok
}

func normalizeConnectTarget(hostport string) (string, error) {
	hostport = strings.TrimSpace(hostport)
	if hostport == "" {
		return "", errors.New("empty target")
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		cleanHost := strings.Trim(hostport, "[]")
		if cleanHost == "" {
			return "", errors.New("invalid host")
		}
		return net.JoinHostPort(cleanHost, "443"), nil
	}
	if host == "" || port == "" {
		return "", errors.New("invalid host or port")
	}
	return net.JoinHostPort(host, port), nil
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isBlockedTargetIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return !ip.IsValid() ||
		ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() ||
		cgnatPrefix.Contains(ip)
}

func safeDialControl(allowPrivate bool) func(network, address string, c syscall.RawConn) error {
	if allowPrivate {
		return nil
	}
	return func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return err
		}
		if isBlockedTargetIP(ip) {
			return fmt.Errorf("blocked private/reserved target ip: %s", ip)
		}
		return nil
	}
}

func removeHopHeaders(h http.Header) {
	conn := h.Values("Connection")
	for _, k := range hopHeaders {
		h.Del(k)
	}
	for _, c := range conn {
		for _, f := range strings.Split(c, ",") {
			if field := strings.TrimSpace(f); field != "" {
				h.Del(field)
			}
		}
	}
}

func copyHeader(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func loadEnvFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if lineNo == 1 {
			line = strings.TrimPrefix(line, "\uFEFF")
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") || strings.HasPrefix(line, "export\t") {
			line = strings.TrimSpace(line[len("export"):])
		}

		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return fmt.Errorf("line %d: missing '='", lineNo)
		}
		key = strings.TrimSpace(key)
		if key == "" {
			return fmt.Errorf("line %d: empty key", lineNo)
		}

		parsedVal, err := parseEnvValue(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d (%s): %w", lineNo, key, err)
		}

		if _, exists := os.LookupEnv(key); !exists {
			if err := os.Setenv(key, parsedVal); err != nil {
				return fmt.Errorf("line %d (%s): %w", lineNo, key, err)
			}
		}
	}
	return scanner.Err()
}

func parseEnvValue(v string) (string, error) {
	if len(v) > 0 && v[0] == '"' {
		end := -1
		for i := 1; i < len(v); i++ {
			if v[i] == '\\' {
				i++
				continue
			}
			if v[i] == '"' {
				end = i
				break
			}
		}
		if end == -1 {
			return "", errors.New("unterminated double quote")
		}
		return strconv.Unquote(v[:end+1])
	}
	if len(v) > 0 && v[0] == '\'' {
		end := strings.IndexByte(v[1:], '\'')
		if end == -1 {
			return "", errors.New("unterminated single quote")
		}
		return v[1 : end+1], nil
	}
	for i := 0; i < len(v); i++ {
		if v[i] == '#' && i > 0 && (v[i-1] == ' ' || v[i-1] == '\t') {
			return strings.TrimSpace(v[:i]), nil
		}
	}
	return v, nil
}

func loadConfig() (config, error) {
	dialTimeout, err := durationEnv("UPSTREAM_DIAL_TIMEOUT", 10*time.Second)
	if err != nil {
		return config{}, fmt.Errorf("UPSTREAM_DIAL_TIMEOUT: %w", err)
	}
	idleTimeout, err := durationEnv("TUNNEL_IDLE_TIMEOUT", 5*time.Minute)
	if err != nil {
		return config{}, fmt.Errorf("TUNNEL_IDLE_TIMEOUT: %w", err)
	}
	maxTunnels, err := intEnv("MAX_CONCURRENT_TUNNELS", 4096)
	if err != nil {
		return config{}, fmt.Errorf("MAX_CONCURRENT_TUNNELS: %w", err)
	}

	return config{
		ProxyDomains:         os.Getenv("PROXY_DOMAINS"),
		ProxyUser:            os.Getenv("PROXY_USER"),
		ProxyPass:            os.Getenv("PROXY_PASS"),
		AllowNoAuth:          boolEnv("ALLOW_NO_AUTH", false),
		AllowPrivateIPs:      boolEnv("ALLOW_PRIVATE_IPS", false),
		AcmeEmail:            strings.TrimSpace(os.Getenv("ACME_EMAIL")),
		AcmeStaging:          boolEnv("ACME_STAGING", false),
		CertCacheDir:         strEnv("CERT_CACHE_DIR", "./cert-cache"),
		ListenHTTP:           strEnv("LISTEN_HTTP", ":80"),
		ListenHTTPS:          strEnv("LISTEN_HTTPS", ":443"),
		UpstreamDialTimeout:  dialTimeout,
		TunnelIdleTimeout:    idleTimeout,
		MaxConcurrentTunnels: maxTunnels,
		LogLevel:             strEnv("LOG_LEVEL", "info"),
		LogFormat:            strEnv("LOG_FORMAT", "text"),
		LogSource:            boolEnv("LOG_SOURCE", false),
	}, nil
}

func (c config) validate() error {
	if len(splitAndTrim(c.ProxyDomains)) == 0 {
		return errors.New("PROXY_DOMAINS is required (e.g. proxy.yourdomain.com)")
	}
	if (c.ProxyUser == "" && c.ProxyPass != "") || (c.ProxyUser != "" && c.ProxyPass == "") {
		return errors.New("PROXY_USER and PROXY_PASS must be both set or both empty")
	}
	if c.ProxyUser == "" && c.ProxyPass == "" && !c.AllowNoAuth {
		return errors.New("PROXY_USER and PROXY_PASS are required (or set ALLOW_NO_AUTH=true explicitly)")
	}
	if c.UpstreamDialTimeout <= 0 {
		return errors.New("UPSTREAM_DIAL_TIMEOUT must be positive")
	}
	if c.TunnelIdleTimeout < 0 {
		return errors.New("TUNNEL_IDLE_TIMEOUT must be >= 0")
	}
	if c.MaxConcurrentTunnels <= 0 {
		return errors.New("MAX_CONCURRENT_TUNNELS must be positive")
	}
	return nil
}

func splitAndTrim(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func strEnv(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func boolEnv(k string, def bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(k)))
	if v == "" {
		return def
	}
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

func durationEnv(k string, def time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def, nil
	}
	return time.ParseDuration(v)
}

func intEnv(k string, def int) (int, error) {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def, nil
	}
	return strconv.Atoi(v)
}

func fatal(msg string, args ...any) {
	slog.Error(msg, args...)
	os.Exit(1)
}
