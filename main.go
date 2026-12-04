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
	"net/http/httputil"
	"net/netip"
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

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

const (
	letsEncryptStagingDirectory = "https://acme-staging-v02.api.letsencrypt.org/directory"

	copyBufSize           = 64 * 1024
	transportBufSize      = 32 * 1024
	maxHeaderBytes        = 64 * 1024
	halfCloseDrainTimeout = 10 * time.Second
	tunnelForceCloseGrace = 3 * time.Second
	activityGranularity   = 50 * time.Millisecond

	h2MaxConcurrentStreams = 256
	h2MaxReadFrameSize     = 256 * 1024
	h2StreamRecvWindow     = 4 << 20  // 4 MiB per stream (~160 Mbps @ 200ms RTT)
	h2ConnRecvWindow       = 16 << 20 // 16 MiB per connection (~640 Mbps @ 200ms RTT)

	authFailWindow       = 1 * time.Minute
	authBlockPenalty     = 3 * time.Minute
	authSweepMinInterval = 30 * time.Second
	authMaxFailures      = 15
	authMaxEntries       = 16384
)

var (
	version   = "dev"
	commit    = "none"
	buildTime = "unknown"
)

func init() {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	if version == "dev" && info.Main.Version != "" && info.Main.Version != "(devel)" {
		version = info.Main.Version
	}
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			if commit == "none" && s.Value != "" {
				commit = s.Value[:min(len(s.Value), 7)]
			}
		case "vcs.time":
			if buildTime == "unknown" && s.Value != "" {
				buildTime = s.Value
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

type reverseProxyBufPool struct{}

func (reverseProxyBufPool) Get() []byte { return *copyBufPool.Get().(*[]byte) }
func (reverseProxyBufPool) Put(b []byte) {
	if cap(b) >= copyBufSize {
		b = b[:copyBufSize]
		copyBufPool.Put(&b)
	}
}

var tcpKeepAlive = net.KeepAliveConfig{
	Enable:   true,
	Idle:     30 * time.Second,
	Interval: 15 * time.Second,
	Count:    4,
}

type config struct {
	Domains              []string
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
	httpProxy   *httputil.ReverseProxy
	selfHosts   []string
	authEnabled bool
	authHash    [32]byte
	authGuard   *authLimiter
	idleTimeout time.Duration
	tunnelSem   chan struct{}
	tunnelWG    sync.WaitGroup
	closingMu   sync.Mutex
	closing     atomic.Bool
	forceCtx    context.Context
	forceCancel context.CancelFunc
}

type authLimiter struct {
	count       atomic.Int64
	mu          sync.RWMutex
	entries     map[netip.Addr]*authAttempt
	lastCleanup time.Time
}

type authAttempt struct {
	fails        int
	windowStart  time.Time
	blockedUntil time.Time
}

func newAuthLimiter() *authLimiter {
	return &authLimiter{
		entries:     make(map[netip.Addr]*authAttempt),
		lastCleanup: time.Now(),
	}
}

func parseAuthKey(addr string) (netip.Addr, bool) {
	var ip netip.Addr
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		ip = ap.Addr()
	} else if a, err := netip.ParseAddr(addr); err == nil {
		ip = a
	} else {
		return netip.Addr{}, false
	}
	ip = ip.Unmap()
	if ip.Is6() {
		ip = netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	return ip, true
}

func (l *authLimiter) isBlocked(addr string, now time.Time) bool {
	if l == nil || l.count.Load() == 0 {
		return false
	}
	key, ok := parseAuthKey(addr)
	if !ok {
		return false
	}
	l.mu.RLock()
	e, exists := l.entries[key]
	blocked := exists && now.Before(e.blockedUntil)
	needSweep := now.Sub(l.lastCleanup) >= 2*time.Minute
	l.mu.RUnlock()

	if needSweep {
		l.mu.Lock()
		if now.Sub(l.lastCleanup) >= 2*time.Minute {
			l.sweepLocked(now)
		}
		l.mu.Unlock()
	}
	return blocked
}

func (l *authLimiter) recordFailure(addr string, now time.Time) bool {
	if l == nil {
		return false
	}
	key, ok := parseAuthKey(addr)
	if !ok {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if e, exists := l.entries[key]; exists {
		if now.Before(e.blockedUntil) {
			return false
		}
		if now.Sub(e.windowStart) > authFailWindow {
			e.fails, e.windowStart = 1, now
			return false
		}
		e.fails++
		if e.fails >= authMaxFailures {
			e.blockedUntil = now.Add(authBlockPenalty)
			e.fails = 0
			return true
		}
		return false
	}

	if len(l.entries) >= authMaxEntries {
		if now.Sub(l.lastCleanup) >= authSweepMinInterval {
			l.sweepLocked(now)
		}
		if len(l.entries) >= authMaxEntries {
			for k := range l.entries {
				delete(l.entries, k)
				break
			}
		}
	}
	l.entries[key] = &authAttempt{fails: 1, windowStart: now}
	l.count.Store(int64(len(l.entries)))
	return false
}

func (l *authLimiter) reset(addr string) {
	if l == nil || l.count.Load() == 0 {
		return
	}
	key, ok := parseAuthKey(addr)
	if !ok {
		return
	}
	l.mu.RLock()
	_, exists := l.entries[key]
	l.mu.RUnlock()
	if !exists {
		return
	}
	l.mu.Lock()
	delete(l.entries, key)
	l.count.Store(int64(len(l.entries)))
	l.mu.Unlock()
}

func (l *authLimiter) sweepLocked(now time.Time) {
	l.lastCleanup = now
	for k, e := range l.entries {
		if now.After(e.blockedUntil) && now.Sub(e.windowStart) > authFailWindow {
			delete(l.entries, k)
		}
	}
	l.count.Store(int64(len(l.entries)))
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

	logger, err := newLogger(cfg.LogLevel, cfg.LogFormat, cfg.LogSource, os.Stdout)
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

	manager := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Cache:      autocert.DirCache(cfg.CertCacheDir),
		HostPolicy: autocert.HostWhitelist(cfg.Domains...),
		Email:      cfg.AcmeEmail,
	}
	if cfg.AcmeStaging {
		manager.Client = &acme.Client{DirectoryURL: letsEncryptStagingDirectory}
		slog.Info("ACME staging enabled")
	}

	httpErrLog := slog.NewLogLogger(logger.Handler(), slog.LevelWarn)
	ps := newProxyServer(cfg, httpErrLog)

	tlsCfg := manager.TLSConfig()
	tlsCfg.MinVersion = tls.VersionTLS12

	httpsSrv := &http.Server{
		Addr:              cfg.ListenHTTPS,
		Handler:           http.HandlerFunc(ps.handle),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          httpErrLog,
		TLSConfig:         tlsCfg,
		HTTP2:             newHTTP2Config(h2MaxConcurrentStreams),
	}

	var httpSrv *http.Server
	if !strings.EqualFold(cfg.ListenHTTP, "off") {
		httpSrv = &http.Server{
			Addr:              cfg.ListenHTTP,
			Handler:           manager.HTTPHandler(http.NotFoundHandler()),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    16 * 1024,
			ErrorLog:          httpErrLog,
		}
	}

	listenCfg := net.ListenConfig{KeepAliveConfig: tcpKeepAlive}

	var httpLn net.Listener
	if httpSrv != nil {
		var err error
		httpLn, err = listenCfg.Listen(context.Background(), "tcp", cfg.ListenHTTP)
		if err != nil {
			slog.Error("HTTP listen failed", "addr", cfg.ListenHTTP, "error", err)
			os.Exit(1)
		}
	}

	httpsLn, err := listenCfg.Listen(context.Background(), "tcp", cfg.ListenHTTPS)
	if err != nil {
		if httpLn != nil {
			_ = httpLn.Close()
		}
		slog.Error("HTTPS listen failed", "addr", cfg.ListenHTTPS, "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 2)
	if httpSrv != nil {
		go func() {
			slog.Info("ACME HTTP challenge listening", "addr", cfg.ListenHTTP)
			if err := httpSrv.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("http server: %w", err)
			}
		}()
	}

	go func() {
		slog.Info("HTTPS forward proxy listening",
			"version", version, "commit", commit, "addr", cfg.ListenHTTPS,
			"domains", cfg.Domains, "http2", true, "max_tunnels", cfg.MaxConcurrentTunnels,
		)
		if err := httpsSrv.ServeTLS(httpsLn, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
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

	var stopWG sync.WaitGroup
	if httpSrv != nil {
		stopWG.Add(1)
		go func() {
			defer stopWG.Done()
			httpCtx, httpCancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer httpCancel()
			if err := httpSrv.Shutdown(httpCtx); err != nil {
				slog.Warn("HTTP server shutdown error", "error", err)
				_ = httpSrv.Close()
			}
		}()
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	ps.shutdown(shutdownCtx, httpsSrv)
	cancel()
	ps.forceCancel()
	stopWG.Wait()
	ps.transport.CloseIdleConnections()

	slog.Info("proxy stopped")
	if exitCode != 0 {
		os.Exit(exitCode)
	}
}

func newHTTP2Config(maxStreams int) *http.HTTP2Config {
	return &http.HTTP2Config{
		MaxConcurrentStreams:          maxStreams,
		MaxReadFrameSize:              h2MaxReadFrameSize,
		MaxReceiveBufferPerConnection: h2ConnRecvWindow,
		MaxReceiveBufferPerStream:     h2StreamRecvWindow,
		SendPingTimeout:               30 * time.Second,
		PingTimeout:                   15 * time.Second,
		WriteByteTimeout:              30 * time.Second,
	}
}

func newProxyServer(cfg config, httpErrLog *log.Logger) *proxyServer {
	dialer := &net.Dialer{
		Timeout:         cfg.UpstreamDialTimeout,
		KeepAliveConfig: tcpKeepAlive,
		Control:         safeDialControl(cfg.AllowPrivateIPs),
	}

	selfHosts := make([]string, 0, len(cfg.Domains))
	for _, d := range cfg.Domains {
		if h := stripHost(d); h != "" {
			selfHosts = append(selfHosts, h)
		}
	}

	if httpErrLog == nil {
		httpErrLog = slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn)
	}

	forceCtx, forceCancel := context.WithCancel(context.Background())
	tr := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 45 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ReadBufferSize:        transportBufSize,
		WriteBufferSize:       transportBufSize,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			ClientSessionCache: tls.NewLRUClientSessionCache(256),
		},
		HTTP2: newHTTP2Config(0),
	}

	ps := &proxyServer{
		dialer:      dialer,
		transport:   tr,
		selfHosts:   selfHosts,
		idleTimeout: cfg.TunnelIdleTimeout,
		tunnelSem:   make(chan struct{}, cfg.MaxConcurrentTunnels),
		forceCtx:    forceCtx,
		forceCancel: forceCancel,
	}

	ps.httpProxy = &httputil.ReverseProxy{
		Transport:  tr,
		BufferPool: reverseProxyBufPool{},
		ErrorLog:   httpErrLog,
		Rewrite: func(pr *httputil.ProxyRequest) {
			if !pr.Out.URL.IsAbs() {
				pr.Out.URL.Scheme = "http"
				pr.Out.URL.Host = pr.In.Host
				if pr.Out.URL.Path == "" && pr.Out.URL.Opaque == "" {
					pr.Out.URL.Path = "/"
				}
			}
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			pr.Out.Host = pr.Out.URL.Host
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			target := r.URL.Host
			if target == "" {
				target = r.Host
			}
			slog.Warn("HTTP upstream error",
				"proto", r.Proto, "client", r.RemoteAddr,
				"method", r.Method, "target", target, "error", err,
			)
			http.Error(w, "upstream request failed", http.StatusBadGateway)
		},
		ModifyResponse: func(resp *http.Response) error {
			if r := resp.Request; r != nil && slog.Default().Enabled(r.Context(), slog.LevelInfo) {
				slog.Info("HTTP request proxied",
					"proto", r.Proto, "client", r.RemoteAddr, "method", r.Method,
					"target", r.URL.Host, "status", resp.StatusCode,
				)
			}
			return nil
		},
	}

	if cfg.ProxyUser != "" || cfg.ProxyPass != "" {
		ps.authEnabled = true
		ps.authGuard = newAuthLimiter()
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
	raw := r.Header.Get("Proxy-Authorization")
	if strings.TrimSpace(raw) == "" {
		if slog.Default().Enabled(r.Context(), slog.LevelDebug) {
			slog.Debug("proxy auth required",
				"client", r.RemoteAddr, "proto", r.Proto, "method", r.Method, "host", r.Host)
		}
		requireProxyAuth(w)
		return false
	}

	now := time.Now()
	if p.authGuard.isBlocked(r.RemoteAddr, now) {
		http.Error(w, "too many failed authentication attempts", http.StatusTooManyRequests)
		return false
	}

	if !p.authorized(raw) {
		if p.authGuard.recordFailure(r.RemoteAddr, now) {
			slog.Warn("client IP temporarily blocked after repeated auth failures",
				"client", r.RemoteAddr, "penalty", authBlockPenalty)
		} else if slog.Default().Enabled(r.Context(), slog.LevelDebug) {
			slog.Debug("proxy auth failed",
				"client", r.RemoteAddr, "proto", r.Proto, "method", r.Method, "host", r.Host)
		}
		requireProxyAuth(w)
		return false
	}

	p.authGuard.reset(r.RemoteAddr)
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
	return r.ProtoMajor >= 2 && r.Host != "" && !p.isSelfHost(r.Host)
}

func (p *proxyServer) authorized(raw string) bool {
	if !p.authEnabled {
		return true
	}
	if len(raw) < 6 || !strings.EqualFold(raw[:6], "basic ") {
		return false
	}
	token := strings.TrimSpace(raw[6:])
	var (
		buf [256]byte
		sum [32]byte
	)
	if len(token) <= len(buf) {
		sum = sha256.Sum256(buf[:copy(buf[:], token)])
	} else {
		sum = sha256.Sum256([]byte(token))
	}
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
	host := r.Host
	if host == "" && r.URL != nil {
		host = r.URL.Host
	}
	target, err := normalizeConnectTarget(host)
	if err != nil {
		http.Error(w, "invalid target host", http.StatusBadRequest)
		return
	}
	if p.isSelfHost(target) {
		http.Error(w, "proxy loop detected", http.StatusBadRequest)
		return
	}

	dialCtx, dialCancel := context.WithCancel(r.Context())
	stopForceDial := context.AfterFunc(p.forceCtx, dialCancel)
	dst, err := p.dialer.DialContext(dialCtx, "tcp", target)
	stopForceDial()
	dialCancel()
	if err != nil {
		slog.Warn("CONNECT dial failed", "proto", r.Proto, "client", r.RemoteAddr, "target", target, "error", err)
		http.Error(w, "upstream connection failed", http.StatusBadGateway)
		return
	}
	defer dst.Close()

	if r.ProtoMajor >= 2 {
		p.handleConnectH2(w, r, dst, target, start)
		return
	}
	p.handleConnectH1(w, r, dst, target, start)
}

func (p *proxyServer) handleConnectH2(w http.ResponseWriter, r *http.Request, dst net.Conn, target string, start time.Time) {
	rc := http.NewResponseController(w)
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil {
		return
	}

	var (
		abortMu sync.Mutex
		retired bool
	)
	abort := func() {
		abortMu.Lock()
		if !retired {
			_ = rc.SetWriteDeadline(time.Unix(1, 0))
		}
		abortMu.Unlock()
		_ = r.Body.Close()
		_ = dst.Close()
	}
	defer func() {
		abortMu.Lock()
		retired = true
		abortMu.Unlock()
	}()

	stopReq := context.AfterFunc(r.Context(), abort)
	defer stopReq()

	p.pipeTunnel(r, dst, target, start, r.Body, h2FlushWriter{w: w, rc: rc}, abort,
		func() { _ = r.Body.Close() },
	)
}

func (p *proxyServer) handleConnectH1(w http.ResponseWriter, r *http.Request, dst net.Conn, target string, start time.Time) {
	rc := http.NewResponseController(w)
	clientConn, rw, err := rc.Hijack()
	if err != nil {
		slog.Error("CONNECT hijack failed", "client", r.RemoteAddr, "target", target, "error", err)
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	defer clientConn.Close()

	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		slog.Warn("CONNECT write 200 failed", "client", r.RemoteAddr, "target", target, "error", err)
		return
	}
	if err := rw.Flush(); err != nil {
		slog.Warn("CONNECT flush 200 failed", "client", r.RemoteAddr, "target", target, "error", err)
		return
	}

	var clientReader io.Reader = clientConn
	if buffered := rw.Reader.Buffered(); buffered > 0 {
		clientReader = io.MultiReader(io.LimitReader(rw.Reader, int64(buffered)), clientConn)
	}

	p.pipeTunnel(r, dst, target, start, clientReader, clientConn,
		func() { _ = clientConn.Close(); _ = dst.Close() },
		func() {
			closeWrite(clientConn)
			_ = clientConn.SetReadDeadline(time.Now().Add(halfCloseDrainTimeout))
		},
	)
}

func (p *proxyServer) pipeTunnel(
	r *http.Request,
	dst net.Conn,
	target string,
	start time.Time,
	clientReader io.Reader,
	clientWriter io.Writer,
	abort func(),
	onDownlinkEOF func(),
) {
	stopForce := context.AfterFunc(p.forceCtx, abort)
	defer stopForce()

	if slog.Default().Enabled(r.Context(), slog.LevelDebug) {
		slog.Debug("CONNECT tunnel established", "proto", r.Proto, "client", r.RemoteAddr, "target", target)
	}

	var (
		act      *tunnelActivity
		upSlot   *atomic.Int64
		dnSlot   *atomic.Int64
		stopIdle = func() {}
	)
	if p.idleTimeout > 0 {
		act = &tunnelActivity{start: start}
		upSlot = &act.upWriteAt
		dnSlot = &act.dnWriteAt
		stopIdle = act.startWatchdog(p.idleTimeout, abort)
	}
	defer stopIdle()

	var txBytes int64
	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		n, err := copyStream(dst, clientReader, act, upSlot)
		txBytes = n
		if err == nil {
			closeWrite(dst)
		} else {
			_ = dst.Close()
		}
	}()

	rxBytes, err := copyStream(clientWriter, dst, act, dnSlot)
	if err != nil {
		abort()
		<-upDone
	} else {
		select {
		case <-upDone:
			closeWrite(clientWriter)
		default:
			onDownlinkEOF()
			<-upDone
		}
	}

	if slog.Default().Enabled(r.Context(), slog.LevelInfo) {
		slog.Info("CONNECT tunnel closed",
			"proto", r.Proto, "client", r.RemoteAddr, "target", target,
			"tx_bytes", txBytes, "rx_bytes", rxBytes, "duration", time.Since(start),
		)
	}
}

func (p *proxyServer) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if p.closing.Load() {
		http.Error(w, "proxy is shutting down", http.StatusServiceUnavailable)
		return
	}

	if r.URL != nil && r.URL.IsAbs() {
		if !strings.EqualFold(r.URL.Scheme, "http") && !strings.EqualFold(r.URL.Scheme, "https") {
			http.Error(w, "unsupported target scheme", http.StatusBadRequest)
			return
		}
		if r.URL.Host == "" {
			http.Error(w, "bad proxy request", http.StatusBadRequest)
			return
		}
		if p.isSelfHost(r.URL.Host) {
			http.Error(w, "proxy loop detected", http.StatusBadRequest)
			return
		}
	}

	p.httpProxy.ServeHTTP(w, r)
}

type h2FlushWriter struct {
	w  http.ResponseWriter
	rc *http.ResponseController
}

func (fw h2FlushWriter) Write(p []byte) (int, error) {
	n, err := fw.w.Write(p)
	if err != nil {
		return n, err
	}
	return n, fw.rc.Flush()
}

type tunnelActivity struct {
	start     time.Time
	lastIO    atomic.Int64
	upWriteAt atomic.Int64
	dnWriteAt atomic.Int64
}

func (a *tunnelActivity) nowNs() int64 {
	if d := time.Since(a.start).Nanoseconds(); d > 0 {
		return d
	}
	return 1
}

func (a *tunnelActivity) touch(now int64) {
	if now-a.lastIO.Load() >= int64(activityGranularity) {
		a.lastIO.Store(now)
	}
}

func (a *tunnelActivity) startWatchdog(idleTimeout time.Duration, onTimeout func()) func() {
	if a.start.IsZero() {
		a.start = time.Now()
	}
	a.lastIO.Store(a.nowNs())
	if idleTimeout <= 0 {
		return func() {}
	}

	timeoutNs := int64(idleTimeout)
	var (
		mu      sync.Mutex
		stopped bool
		timer   *time.Timer
	)
	var check func()
	check = func() {
		cur := a.nowNs()
		rem := timeoutNs - (cur - a.lastIO.Load())
		if uw := a.upWriteAt.Load(); uw != 0 {
			rem = min(rem, timeoutNs-(cur-uw))
		}
		if dw := a.dnWriteAt.Load(); dw != 0 {
			rem = min(rem, timeoutNs-(cur-dw))
		}
		mu.Lock()
		if stopped {
			mu.Unlock()
			return
		}
		if rem <= 0 {
			stopped = true
			mu.Unlock()
			onTimeout()
			return
		}
		timer.Reset(time.Duration(rem))
		mu.Unlock()
	}

	mu.Lock()
	timer = time.AfterFunc(idleTimeout, check)
	mu.Unlock()

	return func() {
		mu.Lock()
		stopped = true
		timer.Stop()
		mu.Unlock()
	}
}

func copyStream(dst io.Writer, src io.Reader, act *tunnelActivity, writeSlot *atomic.Int64) (int64, error) {
	bp := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bp)
	buf := *bp

	var total int64
	for {
		nr, rerr := src.Read(buf)
		if nr > 0 {
			if act != nil {
				now := act.nowNs()
				act.touch(now)
				writeSlot.Store(now)
			}
			nw, werr := dst.Write(buf[:nr])
			if act != nil {
				writeSlot.Store(0)
			}
			total += int64(nw)
			if werr != nil {
				return total, werr
			}
			if nw != nr {
				return total, io.ErrShortWrite
			}
			if act != nil {
				act.touch(act.nowNs())
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return total, nil
			}
			return total, rerr
		}
	}
}

func closeWrite(c any) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func (p *proxyServer) beginTunnel() bool {
	p.closingMu.Lock()
	defer p.closingMu.Unlock()
	if p.closing.Load() {
		return false
	}
	p.tunnelWG.Add(1)
	return true
}

func (p *proxyServer) markClosing() {
	p.closingMu.Lock()
	p.closing.Store(true)
	p.closingMu.Unlock()
}

func (p *proxyServer) closeActiveTunnels() {
	p.markClosing()
	if p.forceCancel != nil {
		p.forceCancel()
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

func stripHost(hostport string) string {
	host := strings.TrimSpace(hostport)
	if strings.HasPrefix(host, "[") {
		if end := strings.IndexByte(host, ']'); end != -1 {
			return strings.TrimRight(host[1:end], ".")
		}
	} else if i := strings.IndexByte(host, ':'); i != -1 && strings.IndexByte(host[i+1:], ':') == -1 {
		host = host[:i]
	}
	return strings.TrimRight(host, ".")
}

func (p *proxyServer) isSelfHost(hostport string) bool {
	host := stripHost(hostport)
	for _, d := range p.selfHosts {
		if strings.EqualFold(host, d) {
			return true
		}
	}
	return false
}

func normalizeConnectTarget(hostport string) (string, error) {
	hostport = strings.TrimSpace(hostport)
	if hostport == "" {
		return "", errors.New("empty target")
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		if strings.HasPrefix(hostport, "[") || strings.HasSuffix(hostport, "]") {
			if !strings.HasPrefix(hostport, "[") || !strings.HasSuffix(hostport, "]") {
				return "", errors.New("invalid bracketed host")
			}
			inner := hostport[1 : len(hostport)-1]
			ip, ipErr := netip.ParseAddr(inner)
			if ipErr != nil || !ip.Is6() {
				return "", errors.New("invalid ipv6 host")
			}
			return net.JoinHostPort(inner, "443"), nil
		}
		if strings.Contains(hostport, ":") {
			ip, ipErr := netip.ParseAddr(hostport)
			if ipErr != nil || !ip.Is6() {
				return "", errors.New("invalid host or port")
			}
			return net.JoinHostPort(hostport, "443"), nil
		}
		if strings.ContainsAny(hostport, " \t") {
			return "", errors.New("invalid host")
		}
		return net.JoinHostPort(hostport, "443"), nil
	}
	if host == "" || port == "" || strings.ContainsAny(host, "[] \t") {
		return "", errors.New("invalid host or port")
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return "", errors.New("invalid port")
	}
	return net.JoinHostPort(host, strconv.FormatUint(p, 10)), nil
}

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network" (routes to localhost on Linux)
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF Protocol Assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 Benchmarking / SDN
	netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112 Reserved + Limited Broadcast
	netip.MustParsePrefix("64:ff9b::/96"),    // RFC 6052 Well-Known NAT64
	netip.MustParsePrefix("64:ff9b:1::/48"),  // RFC 8215 Local-Use NAT64
	netip.MustParsePrefix("100::/64"),        // RFC 6666 Discard-Only
	netip.MustParsePrefix("2001::/32"),       // RFC 4380 Teredo
	netip.MustParsePrefix("2001:db8::/32"),   // RFC 3849 Documentation
	netip.MustParsePrefix("2002::/16"),       // RFC 3056 6to4
	netip.MustParsePrefix("fec0::/10"),       // RFC 3879 Deprecated IPv6 site-local
	netip.MustParsePrefix("::ffff:0:0:0/96"), // RFC 2765 IPv4-translated
}

func isBlockedTargetIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, pfx := range blockedPrefixes {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

func safeDialControl(allowPrivate bool) func(network, address string, c syscall.RawConn) error {
	if allowPrivate {
		return nil
	}
	return func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		if isBlockedTargetIP(ap.Addr()) {
			return fmt.Errorf("blocked private/reserved target ip: %s", ap.Addr())
		}
		return nil
	}
}

func newLogger(levelStr, format string, addSource bool, out io.Writer) (*slog.Logger, error) {
	level := slog.LevelInfo
	if s := strings.TrimSpace(levelStr); s != "" {
		if strings.EqualFold(s, "warning") {
			s = "warn"
		}
		if err := level.UnmarshalText([]byte(s)); err != nil {
			return nil, fmt.Errorf("invalid LOG_LEVEL %q: supported values are debug|info|warn|error", levelStr)
		}
	}

	if out == nil {
		out = os.Stdout
	}
	opts := &slog.HandlerOptions{Level: level, AddSource: addSource}

	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "text":
		return slog.New(slog.NewTextHandler(out, opts)), nil
	case "json":
		return slog.New(slog.NewJSONHandler(out, opts)), nil
	default:
		return nil, fmt.Errorf("invalid LOG_FORMAT %q: supported values are text|json", format)
	}
}

func loadEnvFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for lineNo := 1; scanner.Scan(); lineNo++ {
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
		for i := 1; i < len(v); i++ {
			if v[i] == '\\' {
				i++
				continue
			}
			if v[i] == '"' {
				if rest := strings.TrimSpace(v[i+1:]); rest != "" && !strings.HasPrefix(rest, "#") {
					return "", errors.New("unexpected characters after closing double quote")
				}
				return strconv.Unquote(v[:i+1])
			}
		}
		return "", errors.New("unterminated double quote")
	}
	if len(v) > 0 && v[0] == '\'' {
		end := strings.IndexByte(v[1:], '\'')
		if end == -1 {
			return "", errors.New("unterminated single quote")
		}
		if rest := strings.TrimSpace(v[end+2:]); rest != "" && !strings.HasPrefix(rest, "#") {
			return "", errors.New("unexpected characters after closing single quote")
		}
		return v[1 : end+1], nil
	}
	for i := 1; i < len(v); i++ {
		if v[i] == '#' && (v[i-1] == ' ' || v[i-1] == '\t') {
			return strings.TrimSpace(v[:i]), nil
		}
	}
	return v, nil
}

func loadConfig() (config, error) {
	domains, err := parseDomains(os.Getenv("PROXY_DOMAINS"))
	if err != nil {
		return config{}, err
	}
	allowNoAuth, err := boolEnv("ALLOW_NO_AUTH", false)
	if err != nil {
		return config{}, fmt.Errorf("ALLOW_NO_AUTH: %w", err)
	}
	allowPrivateIPs, err := boolEnv("ALLOW_PRIVATE_IPS", false)
	if err != nil {
		return config{}, fmt.Errorf("ALLOW_PRIVATE_IPS: %w", err)
	}
	acmeStaging, err := boolEnv("ACME_STAGING", false)
	if err != nil {
		return config{}, fmt.Errorf("ACME_STAGING: %w", err)
	}
	logSource, err := boolEnv("LOG_SOURCE", false)
	if err != nil {
		return config{}, fmt.Errorf("LOG_SOURCE: %w", err)
	}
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
		Domains:              domains,
		ProxyUser:            os.Getenv("PROXY_USER"),
		ProxyPass:            os.Getenv("PROXY_PASS"),
		AllowNoAuth:          allowNoAuth,
		AllowPrivateIPs:      allowPrivateIPs,
		AcmeEmail:            strings.TrimSpace(os.Getenv("ACME_EMAIL")),
		AcmeStaging:          acmeStaging,
		CertCacheDir:         strEnv("CERT_CACHE_DIR", "./cert-cache"),
		ListenHTTP:           strEnv("LISTEN_HTTP", ":80"),
		ListenHTTPS:          strEnv("LISTEN_HTTPS", ":443"),
		UpstreamDialTimeout:  dialTimeout,
		TunnelIdleTimeout:    idleTimeout,
		MaxConcurrentTunnels: maxTunnels,
		LogLevel:             strEnv("LOG_LEVEL", "info"),
		LogFormat:            strEnv("LOG_FORMAT", "text"),
		LogSource:            logSource,
	}, nil
}

func (c config) validate() error {
	if len(c.Domains) == 0 {
		return errors.New("PROXY_DOMAINS is required (e.g. proxy.yourdomain.com)")
	}
	for _, d := range c.Domains {
		h := stripHost(d)
		if h == "" || strings.ContainsAny(h, " \t/") {
			return fmt.Errorf("invalid PROXY_DOMAINS entry %q", d)
		}
	}
	if strings.Contains(c.ProxyUser, ":") {
		return errors.New("PROXY_USER must not contain ':'")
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

func parseDomains(raw string) ([]string, error) {
	var (
		out  []string
		seen map[string]struct{}
	)
	for p := range strings.SplitSeq(raw, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		h := strings.ToLower(stripHost(p))
		if h == "" || strings.ContainsAny(h, " \t/") {
			return nil, fmt.Errorf("invalid PROXY_DOMAINS entry %q", p)
		}
		if seen == nil {
			seen = make(map[string]struct{})
		}
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	return out, nil
}

func strEnv(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func boolEnv(k string, def bool) (bool, error) {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(k)))
	if v == "" {
		return def, nil
	}
	switch v {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean %q (expected true|false|1|0|yes|no|on|off)", v)
	}
}

func durationEnv(k string, def time.Duration) (time.Duration, error) {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return time.ParseDuration(v)
	}
	return def, nil
}

func intEnv(k string, def int) (int, error) {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return strconv.Atoi(v)
	}
	return def, nil
}
