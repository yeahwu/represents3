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
	h2ConnRecvWindow       = 16 << 20 // 16 MiB per server connection (~640 Mbps @ 200ms RTT)

	authFailWindow       = 1 * time.Minute
	authBlockPenalty     = 3 * time.Minute
	authSweepMinInterval = 30 * time.Second
	authMaxFailures      = 15
	authMaxEntries       = 16384
	authShardCount       = 16
	authShardMaxEntries  = authMaxEntries / authShardCount

	dnsCacheTTL        = 60 * time.Second
	dnsCacheMaxEntries = 4096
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
	dialer          *net.Dialer
	dns             *dnsCache
	dialTimeout     time.Duration
	allowPrivateIPs bool
	transport       *http.Transport
	httpProxy       *httputil.ReverseProxy
	selfHosts       []string
	authEnabled     bool
	authHash        [32]byte
	authGuard       *authLimiter
	idleTimeout     time.Duration
	tunnelSem       chan struct{}
	tunnelWG        sync.WaitGroup
	closingMu       sync.Mutex
	closing         atomic.Bool
	forceCtx        context.Context
	forceCancel     context.CancelFunc
}

type authLimiter struct {
	active atomic.Int64
	shards [authShardCount]authShard
}

type authShard struct {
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
	now := time.Now()
	l := &authLimiter{}
	for i := range l.shards {
		l.shards[i].entries = make(map[netip.Addr]*authAttempt)
		l.shards[i].lastCleanup = now
	}
	return l
}

func authShardIndex(key netip.Addr) uint32 {
	b := key.As16()
	h := uint32(2166136261)
	for _, c := range b {
		h ^= uint32(c)
		h *= 16777619
	}
	return h & (authShardCount - 1)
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

func (l *authLimiter) hasEntries() bool {
	return l != nil && l.active.Load() > 0
}

func (l *authLimiter) check(key netip.Addr, now time.Time) (blocked, tracked bool) {
	s := &l.shards[authShardIndex(key)]
	s.mu.RLock()
	e, exists := s.entries[key]
	blocked = exists && now.Before(e.blockedUntil)
	needSweep := now.Sub(s.lastCleanup) >= 2*time.Minute
	s.mu.RUnlock()

	if needSweep {
		s.mu.Lock()
		if now.Sub(s.lastCleanup) >= 2*time.Minute {
			l.sweepShardLocked(s, now)
		}
		s.mu.Unlock()
	}
	return blocked, exists
}

func (l *authLimiter) isBlocked(addr string, now time.Time) bool {
	if !l.hasEntries() {
		return false
	}
	key, ok := parseAuthKey(addr)
	if !ok {
		return false
	}
	blocked, _ := l.check(key, now)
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
	return l.recordFailureKey(key, now)
}

func (l *authLimiter) recordFailureKey(key netip.Addr, now time.Time) bool {
	s := &l.shards[authShardIndex(key)]
	s.mu.Lock()
	defer s.mu.Unlock()

	if e, exists := s.entries[key]; exists {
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

	if len(s.entries) >= authShardMaxEntries {
		if now.Sub(s.lastCleanup) >= authSweepMinInterval {
			l.sweepShardLocked(s, now)
		}
		if len(s.entries) >= authShardMaxEntries {
			var (
				evictKey     netip.Addr
				hasEvict     bool
				earliestTime time.Time
			)
			for k, entry := range s.entries {
				if !now.Before(entry.blockedUntil) {
					evictKey = k
					hasEvict = true
					break
				}
				if !hasEvict || entry.blockedUntil.Before(earliestTime) {
					evictKey = k
					earliestTime = entry.blockedUntil
					hasEvict = true
				}
			}
			if hasEvict {
				delete(s.entries, evictKey)
				l.active.Add(-1)
			}
		}
	}
	s.entries[key] = &authAttempt{fails: 1, windowStart: now}
	l.active.Add(1)
	return false
}

func (l *authLimiter) reset(addr string) {
	if !l.hasEntries() {
		return
	}
	if key, ok := parseAuthKey(addr); ok {
		l.resetKey(key)
	}
}

func (l *authLimiter) resetKey(key netip.Addr) {
	s := &l.shards[authShardIndex(key)]
	s.mu.Lock()
	if _, exists := s.entries[key]; exists {
		delete(s.entries, key)
		l.active.Add(-1)
	}
	s.mu.Unlock()
}

func (l *authLimiter) sweepShardLocked(s *authShard, now time.Time) {
	s.lastCleanup = now
	var removed int64
	for k, e := range s.entries {
		if now.After(e.blockedUntil) && now.Sub(e.windowStart) > authFailWindow {
			delete(s.entries, k)
			removed++
		}
	}
	if removed > 0 {
		l.active.Add(-removed)
	}
}

type dnsEntry struct {
	addrs     []netip.Addr
	expiresAt time.Time
}

type dnsCall struct {
	done  chan struct{}
	addrs []netip.Addr
	err   error
}

type dnsCache struct {
	lookupFn func(ctx context.Context, host string) ([]netip.Addr, error)
	mu       sync.RWMutex
	entries  map[string]dnsEntry
	inflight map[string]*dnsCall
}

func newDNSCache(lookupFn func(ctx context.Context, host string) ([]netip.Addr, error)) *dnsCache {
	if lookupFn == nil {
		lookupFn = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	return &dnsCache{
		lookupFn: lookupFn,
		entries:  make(map[string]dnsEntry),
		inflight: make(map[string]*dnsCall),
	}
}

func (c *dnsCache) lookup(ctx context.Context, host string, timeout time.Duration) ([]netip.Addr, bool, error) {
	key := strings.ToLower(strings.TrimSuffix(host, "."))
	now := time.Now()

	c.mu.RLock()
	if e, ok := c.entries[key]; ok && now.Before(e.expiresAt) {
		c.mu.RUnlock()
		return e.addrs, true, nil
	}
	c.mu.RUnlock()

	c.mu.Lock()
	if e, ok := c.entries[key]; ok && now.Before(e.expiresAt) {
		c.mu.Unlock()
		return e.addrs, true, nil
	}
	if call, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		select {
		case <-call.done:
			return call.addrs, false, call.err
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
	call := &dnsCall{done: make(chan struct{})}
	c.inflight[key] = call
	c.mu.Unlock()

	go func() {
		lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		rawAddrs, err := c.lookupFn(lookupCtx, host)
		cancel()

		var addrs []netip.Addr
		if err == nil && len(rawAddrs) > 0 {
			addrs = make([]netip.Addr, 0, len(rawAddrs))
			for _, a := range rawAddrs {
				addrs = append(addrs, a.Unmap())
			}
		} else if err == nil {
			err = &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}

		c.mu.Lock()
		delete(c.inflight, key)
		if err == nil {
			fin := time.Now()
			if len(c.entries) >= dnsCacheMaxEntries {
				for k, v := range c.entries {
					if !fin.Before(v.expiresAt) {
						delete(c.entries, k)
					}
				}
				if len(c.entries) >= dnsCacheMaxEntries {
					for k := range c.entries {
						delete(c.entries, k)
						break
					}
				}
			}
			c.entries[key] = dnsEntry{addrs: addrs, expiresAt: fin.Add(dnsCacheTTL)}
		}
		c.mu.Unlock()

		call.addrs, call.err = addrs, err
		close(call.done)
	}()

	select {
	case <-call.done:
		return call.addrs, false, call.err
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}
}

func (c *dnsCache) invalidate(host string) {
	key := strings.ToLower(strings.TrimSuffix(host, "."))
	c.mu.Lock()
	delete(c.entries, key)
	c.mu.Unlock()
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

	if err := ensureWritableDir(cfg.CertCacheDir); err != nil {
		slog.Error("certificate cache directory check failed", "error", err)
		os.Exit(1)
	}

	if configPath != "" {
		slog.Info("loaded config file", "path", configPath)
	}
	if cfg.AcmeEmail == "" {
		slog.Warn("ACME_EMAIL is empty; ACME account will be registered without contact email")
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

	httpsSrv := &http.Server{
		Addr:              cfg.ListenHTTPS,
		Handler:           http.HandlerFunc(ps.handle),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          httpErrLog,
		TLSConfig:         manager.TLSConfig(),
		HTTP2:             newHTTP2Config(true),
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
	stopWG.Wait()
	ps.transport.CloseIdleConnections()

	slog.Info("proxy stopped")
	if exitCode != 0 {
		os.Exit(exitCode)
	}
}

func newHTTP2Config(server bool) *http.HTTP2Config {
	// For client Transport (server=false), leave MaxReceiveBufferPerConnection at 0
	// so Go retains its 1 GiB transportDefaultConnFlow across multiplexed streams.
	cfg := &http.HTTP2Config{
		MaxReadFrameSize:          h2MaxReadFrameSize,
		MaxReceiveBufferPerStream: h2StreamRecvWindow,
		SendPingTimeout:           30 * time.Second,
		PingTimeout:               15 * time.Second,
		WriteByteTimeout:          30 * time.Second,
	}
	if server {
		cfg.MaxConcurrentStreams = h2MaxConcurrentStreams
		cfg.MaxReceiveBufferPerConnection = h2ConnRecvWindow
	}
	return cfg
}

func newProxyServer(cfg config, httpErrLog *log.Logger) *proxyServer {
	dialer := &net.Dialer{
		Timeout:         cfg.UpstreamDialTimeout,
		KeepAliveConfig: tcpKeepAlive,
		Control:         safeDialControl(cfg.AllowPrivateIPs),
	}
	dialer.SetMultipathTCP(true)

	selfHosts := make([]string, 0, len(cfg.Domains))
	for _, d := range cfg.Domains {
		if h, err := normalizeDomain(d); err == nil {
			selfHosts = append(selfHosts, h)
		} else if h := strings.ToLower(stripHost(d)); h != "" {
			selfHosts = append(selfHosts, h)
		}
	}

	if httpErrLog == nil {
		httpErrLog = slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn)
	}

	forceCtx, forceCancel := context.WithCancel(context.Background())
	ps := &proxyServer{
		dialer:          dialer,
		dns:             newDNSCache(nil),
		dialTimeout:     cfg.UpstreamDialTimeout,
		allowPrivateIPs: cfg.AllowPrivateIPs,
		selfHosts:       selfHosts,
		idleTimeout:     cfg.TunnelIdleTimeout,
		tunnelSem:       make(chan struct{}, cfg.MaxConcurrentTunnels),
		forceCtx:        forceCtx,
		forceCancel:     forceCancel,
	}

	tr := &http.Transport{
		DialContext:           ps.dialUpstream,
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
		HTTP2: newHTTP2Config(false),
	}
	ps.transport = tr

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
				slog.LogAttrs(r.Context(), slog.LevelInfo, "HTTP request proxied",
					slog.String("proto", r.Proto),
					slog.String("client", r.RemoteAddr),
					slog.String("method", r.Method),
					slog.String("target", r.URL.Host),
					slog.Int("status", resp.StatusCode),
				)
			}
			if resp.StatusCode == http.StatusSwitchingProtocols && ps.idleTimeout > 0 {
				if rwc, ok := resp.Body.(io.ReadWriteCloser); ok {
					var extraAbort func()
					if resp.Request != nil {
						extraAbort, _ = resp.Request.Context().Value(upgradeAbortCtxKey{}).(func())
					}
					resp.Body = newIdleRWC(rwc, ps.idleTimeout, extraAbort)
				}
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

type blockedIPError struct {
	ip netip.Addr
}

func (e blockedIPError) Error() string {
	return "blocked private/reserved target ip: " + e.ip.String()
}

func (p *proxyServer) dialUpstream(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return p.dialer.DialContext(ctx, network, address)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return p.dialer.DialContext(ctx, network, address)
	}

	timeout := p.dialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	addrs, fromCache, err := p.dns.lookup(ctx, host, timeout)
	if err != nil {
		return nil, err
	}
	conn, err := p.dialAddrs(ctx, network, port, addrs)
	if err == nil || !fromCache || ctx.Err() != nil {
		return conn, err
	}
	var blockedErr blockedIPError
	if errors.As(err, &blockedErr) {
		return nil, err
	}

	p.dns.invalidate(host)
	freshAddrs, _, lookupErr := p.dns.lookup(ctx, host, timeout)
	if lookupErr != nil {
		return nil, err
	}
	return p.dialAddrs(ctx, network, port, freshAddrs)
}

func (p *proxyServer) dialAddrs(ctx context.Context, network, port string, addrs []netip.Addr) (net.Conn, error) {
	var firstErr error
	for i, ip := range addrs {
		if !p.allowPrivateIPs && isBlockedTargetIP(ip) {
			if firstErr == nil {
				firstErr = blockedIPError{ip: ip}
			}
			continue
		}
		attemptCtx := ctx
		var cancel context.CancelFunc
		if rem := len(addrs) - i; rem > 1 && p.dialTimeout > 0 {
			budget := p.dialTimeout / time.Duration(rem)
			if dl, ok := ctx.Deadline(); ok {
				if d := time.Until(dl) / time.Duration(rem); d < budget {
					budget = d
				}
			}
			if budget > 250*time.Millisecond {
				attemptCtx, cancel = context.WithTimeout(ctx, budget)
			}
		}
		conn, err := p.dialer.DialContext(attemptCtx, network, net.JoinHostPort(ip.String(), port))
		if cancel != nil {
			cancel()
		}
		if err == nil {
			return conn, nil
		}
		if firstErr == nil {
			firstErr = err
		}
		if ctx.Err() != nil {
			break
		}
	}
	if firstErr == nil {
		firstErr = errors.New("no usable upstream addresses")
	}
	return nil, firstErr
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
		slog.LogAttrs(r.Context(), slog.LevelDebug, "proxy auth required",
			slog.String("client", r.RemoteAddr),
			slog.String("proto", r.Proto),
			slog.String("method", r.Method),
			slog.String("host", r.Host),
		)
		requireProxyAuth(w)
		return false
	}

	var (
		key     netip.Addr
		keyOK   bool
		tracked bool
	)
	if p.authGuard.hasEntries() {
		key, keyOK = parseAuthKey(r.RemoteAddr)
		if keyOK {
			var blocked bool
			blocked, tracked = p.authGuard.check(key, time.Now())
			if blocked {
				http.Error(w, "too many failed authentication attempts", http.StatusTooManyRequests)
				return false
			}
		}
	}

	if !p.authorized(raw) {
		if !keyOK {
			key, keyOK = parseAuthKey(r.RemoteAddr)
		}
		if keyOK && p.authGuard.recordFailureKey(key, time.Now()) {
			slog.LogAttrs(r.Context(), slog.LevelWarn, "client IP temporarily blocked after repeated auth failures",
				slog.String("client", r.RemoteAddr),
				slog.Duration("penalty", authBlockPenalty),
			)
		} else {
			slog.LogAttrs(r.Context(), slog.LevelDebug, "proxy auth failed",
				slog.String("client", r.RemoteAddr),
				slog.String("proto", r.Proto),
				slog.String("method", r.Method),
				slog.String("host", r.Host),
			)
		}
		requireProxyAuth(w)
		return false
	}

	if tracked {
		p.authGuard.resetKey(key)
	}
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
	return r.ProtoMajor >= 2 && stripHost(r.Host) != "" && !p.isSelfHost(r.Host)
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

func (p *proxyServer) acquireTunnel(w http.ResponseWriter, r *http.Request, target string) (func(), bool) {
	p.closingMu.Lock()
	if p.closing.Load() {
		p.closingMu.Unlock()
		http.Error(w, "proxy is shutting down", http.StatusServiceUnavailable)
		return nil, false
	}
	p.tunnelWG.Add(1)
	p.closingMu.Unlock()

	select {
	case p.tunnelSem <- struct{}{}:
		return func() {
			<-p.tunnelSem
			p.tunnelWG.Done()
		}, true
	default:
		p.tunnelWG.Done()
		slog.Warn("max concurrent tunnels reached", "client", r.RemoteAddr, "target", target)
		http.Error(w, "too many active tunnels", http.StatusServiceUnavailable)
		return nil, false
	}
}

func (p *proxyServer) handleConnect(w http.ResponseWriter, r *http.Request) {
	if p.closing.Load() {
		http.Error(w, "proxy is shutting down", http.StatusServiceUnavailable)
		return
	}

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

	release, ok := p.acquireTunnel(w, r, target)
	if !ok {
		return
	}
	defer release()

	start := time.Now()
	dialCtx, dialCancel := context.WithCancel(r.Context())
	stopForceDial := context.AfterFunc(p.forceCtx, dialCancel)
	dst, err := p.dialUpstream(dialCtx, "tcp", target)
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
	rc := *http.NewResponseController(w)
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
			_ = http.NewResponseController(w).SetWriteDeadline(time.Unix(1, 0))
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

	slog.LogAttrs(r.Context(), slog.LevelDebug, "CONNECT tunnel established",
		slog.String("proto", r.Proto),
		slog.String("client", r.RemoteAddr),
		slog.String("target", target),
	)

	var act *tunnelActivity
	if p.idleTimeout > 0 {
		act = &tunnelActivity{start: start}
		stopIdle := act.startWatchdog(p.idleTimeout, abort)
		defer stopIdle()
	}

	var txBytes int64
	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		n, err := copyStream(dst, clientReader, act, true)
		txBytes = n
		if err == nil {
			closeWrite(dst)
		} else {
			_ = dst.Close()
		}
	}()

	rxBytes, err := copyStream(clientWriter, dst, act, false)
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
		slog.LogAttrs(r.Context(), slog.LevelInfo, "CONNECT tunnel closed",
			slog.String("proto", r.Proto),
			slog.String("client", r.RemoteAddr),
			slog.String("target", target),
			slog.Int64("tx_bytes", txBytes),
			slog.Int64("rx_bytes", rxBytes),
			slog.Duration("duration", time.Since(start)),
		)
	}
}

func (p *proxyServer) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if p.closing.Load() {
		http.Error(w, "proxy is shutting down", http.StatusServiceUnavailable)
		return
	}
	if r.URL == nil {
		http.Error(w, "bad proxy request", http.StatusBadRequest)
		return
	}

	target := r.Host
	if r.URL.IsAbs() {
		if !strings.EqualFold(r.URL.Scheme, "http") {
			http.Error(w, "unsupported target scheme", http.StatusBadRequest)
			return
		}
		if r.URL.User != nil {
			http.Error(w, "bad proxy request", http.StatusBadRequest)
			return
		}
		target = r.URL.Host
	}

	normalizedTarget, err := normalizeTarget(target, "80")
	if err != nil {
		http.Error(w, "invalid target host", http.StatusBadRequest)
		return
	}
	if p.isSelfHost(normalizedTarget) {
		http.Error(w, "proxy loop detected", http.StatusBadRequest)
		return
	}

	if isUpgradeRequest(r.Header) {
		release, ok := p.acquireTunnel(w, r, normalizedTarget)
		if !ok {
			return
		}
		defer release()

		uw := &upgradeCaptureWriter{ResponseWriter: w}
		ctx, cancel := context.WithCancel(r.Context())
		abort := func() {
			cancel()
			uw.closeConn()
		}
		stopForce := context.AfterFunc(p.forceCtx, abort)
		defer func() {
			stopForce()
			cancel()
		}()
		w = uw
		r = r.WithContext(context.WithValue(ctx, upgradeAbortCtxKey{}, abort))
	}

	p.httpProxy.ServeHTTP(w, r)
}

func isUpgradeRequest(h http.Header) bool {
	if h.Get("Upgrade") == "" {
		return false
	}
	for _, v := range h["Connection"] {
		for tok := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "Upgrade") {
				return true
			}
		}
	}
	return false
}

type upgradeAbortCtxKey struct{}

type upgradeCaptureWriter struct {
	http.ResponseWriter
	mu   sync.Mutex
	conn net.Conn
}

func (u *upgradeCaptureWriter) Unwrap() http.ResponseWriter { return u.ResponseWriter }

func (u *upgradeCaptureWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(u.ResponseWriter).Hijack()
	if err == nil {
		u.mu.Lock()
		u.conn = conn
		u.mu.Unlock()
	}
	return conn, brw, err
}

func (u *upgradeCaptureWriter) closeConn() {
	u.mu.Lock()
	c := u.conn
	u.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

type idleRWC struct {
	rwc      io.ReadWriteCloser
	act      tunnelActivity
	stopIdle func()
}

func newIdleRWC(rwc io.ReadWriteCloser, idleTimeout time.Duration, extraAbort func()) *idleRWC {
	c := &idleRWC{
		rwc: rwc,
		act: tunnelActivity{start: time.Now()},
	}
	c.stopIdle = c.act.startWatchdog(idleTimeout, func() {
		_ = rwc.Close()
		if extraAbort != nil {
			extraAbort()
		}
	})
	return c
}

func (c *idleRWC) Read(p []byte) (int, error) {
	n, err := c.rwc.Read(p)
	if n > 0 {
		c.act.touch(c.act.nowNs())
	}
	return n, err
}

func (c *idleRWC) Write(p []byte) (int, error) {
	c.act.up.v.Store(c.act.nowNs())
	n, err := c.rwc.Write(p)
	now := c.act.nowNs()
	c.act.touch(now)
	c.act.up.v.Store(0)
	return n, err
}

func (c *idleRWC) CloseWrite() error {
	if cw, ok := c.rwc.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *idleRWC) Close() error {
	c.stopIdle()
	return c.rwc.Close()
}

type h2FlushWriter struct {
	w  http.ResponseWriter
	rc http.ResponseController
}

func (fw h2FlushWriter) Write(p []byte) (int, error) {
	n, err := fw.w.Write(p)
	if err != nil {
		return n, err
	}
	return n, fw.rc.Flush()
}

type paddedAtomicInt64 struct {
	v atomic.Int64
	_ [56]byte
}

type tunnelActivity struct {
	start  time.Time
	lastIO paddedAtomicInt64
	up     paddedAtomicInt64
	dn     paddedAtomicInt64
}

func (a *tunnelActivity) nowNs() int64 {
	if d := time.Since(a.start).Nanoseconds(); d > 0 {
		return d
	}
	return 1
}

func (a *tunnelActivity) touch(now int64) {
	if now-a.lastIO.v.Load() >= int64(activityGranularity) {
		a.lastIO.v.Store(now)
	}
}

func (a *tunnelActivity) startWatchdog(idleTimeout time.Duration, onTimeout func()) func() {
	if a.start.IsZero() {
		a.start = time.Now()
	}
	a.lastIO.v.Store(a.nowNs())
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
		uw := a.up.v.Load()
		dw := a.dn.v.Load()
		last := max(a.lastIO.v.Load(), uw, dw)
		rem := timeoutNs - (cur - last)
		if uw != 0 {
			rem = min(rem, timeoutNs-(cur-uw))
		}
		if dw != 0 {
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

func copyStream(dst io.Writer, src io.Reader, act *tunnelActivity, isUplink bool) (int64, error) {
	bp := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bp)
	buf := *bp

	var writeSlot *atomic.Int64
	if act != nil {
		if isUplink {
			writeSlot = &act.up.v
		} else {
			writeSlot = &act.dn.v
		}
	}

	var total int64
	for {
		nr, rerr := src.Read(buf)
		if nr > 0 {
			if act != nil {
				writeSlot.Store(act.nowNs())
			}
			nw, werr := dst.Write(buf[:nr])
			if act != nil {
				now := act.nowNs()
				act.touch(now)
				writeSlot.Store(0)
			}
			total += int64(nw)
			if werr != nil {
				return total, werr
			}
			if nw != nr {
				return total, io.ErrShortWrite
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

func (p *proxyServer) markClosing() {
	if !p.closing.Load() {
		p.closingMu.Lock()
		p.closing.Store(true)
		p.closingMu.Unlock()
	}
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
	p.closeActiveTunnels()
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
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	}
	for _, d := range p.selfHosts {
		if strings.EqualFold(host, d) {
			return true
		}
	}
	return false
}

func normalizeConnectTarget(hostport string) (string, error) {
	return normalizeTarget(hostport, "443")
}

func normalizeTarget(hostport, defaultPort string) (string, error) {
	hostport = strings.TrimSpace(hostport)
	if hostport == "" || strings.ContainsAny(hostport, " \t/@\\") {
		return "", errors.New("invalid target")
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
			return net.JoinHostPort(inner, defaultPort), nil
		}
		if strings.Contains(hostport, ":") {
			ip, ipErr := netip.ParseAddr(hostport)
			if ipErr != nil || !ip.Is6() {
				return "", errors.New("invalid host or port")
			}
			return net.JoinHostPort(hostport, defaultPort), nil
		}
		return net.JoinHostPort(hostport, defaultPort), nil
	}
	if host == "" || port == "" || strings.ContainsAny(host, "[]") {
		return "", errors.New("invalid host or port")
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return "", errors.New("invalid port")
	}
	return net.JoinHostPort(host, strconv.FormatUint(p, 10)), nil
}

func normalizeDomain(raw string) (string, error) {
	target, err := normalizeTarget(raw, "443")
	if err != nil {
		return "", fmt.Errorf("invalid PROXY_DOMAINS entry %q", raw)
	}
	host, _, _ := net.SplitHostPort(target)
	host = strings.ToLower(strings.TrimRight(host, "."))
	if host == "" {
		return "", fmt.Errorf("invalid PROXY_DOMAINS entry %q", raw)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	}
	return host, nil
}

var (
	globalUnicastV6 = netip.MustParsePrefix("2000::/3")

	blockedV4Prefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network" (routes to localhost on Linux)
		netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT
		netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF Protocol Assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
		netip.MustParsePrefix("192.88.99.0/24"),  // RFC 7526 Deprecated 6to4 Relay Anycast
		netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 Benchmarking / SDN
		netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
		netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112 Reserved + Limited Broadcast
	}

	// Non-globally-reachable special prefixes inside 2000::/3; everything outside
	// 2000::/3 (::/96, ::1, fc00::/7, fe80::/10, fec0::/10, 64:ff9b::, 100::/64,
	// 5f00::/16, ff00::/8, etc.) is rejected upfront by !globalUnicastV6.Contains.
	blockedV6Prefixes = []netip.Prefix{
		netip.MustParsePrefix("2001::/32"),     // RFC 4380 Teredo
		netip.MustParsePrefix("2001:2::/48"),   // RFC 5180 Benchmarking
		netip.MustParsePrefix("2001:10::/28"),  // RFC 4843 ORCHID
		netip.MustParsePrefix("2001:20::/28"),  // RFC 7343 ORCHIDv2
		netip.MustParsePrefix("2001:db8::/32"), // RFC 3849 Documentation
		netip.MustParsePrefix("2002::/16"),     // RFC 3056 6to4
		netip.MustParsePrefix("3fff::/20"),     // RFC 9637 Documentation
	}
)

func isBlockedTargetIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return true
	}
	if ip.Is4() {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
			ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
			return true
		}
		for _, pfx := range blockedV4Prefixes {
			if pfx.Contains(ip) {
				return true
			}
		}
		return false
	}
	if !globalUnicastV6.Contains(ip) {
		return true
	}
	for _, pfx := range blockedV6Prefixes {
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
			return blockedIPError{ip: ap.Addr()}
		}
		return nil
	}
}

func ensureWritableDir(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("CERT_CACHE_DIR must not be empty")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("init CERT_CACHE_DIR %q: %w", dir, err)
	}
	f, err := os.CreateTemp(dir, ".perm-check-*")
	if err != nil {
		return fmt.Errorf("CERT_CACHE_DIR %q is not writable: %w", dir, err)
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return nil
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

type envReader struct {
	err error
}

func (e *envReader) str(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func (e *envReader) boolean(k string, def bool) bool {
	if e.err != nil {
		return false
	}
	v, err := boolEnv(k, def)
	if err != nil {
		e.err = fmt.Errorf("%s: %w", k, err)
	}
	return v
}

func (e *envReader) duration(k string, def time.Duration) time.Duration {
	if e.err != nil {
		return 0
	}
	if raw := strings.TrimSpace(os.Getenv(k)); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			e.err = fmt.Errorf("%s: %w", k, err)
		}
		return d
	}
	return def
}

func (e *envReader) integer(k string, def int) int {
	if e.err != nil {
		return 0
	}
	if raw := strings.TrimSpace(os.Getenv(k)); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			e.err = fmt.Errorf("%s: %w", k, err)
		}
		return n
	}
	return def
}

func loadConfig() (config, error) {
	domains, err := parseDomains(os.Getenv("PROXY_DOMAINS"))
	if err != nil {
		return config{}, err
	}
	var env envReader
	cfg := config{
		Domains:              domains,
		ProxyUser:            os.Getenv("PROXY_USER"),
		ProxyPass:            os.Getenv("PROXY_PASS"),
		AllowNoAuth:          env.boolean("ALLOW_NO_AUTH", false),
		AllowPrivateIPs:      env.boolean("ALLOW_PRIVATE_IPS", false),
		AcmeEmail:            strings.TrimSpace(os.Getenv("ACME_EMAIL")),
		AcmeStaging:          env.boolean("ACME_STAGING", false),
		CertCacheDir:         env.str("CERT_CACHE_DIR", "./cert-cache"),
		ListenHTTP:           env.str("LISTEN_HTTP", ":80"),
		ListenHTTPS:          env.str("LISTEN_HTTPS", ":443"),
		UpstreamDialTimeout:  env.duration("UPSTREAM_DIAL_TIMEOUT", 10*time.Second),
		TunnelIdleTimeout:    env.duration("TUNNEL_IDLE_TIMEOUT", 5*time.Minute),
		MaxConcurrentTunnels: env.integer("MAX_CONCURRENT_TUNNELS", 4096),
		LogLevel:             env.str("LOG_LEVEL", "info"),
		LogFormat:            env.str("LOG_FORMAT", "text"),
		LogSource:            env.boolean("LOG_SOURCE", false),
	}
	return cfg, env.err
}

func (c config) validate() error {
	if len(c.Domains) == 0 {
		return errors.New("PROXY_DOMAINS is required (e.g. proxy.yourdomain.com)")
	}
	for _, d := range c.Domains {
		if _, err := normalizeDomain(d); err != nil {
			return err
		}
	}
	if c.AcmeEmail != "" {
		local, domain, ok := strings.Cut(c.AcmeEmail, "@")
		domain = strings.ToLower(strings.TrimRight(strings.TrimSpace(domain), "."))
		if !ok || local == "" || domain == "" || strings.ContainsAny(c.AcmeEmail, " \t") {
			return fmt.Errorf("invalid ACME_EMAIL %q", c.AcmeEmail)
		}
		if domain == "example.com" || strings.HasSuffix(domain, ".example.com") ||
			domain == "example.org" || strings.HasSuffix(domain, ".example.org") ||
			domain == "example.net" || strings.HasSuffix(domain, ".example.net") {
			return fmt.Errorf("ACME_EMAIL %q uses reserved example domain; leave empty or set a real email", c.AcmeEmail)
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
		h, err := normalizeDomain(p)
		if err != nil {
			return nil, err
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
