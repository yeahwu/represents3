package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"hash/maphash"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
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

	transportBufSize      = 32 * 1024
	maxHeaderBytes        = 64 * 1024
	halfCloseDrainTimeout = 10 * time.Second
	halfCloseIdleTimeout  = 2 * time.Minute // silence allowed once the client has finished sending
	tunnelForceCloseGrace = 3 * time.Second
	happyEyeballsDelay    = 250 * time.Millisecond
	h2HandlerBufSize      = 4 << 10 // at least handlerChunkWriteSize of net/http's HTTP/2 server, see h2FlushWriter

	h2MaxConcurrentStreams = 1024
	h2MaxReadFrameSize     = 256 * 1024
	h2StreamRecvWindow     = 4 << 20  // per stream; ~160 Mbps of upload at 200ms RTT
	h2ConnRecvWindow       = 16 << 20 // per connection; ~640 Mbps of upload at 200ms RTT

	authFailWindow        = 1 * time.Minute
	authBlockPenalty      = 3 * time.Minute
	authSweepMinInterval  = 30 * time.Second
	authGlobalSweepPeriod = 2 * time.Minute
	authMaxFailures       = 15
	authMaxEntries        = 16384
	authShardCount        = 16
	authShardMaxEntries   = authMaxEntries / authShardCount

	dnsCacheTTL        = 60 * time.Second
	dnsCacheStaleTTL   = 60 * time.Second // still served after dnsCacheTTL while a refresh runs in the background
	dnsNegCacheTTL     = 5 * time.Second
	dnsPartialTTL      = 5 * time.Second // answers that arrived without their AAAA records
	dnsCacheMaxEntries = 4096

	dnsRetryDelay      = 1 * time.Second       // Go's resolver itself waits 5s before it resends a lost query
	dnsResolutionDelay = 50 * time.Millisecond // extra time for AAAA once A is in (RFC 8305)
	dnsFamilyWait      = 3 * time.Second       // extra time for the other family in any other case

	addrPreferenceTTL = 10 * time.Minute // how long dials remember which address or family worked
	v6LossLimit       = 3
)

var (
	version   = "dev"
	commit    = "none"
	buildTime = "unknown"
)

// Without -ldflags, fall back to the version details embedded by the Go toolchain.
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

// Tunnel buffers grow and shrink with the traffic: a tunnel blocked on a read keeps
// its buffer, so an idle one should only hold a small one.
var (
	copyBufSizes = [...]int{4 << 10, 16 << 10, 64 << 10}
	copyBufPools [len(copyBufSizes)]sync.Pool
)

func getCopyBuf(tier int) *[]byte {
	if bp, ok := copyBufPools[tier].Get().(*[]byte); ok {
		return bp
	}
	b := make([]byte, copyBufSizes[tier])
	return &b
}

// nextCopyTier picks the buffer for the read after one that returned n bytes. A full
// buffer moves one size up. A short read means the source is drained and the next
// read may block, so the largest buffer is never kept across one.
func nextCopyTier(tier, n int) int {
	switch {
	case n == copyBufSizes[tier]:
		return min(tier+1, len(copyBufSizes)-1)
	case n < copyBufSizes[0]:
		return 0
	default:
		return 1
	}
}

var httpBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, transportBufSize)
		return &b
	},
}

type reverseProxyBufPool struct{}

func (reverseProxyBufPool) Get() []byte { return *httpBufPool.Get().(*[]byte) }
func (reverseProxyBufPool) Put(b []byte) {
	if cap(b) >= transportBufSize {
		b = b[:transportBufSize]
		httpBufPool.Put(&b)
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
	selfIPs         []netip.Addr
	authEnabled     bool
	authHash        [32]byte // SHA-256 of base64("user:pass")
	authGuard       *authLimiter
	idleTimeout     time.Duration
	drainTimeout    time.Duration
	halfCloseIdle   time.Duration
	tunnelSem       chan struct{}
	tunnelWG        sync.WaitGroup
	closingMu       sync.Mutex
	closing         atomic.Bool
	forceCtx        context.Context // cancelled to abort every active request and tunnel
	forceCancel     context.CancelFunc
}

// authLimiter blocks client IPs that try too many different credentials. A device that
// keeps sending the same outdated password is not guessing, and blocking it would lock
// out everyone else behind its IP. active counts tracked IPs so that requests skip the
// lookup while there are none.
type authLimiter struct {
	seed      maphash.Seed
	start     time.Time
	active    atomic.Int64
	lastSweep atomic.Int64
	shards    [authShardCount]authShard
}

type authShard struct {
	mu          sync.RWMutex
	entries     map[netip.Addr]authAttempt
	lastCleanup time.Time
}

type authAttempt struct {
	rejected     []uint64 // hashes of the different credentials seen since windowStart
	windowStart  time.Time
	blockedUntil time.Time
}

func newAuthLimiter() *authLimiter {
	now := time.Now()
	l := &authLimiter{seed: maphash.MakeSeed(), start: now}
	for i := range l.shards {
		l.shards[i].entries = make(map[netip.Addr]authAttempt)
		l.shards[i].lastCleanup = now
	}
	return l
}

func authShardIndex(key netip.Addr) uint32 {
	b := key.As16()
	h := uint32(2166136261)
	for _, c := range b {
		h = (h ^ uint32(c)) * 16777619
	}
	return h & (authShardCount - 1)
}

func parseAuthKey(addr string) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return netip.Addr{}, false
	}
	ip := ap.Addr().Unmap()
	if ip.Is6() {
		// A single client usually controls a whole /64.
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
	s.mu.RUnlock()

	relNow := int64(now.Sub(l.start))
	if prev := l.lastSweep.Load(); relNow-prev >= int64(authGlobalSweepPeriod) && l.lastSweep.CompareAndSwap(prev, relNow) {
		l.sweepAll(now)
	}
	return blocked, exists
}

func (l *authLimiter) sweepAll(now time.Time) {
	for i := range l.shards {
		sh := &l.shards[i]
		sh.mu.Lock()
		l.sweepShardLocked(sh, now)
		sh.mu.Unlock()
	}
}

// recordFailureKey notes that credential was rejected and reports whether key is now
// blocked because of it.
func (l *authLimiter) recordFailureKey(key netip.Addr, credential string, now time.Time) bool {
	id := maphash.String(l.seed, credential)
	s := &l.shards[authShardIndex(key)]
	s.mu.Lock()
	defer s.mu.Unlock()

	if e, exists := s.entries[key]; exists {
		if now.Before(e.blockedUntil) {
			return false
		}
		if now.Sub(e.windowStart) > authFailWindow {
			e.rejected, e.windowStart = nil, now
		}
		if slices.Contains(e.rejected, id) {
			return false
		}
		e.rejected = append(e.rejected, id)
		blocked := len(e.rejected) >= authMaxFailures
		if blocked {
			e.rejected, e.blockedUntil = nil, now.Add(authBlockPenalty)
		}
		s.entries[key] = e
		return blocked
	}

	if len(s.entries) >= authShardMaxEntries {
		if now.Sub(s.lastCleanup) >= authSweepMinInterval {
			l.sweepShardLocked(s, now)
		}
		if len(s.entries) >= authShardMaxEntries {
			// Still full: evict any entry that is not blocked, otherwise the one whose
			// block ends first.
			var (
				evictKey     netip.Addr
				hasEvict     bool
				earliestTime time.Time
			)
			for k, entry := range s.entries {
				if !now.Before(entry.blockedUntil) {
					evictKey = k
					break
				}
				if !hasEvict || entry.blockedUntil.Before(earliestTime) {
					evictKey, earliestTime, hasEvict = k, entry.blockedUntil, true
				}
			}
			delete(s.entries, evictKey)
			l.active.Add(-1)
		}
	}
	s.entries[key] = authAttempt{rejected: []uint64{id}, windowStart: now}
	l.active.Add(1)
	return false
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
	addrs          []netip.Addr
	negErr         error
	freshAt        time.Time
	expiresAt      time.Time
	preferred      netip.Addr // set by promote, valid until preferredUntil
	preferredUntil time.Time
}

type dnsCall struct {
	done  chan struct{}
	addrs []netip.Addr
	err   error
}

type dnsCache struct {
	lookupFn func(ctx context.Context, host string) ([]netip.Addr, error)
	mu       sync.Mutex
	entries  map[string]dnsEntry
	inflight map[string]*dnsCall

	v6Losses     atomic.Int32 // races lost by IPv6 since it last won one
	v6AvoidUntil atomic.Int64 // Unix nanoseconds
}

var (
	routeProbeUnix     atomic.Int64
	v4Routed, v6Routed atomic.Bool
)

// routedFamilies reports which address families this host has a route for. Dialing
// UDP sends no packets, it only checks the routing table. Concurrent callers may
// probe twice, which is harmless; letting only one of them probe would make the
// others read the results before they are set.
func routedFamilies() (v4, v6 bool) {
	now := time.Now().Unix()
	if prev := routeProbeUnix.Load(); prev == 0 || now-prev >= 60 {
		v4Routed.Store(hasRoute("udp4", "1.1.1.1:53"))
		v6Routed.Store(hasRoute("udp6", "[2606:4700:4700::1111]:53"))
		routeProbeUnix.Store(now)
	}
	return v4Routed.Load(), v6Routed.Load()
}

func hasRoute(network, addr string) bool {
	c, err := net.Dial(network, addr)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

type lookupIPFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

type dnsAnswer struct {
	addrs []netip.Addr
	err   error
}

// errPartialAnswer accompanies usable addresses when one family was still missing.
var errPartialAnswer = errors.New("incomplete DNS answer")

// hostResolver keeps a lost or unanswered DNS query from stalling a connection. It
// asks again after retryDelay, and it queries A and AAAA separately so that one
// missing answer does not hold up the other.
type hostResolver struct {
	primary    lookupIPFunc
	backup     lookupIPFunc // needs its own net.Resolver: one resolver merges identical lookups
	routes     func() (v4, v6 bool)
	retryDelay time.Duration
}

func newHostResolver() *hostResolver {
	return &hostResolver{
		primary:    net.DefaultResolver.LookupNetIP,
		backup:     new(net.Resolver).LookupNetIP,
		routes:     routedFamilies,
		retryDelay: dnsRetryDelay,
	}
}

// lookup skips AAAA on hosts without an IPv6 route.
func (h *hostResolver) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	v4, v6 := h.routes()
	if !v6 {
		return h.lookupFamily(ctx, "ip4", host)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	start := func(network string) <-chan dnsAnswer {
		ch := make(chan dnsAnswer, 1)
		go func() {
			addrs, err := h.lookupFamily(ctx, network, host)
			ch <- dnsAnswer{addrs, err}
		}()
		return ch
	}

	var (
		a, aaaa     dnsAnswer
		aCh, aaaaCh = start("ip4"), start("ip6")
		cutoff      <-chan time.Time
	)
	for aCh != nil || aaaaCh != nil {
		select {
		case a = <-aCh:
			aCh = nil
			if len(a.addrs) > 0 {
				// IPv4 alone is only good enough if this host can use it.
				wait := dnsFamilyWait
				if v4 {
					wait = dnsResolutionDelay
				}
				cutoff = time.After(wait)
			}
		case aaaa = <-aaaaCh:
			aaaaCh = nil
			if len(aaaa.addrs) > 0 {
				cutoff = time.After(dnsFamilyWait)
			}
		case <-cutoff:
			return append(aaaa.addrs, a.addrs...), errPartialAnswer
		}
	}
	if addrs := append(aaaa.addrs, a.addrs...); len(addrs) > 0 {
		return addrs, nil
	}
	// "Not found" is cached, so report it only if both families agree.
	if isDNSNotFound(a.err) && aaaa.err != nil {
		return nil, aaaa.err
	}
	return nil, a.err
}

func (h *hostResolver) lookupFamily(ctx context.Context, network, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	answers := make(chan dnsAnswer, 2)
	query := func(lookup lookupIPFunc) {
		go func() {
			addrs, err := lookup(ctx, network, host)
			answers <- dnsAnswer{addrs, err}
		}()
	}
	query(h.primary)
	retry := time.NewTimer(h.retryDelay)
	defer retry.Stop()
	for pending := 1; ; {
		select {
		case ans := <-answers:
			if pending--; pending == 0 || ans.err == nil || isDNSNotFound(ans.err) {
				return ans.addrs, ans.err
			}
		case <-retry.C:
			pending++
			query(h.backup)
		}
	}
}

func isDNSNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound && !dnsErr.IsTemporary && !dnsErr.IsTimeout
}

func newDNSCache(lookupFn func(ctx context.Context, host string) ([]netip.Addr, error)) *dnsCache {
	if lookupFn == nil {
		lookupFn = newHostResolver().lookup
	}
	return &dnsCache{
		lookupFn: lookupFn,
		entries:  make(map[string]dnsEntry),
		inflight: make(map[string]*dnsCall),
	}
}

// dnsKey merges only names that mean the same to DNS, which ignores the case of ASCII
// letters alone. strings.ToLower would also turn U+0130 and U+212A into "i" and "k", so
// that an invalid name could hide a real one. A trailing dot is kept: "db." is absolute,
// while "db" may resolve through a search domain.
func dnsKey(host string) string {
	key := []byte(host)
	for i, c := range key {
		if 'A' <= c && c <= 'Z' {
			key[i] = c + 'a' - 'A'
		}
	}
	return string(key)
}

// interleaveAddrs removes duplicates and alternates address families (RFC 8305).
func interleaveAddrs(raw []netip.Addr, preferV6 bool) []netip.Addr {
	var v6, v4 []netip.Addr
	for _, a := range raw {
		ip := a.Unmap()
		if !ip.IsValid() {
			continue
		}
		if ip.Is6() {
			if !slices.Contains(v6, ip) {
				v6 = append(v6, ip)
			}
		} else if !slices.Contains(v4, ip) {
			v4 = append(v4, ip)
		}
	}
	if len(v6) == 0 {
		return v4
	}
	if len(v4) == 0 {
		return v6
	}
	primary, secondary := v6, v4
	if !preferV6 {
		primary, secondary = v4, v6
	}
	out := make([]netip.Addr, 0, len(primary)+len(secondary))
	for i := 0; i < len(primary) || i < len(secondary); i++ {
		if i < len(primary) {
			out = append(out, primary[i])
		}
		if i < len(secondary) {
			out = append(out, secondary[i])
		}
	}
	return out
}

// preferAddr moves ip to the front, or only its address family if ip itself is gone.
func preferAddr(addrs []netip.Addr, ip netip.Addr) []netip.Addr {
	i := slices.Index(addrs, ip)
	if i < 0 {
		return interleaveAddrs(addrs, ip.Is6())
	}
	rest := slices.Delete(slices.Clone(addrs), i, i+1)
	return append([]netip.Addr{ip}, interleaveAddrs(rest, !ip.Is6())...)
}

// lookup also reports whether the answer came from the cache. Stale entries are
// returned immediately and refreshed in the background.
func (c *dnsCache) lookup(ctx context.Context, host string, timeout time.Duration) ([]netip.Addr, bool, error) {
	key, now := dnsKey(host), time.Now()
	c.mu.Lock()
	if e, ok := c.entries[key]; ok && now.Before(e.expiresAt) {
		if e.negErr == nil && !now.Before(e.freshAt) {
			c.startOrJoinLocked(host, key, timeout)
		}
		c.mu.Unlock()
		return e.addrs, true, e.negErr
	}
	call := c.startOrJoinLocked(host, key, timeout)
	c.mu.Unlock()
	addrs, err := waitDNSCall(ctx, call)
	return addrs, false, err
}

func (c *dnsCache) refresh(ctx context.Context, host string, timeout time.Duration) ([]netip.Addr, error) {
	key := dnsKey(host)
	c.mu.Lock()
	call := c.startOrJoinLocked(host, key, timeout)
	c.mu.Unlock()
	return waitDNSCall(ctx, call)
}

func waitDNSCall(ctx context.Context, call *dnsCall) ([]netip.Addr, error) {
	select {
	case <-call.done:
		return call.addrs, call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *dnsCache) startOrJoinLocked(host, key string, timeout time.Duration) *dnsCall {
	call, active := c.inflight[key]
	if !active {
		call = &dnsCall{done: make(chan struct{})}
		c.inflight[key] = call
		go c.resolve(host, key, timeout, call)
	}
	return call
}

func (c *dnsCache) resolve(host, key string, timeout time.Duration, call *dnsCall) {
	// Not tied to a caller's context: several callers may be waiting on this lookup.
	lookupCtx, cancel := context.WithTimeout(context.Background(), timeout)
	rawAddrs, err := c.lookupFn(lookupCtx, host)
	cancel()

	freshTTL := dnsCacheTTL
	if errors.Is(err, errPartialAnswer) {
		// Good enough to connect; look for the missing records again soon.
		freshTTL, err = dnsPartialTTL, nil
	}
	var addrs []netip.Addr
	if err == nil {
		addrs = interleaveAddrs(rawAddrs, !c.avoidV6())
		if len(addrs) == 0 {
			err = &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
	}

	c.mu.Lock()
	delete(c.inflight, key)
	fin := time.Now()
	if err == nil {
		c.evictIfFullLocked(key, fin)
		e := dnsEntry{
			freshAt:   fin.Add(freshTTL),
			expiresAt: fin.Add(dnsCacheTTL + dnsCacheStaleTTL),
		}
		if old := c.entries[key]; fin.Before(old.preferredUntil) {
			e.preferred, e.preferredUntil = old.preferred, old.preferredUntil
			addrs = preferAddr(addrs, old.preferred)
		}
		e.addrs = addrs
		c.entries[key] = e
	} else if isDNSNotFound(err) {
		c.evictIfFullLocked(key, fin)
		negUntil := fin.Add(dnsNegCacheTTL)
		c.entries[key] = dnsEntry{
			negErr:    err,
			freshAt:   negUntil,
			expiresAt: negUntil,
		}
	}
	c.mu.Unlock()

	call.addrs, call.err = addrs, err
	close(call.done)
}

// evictIfFullLocked makes room before key is inserted; refreshing a key that is
// already cached does not grow the map, so it never evicts anything.
func (c *dnsCache) evictIfFullLocked(key string, now time.Time) {
	if _, exists := c.entries[key]; exists || len(c.entries) < dnsCacheMaxEntries {
		return
	}
	for k, v := range c.entries {
		if !now.Before(v.expiresAt) {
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

// promote moves the address that just worked to the front, so later dials do not
// wait for an unreachable one first. Refreshes keep that order for a while.
func (c *dnsCache) promote(host string, preferred netip.Addr) {
	preferred = preferred.Unmap()
	key := dnsKey(host)
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok || len(e.addrs) <= 1 || e.addrs[0] == preferred || !slices.Contains(e.addrs, preferred) {
		return
	}
	e.addrs = preferAddr(e.addrs, preferred)
	e.preferred, e.preferredUntil = preferred, time.Now().Add(addrPreferenceTTL)
	c.entries[key] = e
}

// recordRace notes whether IPv6 works on this server at all. If it has a route that
// leads nowhere, every dial to a new name would wait happyEyeballsDelay for nothing.
func (c *dnsCache) recordRace(first, winner netip.Addr) {
	switch {
	case winner.Is6():
		if c.v6Losses.Load() != 0 {
			c.v6Losses.Store(0)
			c.v6AvoidUntil.Store(0)
		}
	case first.Is6():
		if c.v6Losses.Add(1) >= v6LossLimit {
			c.v6AvoidUntil.Store(time.Now().Add(addrPreferenceTTL).UnixNano())
		}
	}
}

// avoidV6 reports whether IPv4 should be tried first for now; IPv6 stays the fallback.
func (c *dnsCache) avoidV6() bool { return time.Now().UnixNano() < c.v6AvoidUntil.Load() }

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
		fmt.Printf("represents3 %s (commit=%s, built=%s, go=%s)\n", version, commit, buildTime, runtime.Version())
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
	logger, err := newLogger(cfg.LogLevel, cfg.LogFormat, cfg.LogSource, os.Stdout)
	if err != nil {
		log.Fatalf("logger config error: %v", err)
	}
	slog.SetDefault(logger)

	if err := ensureWritableDir(cfg.certCachePath()); err != nil {
		fatal("certificate cache directory check failed", "error", err)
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

	manager := newCertManager(cfg)
	if cfg.AcmeStaging {
		slog.Info("ACME staging enabled", "cert_cache", cfg.certCachePath())
	}

	httpErrLog := newHTTPErrorLog(logger.Handler())
	ps := newProxyServer(cfg, httpErrLog)
	ps.resolveDomainSelfIPs(2 * time.Second)

	tlsCfg := manager.TLSConfig()
	tlsCfg.MinVersion = tls.VersionTLS12
	httpsSrv := &http.Server{
		Handler:           http.HandlerFunc(ps.handle),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       10 * time.Minute, // connections without any open request or tunnel
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          httpErrLog,
		TLSConfig:         tlsCfg,
		HTTP2:             newHTTP2Config(),
	}

	listenCfg := net.ListenConfig{KeepAliveConfig: tcpKeepAlive}
	listen := func(addr string) net.Listener {
		ln, err := listenCfg.Listen(context.Background(), "tcp", addr)
		if err != nil {
			fatal("listen failed", "addr", addr, "error", err)
		}
		return ln
	}

	var (
		httpSrv *http.Server
		httpLn  net.Listener
	)
	if !strings.EqualFold(cfg.ListenHTTP, "off") {
		httpSrv = &http.Server{
			Handler:           manager.HTTPHandler(http.NotFoundHandler()),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    16 * 1024,
			ErrorLog:          httpErrLog,
		}
		httpLn = listen(cfg.ListenHTTP)
	}
	httpsLn := listen(cfg.ListenHTTPS)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 2)
	if httpSrv != nil {
		go func() {
			slog.Info("ACME HTTP challenge listening", "addr", cfg.ListenHTTP)
			if err := httpSrv.Serve(httpLn); !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("http server: %w", err)
			}
		}()
	}
	go func() {
		slog.Info("HTTPS forward proxy listening",
			"version", version, "commit", commit, "addr", cfg.ListenHTTPS,
			"domains", cfg.Domains, "http2", true, "max_tunnels", cfg.MaxConcurrentTunnels,
		)
		if err := httpsSrv.ServeTLS(httpsLn, "", ""); !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("https server: %w", err)
		}
	}()

	exitCode := 0
	select {
	case err := <-errCh:
		slog.Error("server fatal error", "error", err)
		exitCode = 1
	case <-ctx.Done():
		stop() // restore default signal handling: a second signal exits immediately
		slog.Info("received shutdown signal")
	}

	var stopWG sync.WaitGroup
	if httpSrv != nil {
		stopWG.Go(func() {
			httpCtx, httpCancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer httpCancel()
			if err := httpSrv.Shutdown(httpCtx); err != nil {
				slog.Warn("HTTP server shutdown error", "error", err)
				_ = httpSrv.Close()
			}
		})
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

// certCachePath keeps staging certificates apart: in a shared cache they would
// still be served, untrusted, after ACME_STAGING is turned off.
func (c *config) certCachePath() string {
	if c.AcmeStaging {
		return filepath.Join(c.CertCacheDir, "staging")
	}
	return c.CertCacheDir
}

func newCertManager(cfg config) *autocert.Manager {
	m := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Cache:      autocert.DirCache(cfg.certCachePath()),
		HostPolicy: autocert.HostWhitelist(cfg.Domains...),
		Email:      cfg.AcmeEmail,
	}
	if cfg.AcmeStaging {
		m.Client = &acme.Client{DirectoryURL: letsEncryptStagingDirectory}
	}
	return m
}

func fatal(msg string, args ...any) {
	slog.Error(msg, args...)
	os.Exit(1)
}

// newHTTPErrorLog routes net/http's internal error log through slog.
func newHTTPErrorLog(h slog.Handler) *log.Logger {
	return log.New(httpErrorLogWriter{h}, "", 0)
}

type httpErrorLogWriter struct{ h slog.Handler }

func (w httpErrorLogWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSuffix(string(p), "\n")
	level := httpErrorLogLevel(msg)
	if ctx := context.Background(); w.h.Enabled(ctx, level) {
		_ = w.h.Handle(ctx, slog.NewRecord(time.Now(), level, msg, 0))
	}
	return len(p), nil
}

// handshakeNoisePrefixes are TLS handshake failures caused by scanners and broken
// clients. They are routine on a public listener and logged at debug; anything
// else, notably a failed certificate issuance, stays at warn.
var handshakeNoisePrefixes = []string{
	"EOF",
	"unexpected EOF",
	"tls: ",
	"remote error: ",
	"local error: ",
	"read tcp ",
	"write tcp ",
	"client sent an HTTP request",
	"acme/autocert: missing server name",
	"acme/autocert: server name ",
	"acme/autocert: host ",
	"acme/autocert: no token cert ",
}

func httpErrorLogLevel(msg string) slog.Level {
	if rest, ok := strings.CutPrefix(msg, "http: TLS handshake error from "); ok {
		_, cause, _ := strings.Cut(rest, ": ")
		if slices.ContainsFunc(handshakeNoisePrefixes, func(p string) bool { return strings.HasPrefix(cause, p) }) {
			return slog.LevelDebug
		}
	}
	return slog.LevelWarn
}

func newHTTP2Config() *http.HTTP2Config {
	return &http.HTTP2Config{
		MaxConcurrentStreams:          h2MaxConcurrentStreams,
		MaxReadFrameSize:              h2MaxReadFrameSize,
		MaxReceiveBufferPerConnection: h2ConnRecvWindow,
		MaxReceiveBufferPerStream:     h2StreamRecvWindow,
		SendPingTimeout:               30 * time.Second,
		PingTimeout:                   15 * time.Second,
		WriteByteTimeout:              30 * time.Second,
	}
}

func collectSelfIPs() []netip.Addr {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range addrs {
		switch v := a.(type) {
		case *net.IPNet:
			out = appendSelfIP(out, v.IP)
		case *net.IPAddr:
			out = appendSelfIP(out, v.IP)
		}
	}
	return out
}

func appendSelfIP(dst []netip.Addr, raw net.IP) []netip.Addr {
	ip, _ := netip.AddrFromSlice(raw)
	if ip = ip.Unmap(); ip.IsValid() && !ip.IsLoopback() && !ip.IsUnspecified() && !slices.Contains(dst, ip) {
		dst = append(dst, ip)
	}
	return dst
}

// resolveDomainSelfIPs adds the public addresses PROXY_DOMAINS resolve to, so the
// proxy also recognizes itself behind NAT, where no interface has that address. It
// must run before the server starts serving: selfIPs is read without locking.
func (p *proxyServer) resolveDomainSelfIPs(timeout time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	for _, host := range p.selfHosts {
		ips, _ := net.DefaultResolver.LookupIP(ctx, "ip", host)
		for _, ip := range ips {
			p.selfIPs = appendSelfIP(p.selfIPs, ip)
		}
	}
}

func newProxyServer(cfg config, httpErrLog *log.Logger) *proxyServer {
	selfHosts, _ := normalizeDomainSlice(cfg.Domains)

	forceCtx, forceCancel := context.WithCancel(context.Background())
	ps := &proxyServer{
		dialer: &net.Dialer{
			Timeout:         cfg.UpstreamDialTimeout,
			KeepAliveConfig: tcpKeepAlive,
		},
		dns:             newDNSCache(nil),
		dialTimeout:     cfg.UpstreamDialTimeout,
		allowPrivateIPs: cfg.AllowPrivateIPs,
		selfHosts:       selfHosts,
		selfIPs:         collectSelfIPs(),
		idleTimeout:     cfg.TunnelIdleTimeout,
		drainTimeout:    halfCloseDrainTimeout,
		halfCloseIdle:   halfCloseIdleTimeout,
		tunnelSem:       make(chan struct{}, cfg.MaxConcurrentTunnels),
		forceCtx:        forceCtx,
		forceCancel:     forceCancel,
	}
	if !cfg.AllowPrivateIPs {
		// Final SSRF gate on the resolved socket address, whatever path picked it.
		ps.dialer.Control = ps.dialControl
	}

	tr := &http.Transport{
		DialContext:           ps.dialUpstream,
		DisableCompression:    true, // relay Accept-Encoding and the encoded body untouched
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   64,
		MaxConnsPerHost:       256,
		IdleConnTimeout:       120 * time.Second,
		ResponseHeaderTimeout: 45 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ReadBufferSize:        transportBufSize,
		WriteBufferSize:       transportBufSize,
	}
	ps.transport = tr

	ps.httpProxy = &httputil.ReverseProxy{
		Transport:  tr,
		BufferPool: reverseProxyBufPool{},
		ErrorLog:   httpErrLog,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = pr.In.Host
			// ReverseProxy drops unparsable query params (e.g. ';') before Rewrite;
			// a forward proxy must pass the query through untouched.
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			pr.Out.Host = pr.In.Host
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			state := reqState(r)
			// After the 101 handover there is no ResponseWriter left to answer on.
			if state != nil && state.upgradeConn != nil && state.upgradeConn.isHijacked() {
				return
			}
			if errors.Is(err, context.Canceled) {
				if ps.closing.Load() || ps.forceCtx.Err() != nil {
					http.Error(w, "proxy is shutting down", http.StatusServiceUnavailable)
					return
				}
				// The client is gone. Any other cancellation comes from the idle
				// watchdog and is answered with a 502.
				if state == nil || state.clientCtx.Err() != nil {
					return
				}
			}
			slog.Warn("HTTP upstream error",
				"proto", r.Proto, "client", r.RemoteAddr,
				"method", r.Method, "target", r.URL.Host, "error", err,
			)
			http.Error(w, "upstream request failed", http.StatusBadGateway)
		},
		ModifyResponse: func(resp *http.Response) error {
			r := resp.Request
			state := reqState(r)
			if resp.StatusCode == http.StatusSwitchingProtocols {
				if state == nil || !state.isUpgrade || !isUpgradeRequest(resp.Header) ||
					!strings.EqualFold(r.Header.Get("Upgrade"), resp.Header.Get("Upgrade")) {
					return errors.New("unexpected 101 switching protocols from upstream")
				}
				// Aborted while the 101 was in flight: answer with an error instead of
				// handing over a connection that is about to be closed.
				if r.Context().Err() != nil {
					return context.Canceled
				}
				// From here on idleRWC tracks activity. If the first watchdog has already
				// fired, its abort would hit the new tunnel.
				if ps.idleTimeout > 0 && !state.stopIdle() {
					return context.Canceled
				}
				if rwc, ok := resp.Body.(io.ReadWriteCloser); ok {
					resp.Body = newIdleRWC(rwc, ps.idleTimeout, ps.halfCloseIdle, state.abort)
				}
				body := resp.Body
				// ReverseProxy does not close the upstream connection when it bails out
				// before the handover.
				context.AfterFunc(r.Context(), func() { _ = body.Close() })
			} else if state != nil {
				if err := state.markStreaming(); err != nil {
					return err
				}
				if state.act != nil {
					state.act.dn.recordRead()
				}
			}
			if slog.Default().Enabled(r.Context(), slog.LevelInfo) {
				slog.LogAttrs(r.Context(), slog.LevelInfo, "HTTP request proxied",
					slog.String("proto", r.Proto),
					slog.String("client", r.RemoteAddr),
					slog.String("method", r.Method),
					slog.String("target", r.URL.Host),
					slog.Int("status", resp.StatusCode),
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

type blockedIPError struct {
	ip netip.Addr
}

func (e blockedIPError) Error() string {
	return "blocked private/reserved target ip: " + e.ip.String()
}

// isBlockedIP does not cover our own public addresses: users may reach other
// services on this server, such as SSH, through the proxy.
func (p *proxyServer) isBlockedIP(ip netip.Addr) bool {
	return !p.allowPrivateIPs && isBlockedTargetIP(ip)
}

func (p *proxyServer) dialControl(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if ip := ap.Addr().Unmap(); p.isBlockedIP(ip) {
		return blockedIPError{ip: ip}
	}
	return nil
}

// dialUpstream resolves and dials address. When the addresses came from the cache
// and turn out to be slow or dead, it refreshes DNS and retries once if there is a
// new address.
func (p *proxyServer) dialUpstream(parentCtx context.Context, network, address string) (net.Conn, error) {
	timeout := p.dialTimeout
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return p.dialer.DialContext(ctx, network, address)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if p.isBlockedIP(ip) {
			return nil, blockedIPError{ip: ip.Unmap()}
		}
		return p.dialer.DialContext(ctx, network, address)
	}

	addrs, fromCache, err := p.dns.lookup(ctx, host, timeout)
	if err != nil {
		return nil, err
	}

	// Ignores the order: resolvers rotate answers and promote reorders the cache.
	hasNewAddr := func(fresh []netip.Addr) bool {
		return slices.ContainsFunc(fresh, func(a netip.Addr) bool { return !slices.Contains(addrs, a) })
	}

	attemptCtx := ctx
	var (
		attemptCancel context.CancelFunc
		probeTimer    *time.Timer
		probeMu       sync.Mutex
		probed        bool
		probedAddrs   []netip.Addr
		probedErr     error
	)
	if fromCache {
		if dl, ok := ctx.Deadline(); ok {
			if half := time.Until(dl) / 2; half >= 100*time.Millisecond {
				attemptCtx, attemptCancel = context.WithCancel(ctx)
				defer attemptCancel()
				// Half the timeout is used up: check for new addresses while still dialing.
				probeTimer = time.AfterFunc(half, func() {
					fresh, rerr := p.dns.refresh(ctx, host, timeout)
					probeMu.Lock()
					probed, probedAddrs, probedErr = true, fresh, rerr
					changed := rerr == nil && hasNewAddr(fresh)
					probeMu.Unlock()
					if changed {
						attemptCancel()
					}
				})
			}
		}
	}

	conn, usedIP, err := p.dialAddrs(attemptCtx, network, port, addrs)
	if probeTimer != nil {
		probeTimer.Stop()
	}
	if err == nil {
		if usedIP != addrs[0] {
			p.dns.promote(host, usedIP)
		}
		return conn, nil
	}
	if !fromCache || parentCtx.Err() != nil || ctx.Err() != nil {
		return nil, err
	}
	var blockedErr blockedIPError
	if errors.As(err, &blockedErr) {
		return nil, err
	}

	probeMu.Lock()
	wasProbed, freshAddrs, lookupErr := probed, probedAddrs, probedErr
	probeMu.Unlock()
	if !wasProbed {
		freshAddrs, lookupErr = p.dns.refresh(ctx, host, timeout)
	}
	if lookupErr != nil || !hasNewAddr(freshAddrs) {
		return nil, err
	}
	// Known addresses are dialed again too, the refresh may have cut their attempt short.
	conn, usedIP, err = p.dialAddrs(ctx, network, port, freshAddrs)
	if err == nil && usedIP != freshAddrs[0] {
		p.dns.promote(host, usedIP)
	}
	return conn, err
}

// dialAddrs races the allowed addresses (Happy Eyeballs, RFC 8305) and returns the
// first connection.
func (p *proxyServer) dialAddrs(ctx context.Context, network, port string, addrs []netip.Addr) (net.Conn, netip.Addr, error) {
	var firstBlocked error
	usable := make([]netip.Addr, 0, len(addrs))
	for _, ip := range addrs {
		ip = ip.Unmap()
		if p.isBlockedIP(ip) {
			if firstBlocked == nil {
				firstBlocked = blockedIPError{ip: ip}
			}
			continue
		}
		usable = append(usable, ip)
	}
	if len(usable) == 0 {
		if firstBlocked != nil {
			return nil, netip.Addr{}, firstBlocked
		}
		return nil, netip.Addr{}, errors.New("no usable upstream addresses")
	}
	if len(usable) == 1 {
		ip := usable[0]
		conn, err := p.dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			p.dns.recordRace(ip, ip)
		}
		return conn, ip, err
	}

	type dialRes struct {
		conn net.Conn
		ip   netip.Addr
		err  error
	}

	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Set by the winning dial, or on cancellation so that no dial can win any more.
	var claimed atomic.Bool
	resCh := make(chan dialRes, len(usable))
	startDial := func(ip netip.Addr) {
		go func() {
			c, err := p.dialer.DialContext(raceCtx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				if !claimed.CompareAndSwap(false, true) {
					_ = c.Close()
					return
				}
				cancel()
			}
			resCh <- dialRes{conn: c, ip: ip, err: err}
		}()
	}

	nextIdx, inflight := 0, 0
	timer := time.NewTimer(happyEyeballsDelay)
	defer timer.Stop()
	var timerC <-chan time.Time

	advance := func() {
		if nextIdx < len(usable) && ctx.Err() == nil {
			startDial(usable[nextIdx])
			nextIdx++
			inflight++
		}
		if nextIdx < len(usable) && ctx.Err() == nil {
			timer.Reset(happyEyeballsDelay)
			timerC = timer.C
		} else {
			timerC = nil
		}
	}
	advance()

	var firstErr error
	for inflight > 0 || nextIdx < len(usable) {
		select {
		case res := <-resCh:
			inflight--
			if res.err == nil {
				p.dns.recordRace(usable[0], res.ip)
				return res.conn, res.ip, nil
			}
			if firstErr == nil {
				firstErr = res.err
			}
			if nextIdx < len(usable) {
				advance()
			}
		case <-timerC:
			advance()
		case <-ctx.Done():
			if !claimed.CompareAndSwap(false, true) {
				// A dial won at the same moment; close its connection.
				for {
					if res := <-resCh; res.err == nil {
						_ = res.conn.Close()
						break
					}
				}
			}
			if firstErr == nil {
				firstErr = ctx.Err()
			}
			return nil, netip.Addr{}, firstErr
		}
	}
	return nil, netip.Addr{}, firstErr
}

// handle answers anything that is not a proxy request with a plain 404, so that the
// server looks like an ordinary website to probes.
func (p *proxyServer) handle(w http.ResponseWriter, r *http.Request) {
	rawAuth := strings.TrimSpace(r.Header.Get("Proxy-Authorization"))
	if !p.isProxyRequest(r, rawAuth != "") {
		http.NotFound(w, r)
		return
	}
	if p.authEnabled && !p.checkAuth(w, r, rawAuth) {
		return
	}
	if p.closing.Load() {
		http.Error(w, "proxy is shutting down", http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

func logAuthDebug(r *http.Request, msg string) {
	slog.LogAttrs(r.Context(), slog.LevelDebug, msg,
		slog.String("client", r.RemoteAddr),
		slog.String("proto", r.Proto),
		slog.String("method", r.Method),
		slog.String("host", r.Host),
	)
}

func (p *proxyServer) checkAuth(w http.ResponseWriter, r *http.Request, raw string) bool {
	if raw == "" {
		logAuthDebug(r, "proxy auth required")
		requireProxyAuth(w)
		return false
	}

	var (
		key     netip.Addr
		keyOK   bool
		tracked bool
	)
	if p.authGuard.hasEntries() {
		if key, keyOK = parseAuthKey(r.RemoteAddr); keyOK {
			var blocked bool
			if blocked, tracked = p.authGuard.check(key, time.Now()); blocked {
				http.Error(w, "too many failed authentication attempts", http.StatusTooManyRequests)
				return false
			}
		}
	}

	if !p.authorized(raw) {
		if !keyOK {
			key, keyOK = parseAuthKey(r.RemoteAddr)
		}
		if keyOK && p.authGuard.recordFailureKey(key, raw, time.Now()) {
			slog.LogAttrs(r.Context(), slog.LevelWarn, "client IP temporarily blocked after repeated auth failures",
				slog.String("client", r.RemoteAddr),
				slog.Duration("penalty", authBlockPenalty),
			)
		} else {
			logAuthDebug(r, "proxy auth failed")
		}
		// Bad targets get the same 404 as without credentials.
		if !p.validProxyTarget(r, false) {
			http.NotFound(w, r)
			return false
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

func (p *proxyServer) isProxyRequest(r *http.Request, hasAuthHdr bool) bool {
	// HTTP/2 has no absolute-form requests, there the authority names the target.
	if r.Method != http.MethodConnect && !r.URL.IsAbs() && (r.ProtoMajor < 2 || stripHost(r.Host) == "") {
		return false
	}
	if hasAuthHdr {
		return true
	}
	// Without credentials, only well-formed external targets count as proxy requests;
	// this server, internal targets and malformed probes see a 404.
	return p.validProxyTarget(r, true)
}

func (p *proxyServer) validProxyTarget(r *http.Request, checkSSRF bool) bool {
	var (
		target string
		err    error
	)
	switch {
	case r.Method == http.MethodConnect:
		target, err = normalizeConnectTarget(r.Host)
	case r.ProtoMajor >= 2 && isUpgradeRequest(r.Header):
		return false
	default:
		_, target, err = parseHTTPProxyTarget(r)
	}
	// r.Host as well: an HTTP/2 visit to https://this-server/ has no port, which
	// makes target port 80.
	if err != nil || p.isSelfTarget(r, target) || p.isSelfTarget(r, r.Host) {
		return false
	}
	if !checkSSRF || p.allowPrivateIPs {
		return true
	}
	host, _, _ := net.SplitHostPort(target)
	if ip, err := netip.ParseAddr(host); err == nil {
		return !p.isBlockedIP(ip)
	}
	host = strings.ToLower(strings.TrimRight(host, "."))
	return strings.Contains(host, ".") && host != "localhost" && !strings.HasSuffix(host, ".localhost")
}

// parseHTTPProxyTarget extracts the upstream of a plain-HTTP proxy request; the
// error text is safe to return to the client with 400 Bad Request.
func parseHTTPProxyTarget(r *http.Request) (httpHost, target string, err error) {
	raw := r.Host
	if r.URL.IsAbs() {
		if !strings.EqualFold(r.URL.Scheme, "http") {
			return "", "", errors.New("unsupported target scheme")
		}
		if r.URL.User != nil {
			return "", "", errors.New("bad proxy request")
		}
		raw = r.URL.Host
	}
	if httpHost, target, err = canonicalHTTPHost(raw); err != nil {
		return "", "", errors.New("invalid target host")
	}
	return httpHost, target, nil
}

func (p *proxyServer) authorized(raw string) bool {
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
	target, err := normalizeConnectTarget(r.Host)
	if err != nil {
		http.Error(w, "invalid target host", http.StatusBadRequest)
		return
	}
	if p.isLoopTarget(r, target) {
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
	rc := http.NewResponseController(w)
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil {
		return
	}

	var (
		abortMu sync.Mutex
		retired bool
	)
	// The past deadline unblocks a pending write. Once the handler has returned
	// (retired), the ResponseWriter must not be touched any more.
	abort := func() {
		abortMu.Lock()
		if !retired {
			_ = rc.SetWriteDeadline(time.Unix(1, 0))
			_ = r.Body.Close()
		}
		abortMu.Unlock()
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

	_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
	if err := rw.Flush(); err != nil {
		slog.Warn("CONNECT flush 200 failed", "client", r.RemoteAddr, "target", target, "error", err)
		return
	}

	var clientReader io.Reader = clientConn
	// The server may already have buffered data the client sent right after CONNECT.
	if buffered := rw.Reader.Buffered(); buffered > 0 {
		pre := make([]byte, buffered)
		n, _ := io.ReadFull(rw.Reader, pre)
		if n > 0 {
			clientReader = io.MultiReader(bytes.NewReader(pre[:n]), clientConn)
		}
	}

	upload := &drainReader{Reader: clientReader, conn: clientConn, timeout: p.drainTimeout}
	p.pipeTunnel(r, dst, target, start, upload, clientConn,
		func() { _ = clientConn.Close(); _ = dst.Close() },
		func() {
			// Half-close, then let the client finish its upload.
			closeWrite(clientConn)
			upload.startDrain()
		},
	)
}

// drainReader reads a client's upload. Once draining, the client may keep sending
// for as long as it likes but must not pause for longer than timeout.
type drainReader struct {
	io.Reader
	conn     net.Conn
	timeout  time.Duration
	draining atomic.Bool
}

// startDrain also puts the deadline on a Read that is already blocked.
func (d *drainReader) startDrain() {
	d.draining.Store(true)
	d.extend()
}

func (d *drainReader) extend() { _ = d.conn.SetReadDeadline(time.Now().Add(d.timeout)) }

func (d *drainReader) Read(p []byte) (int, error) {
	if d.draining.Load() {
		d.extend()
	}
	return d.Reader.Read(p)
}

// pipeTunnel copies both directions until they are done. abort tears down both
// sides at once; onDownlinkEOF is called when the upstream finishes first.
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

	act := &tunnelActivity{}
	if p.idleTimeout > 0 {
		defer act.startWatchdog(p.idleTimeout, abort)()
	}

	var (
		txBytes       int64
		stopHalfClose func() bool // written before upDone is closed
	)
	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		n, err := copyStream(dst, clientReader, &act.up)
		txBytes = n
		if err == nil {
			closeWrite(dst)
			// A client that is gone can look like one that only finished sending: over
			// HTTP/1.1 there is no difference, and over HTTP/2 it may end its stream
			// without resetting it.
			stopHalfClose = act.startWatchdog(p.halfCloseIdle, abort)
		} else {
			_ = dst.Close()
		}
	}()

	rxBytes, err := copyStream(clientWriter, dst, &act.dn)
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
	if stopHalfClose != nil {
		stopHalfClose()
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
	httpHost, normalizedTarget, err := parseHTTPProxyTarget(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if p.isLoopTarget(r, normalizedTarget) {
		http.Error(w, "proxy loop detected", http.StatusBadRequest)
		return
	}
	isUpgrade := isUpgradeRequest(r.Header)
	if isUpgrade && r.ProtoMajor != 1 {
		http.Error(w, "HTTP/1.1 upgrade not supported over HTTP/2", http.StatusBadRequest)
		return
	}

	release, ok := p.acquireTunnel(w, r, normalizedTarget)
	if !ok {
		return
	}
	defer release()

	r.Host = httpHost
	clientCtx := r.Context()

	ctx, cancel := context.WithCancel(clientCtx)
	rc := http.NewResponseController(w)
	var uw *upgradeCaptureWriter
	if isUpgrade {
		uw = &upgradeCaptureWriter{ResponseWriter: w, drainTimeout: p.drainTimeout}
		w = uw
	}
	var (
		abortMu   sync.Mutex
		aborted   bool
		streaming bool
		retired   bool
	)
	abort := func() {
		cancel()
		abortMu.Lock()
		aborted = true
		if streaming && !retired {
			_ = rc.SetWriteDeadline(time.Unix(1, 0))
		}
		abortMu.Unlock()
		if uw != nil {
			uw.closeConn()
		}
	}
	// Until the response has started, the ErrorHandler must still be able to write a
	// 502 or 503, so abort only expires the write deadline afterwards.
	markStreaming := func() error {
		abortMu.Lock()
		defer abortMu.Unlock()
		if aborted {
			return context.Canceled
		}
		streaming = true
		return nil
	}
	stopForce := context.AfterFunc(p.forceCtx, abort)
	defer func() {
		stopForce()
		abortMu.Lock()
		retired = true
		abortMu.Unlock()
		cancel()
	}()

	state := &httpReqState{
		clientCtx:     clientCtx,
		isUpgrade:     isUpgrade,
		upgradeConn:   uw,
		abort:         abort,
		markStreaming: markStreaming,
	}
	if p.idleTimeout > 0 {
		act := &tunnelActivity{}
		state.act = act
		state.stopIdle = act.startWatchdog(p.idleTimeout, abort)
		defer state.stopIdle()
		if r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0 {
			r.Body = &touchReadCloser{ReadCloser: r.Body, slot: &act.up}
		}
		w = &activityResponseWriter{ResponseWriter: w, slot: &act.dn}
	}

	r = r.WithContext(context.WithValue(ctx, httpReqStateCtxKey{}, state))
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

type httpReqStateCtxKey struct{}

func reqState(r *http.Request) *httpReqState {
	state, _ := r.Context().Value(httpReqStateCtxKey{}).(*httpReqState)
	return state
}

type httpReqState struct {
	clientCtx     context.Context
	isUpgrade     bool
	upgradeConn   *upgradeCaptureWriter
	act           *tunnelActivity
	stopIdle      func() bool
	abort         func()
	markStreaming func() error
}

type touchReadCloser struct {
	io.ReadCloser
	slot *activitySlot
}

func (t *touchReadCloser) Read(p []byte) (int, error) {
	n, err := t.ReadCloser.Read(p)
	if n > 0 {
		t.slot.recordRead()
	}
	return n, err
}

type activityResponseWriter struct {
	http.ResponseWriter
	slot *activitySlot
}

func (w *activityResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *activityResponseWriter) Write(p []byte) (int, error) {
	return w.slot.writeTo(w.ResponseWriter, p)
}

// upgradeCaptureWriter hands out the hijacked client connection as an upgradeConn and
// remembers it so that abort can close it.
type upgradeCaptureWriter struct {
	http.ResponseWriter
	drainTimeout time.Duration
	conn         atomic.Pointer[upgradeConn]
}

func (u *upgradeCaptureWriter) Unwrap() http.ResponseWriter { return u.ResponseWriter }
func (u *upgradeCaptureWriter) isHijacked() bool            { return u.conn.Load() != nil }

func (u *upgradeCaptureWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(u.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	c := &upgradeConn{Conn: conn, upload: drainReader{Reader: conn, conn: conn, timeout: u.drainTimeout}}
	u.conn.Store(c)
	return c, brw, nil
}

func (u *upgradeCaptureWriter) closeConn() {
	if c := u.conn.Load(); c != nil {
		_ = c.Close()
	}
}

// upgradeConn is the client side of an upgraded (101) connection.
type upgradeConn struct {
	net.Conn
	upload drainReader
}

func (c *upgradeConn) Read(p []byte) (int, error) { return c.upload.Read(p) }

// CloseWrite is called once the upstream has finished sending. As in handleConnectH1,
// the client may then finish its upload, but one that stays silent is cut off.
func (c *upgradeConn) CloseWrite() error {
	closeWrite(c.Conn)
	c.upload.startDrain()
	return nil
}

// idleRWC applies the idle timeouts to an upgraded (101) upstream connection.
type idleRWC struct {
	rwc           io.ReadWriteCloser
	act           tunnelActivity
	halfCloseIdle time.Duration
	abort         func()

	mu     sync.Mutex
	closed bool
	stops  []func() bool // running watchdogs
}

// newIdleRWC tracks no general idle timeout if idleTimeout is 0.
func newIdleRWC(rwc io.ReadWriteCloser, idleTimeout, halfCloseIdle time.Duration, extraAbort func()) *idleRWC {
	c := &idleRWC{rwc: rwc, halfCloseIdle: halfCloseIdle}
	c.abort = func() {
		_ = rwc.Close()
		extraAbort()
	}
	if idleTimeout > 0 {
		c.watch(idleTimeout)
	}
	return c
}

func (c *idleRWC) watch(timeout time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.stops = append(c.stops, c.act.startWatchdog(timeout, c.abort))
	}
}

func (c *idleRWC) Read(p []byte) (int, error) {
	n, err := c.rwc.Read(p)
	if n > 0 {
		c.act.dn.recordRead()
	}
	return n, err
}

func (c *idleRWC) Write(p []byte) (int, error) { return c.act.up.writeTo(c.rwc, p) }

// CloseWrite is called once the client has finished sending, or is gone.
func (c *idleRWC) CloseWrite() error {
	closeWrite(c.rwc)
	c.watch(c.halfCloseIdle)
	return nil
}

func (c *idleRWC) Close() error {
	c.mu.Lock()
	c.closed = true
	for _, stop := range c.stops {
		stop()
	}
	c.stops = nil
	c.mu.Unlock()
	return c.rwc.Close()
}

// h2FlushWriter flushes after every write that the HTTP/2 handler buffer would
// otherwise hold back; larger writes bypass that buffer and go out directly.
type h2FlushWriter struct {
	w  http.ResponseWriter
	rc *http.ResponseController
}

func (fw h2FlushWriter) Write(p []byte) (int, error) {
	n, err := fw.w.Write(p)
	if err != nil || n > h2HandlerBufSize {
		return n, err
	}
	return n, fw.rc.Flush()
}

// activitySlot tracks I/O progress in one direction without reading the clock:
// bit 0 is set while a write is in flight, the remaining bits count completed I/O.
type activitySlot struct {
	v atomic.Uint64
	_ [56]byte // keeps the two directions on separate cache lines
}

func (s *activitySlot) recordRead() { s.v.Add(2) }

func (s *activitySlot) writeTo(w io.Writer, p []byte) (int, error) {
	if s == nil {
		return w.Write(p)
	}
	base := s.v.Load() &^ 1
	s.v.Store(base + 1)
	n, err := w.Write(p)
	if n > 0 {
		s.v.Store(base + 2)
	} else {
		s.v.Store(base)
	}
	return n, err
}

type tunnelActivity struct {
	up activitySlot
	dn activitySlot
}

// startWatchdog calls onTimeout once neither direction has made progress for
// idleTimeout, or once a single write has been stuck for that long. The returned
// stop function reports false if the watchdog had already fired or been stopped.
func (a *tunnelActivity) startWatchdog(idleTimeout time.Duration, onTimeout func()) func() bool {
	const maxTicks = 4
	step := max(idleTimeout/maxTicks, time.Millisecond)

	var (
		mu                        sync.Mutex
		stopped                   bool
		timer                     *time.Timer
		prevU, prevD              = a.up.v.Load(), a.dn.v.Load()
		idleTicks, upTicks, dnTks int
	)
	bump := func(cond bool, n *int) {
		if cond {
			*n++
		} else {
			*n = 0
		}
	}
	// Holding mu keeps the callback from using timer before it is assigned.
	mu.Lock()
	timer = time.AfterFunc(step, func() {
		u, d := a.up.v.Load(), a.dn.v.Load()
		mu.Lock()
		if stopped {
			mu.Unlock()
			return
		}
		bump((u&^1) == (prevU&^1) && (d&^1) == (prevD&^1), &idleTicks)
		bump(u&1 == 1 && u == prevU, &upTicks)
		bump(d&1 == 1 && d == prevD, &dnTks)
		prevU, prevD = u, d

		if idleTicks >= maxTicks || upTicks >= maxTicks || dnTks >= maxTicks {
			stopped = true
			mu.Unlock()
			onTimeout()
			return
		}
		timer.Reset(step)
		mu.Unlock()
	})
	mu.Unlock()

	return func() bool {
		mu.Lock()
		defer mu.Unlock()
		if stopped {
			return false
		}
		stopped = true
		timer.Stop()
		return true
	}
}

// copyStream copies src to dst through pooled buffers, recording progress on slot
// (nil when idle tracking is off). EOF from src is a clean finish.
func copyStream(dst io.Writer, src io.Reader, slot *activitySlot) (int64, error) {
	tier := 0
	bp := getCopyBuf(tier)
	defer func() { copyBufPools[tier].Put(bp) }()

	var total int64
	for {
		nr, rerr := src.Read(*bp)
		if nr > 0 {
			nw, werr := slot.writeTo(dst, (*bp)[:nr])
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
				rerr = nil
			}
			return total, rerr
		}
		if next := nextCopyTier(tier, nr); next != tier {
			copyBufPools[tier].Put(bp)
			tier, bp = next, getCopyBuf(next)
		}
	}
}

func closeWrite(c any) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// markClosing stops new tunnels; closingMu orders it against acquireTunnel's
// tunnelWG.Add so shutdown's tunnelWG.Wait cannot miss a late arrival.
func (p *proxyServer) markClosing() {
	p.closingMu.Lock()
	p.closing.Store(true)
	p.closingMu.Unlock()
}

func (p *proxyServer) closeActiveTunnels() {
	p.markClosing()
	p.forceCancel()
}

// shutdown waits for active requests and tunnels until ctx is done, then aborts
// whatever is left.
func (p *proxyServer) shutdown(ctx context.Context, httpsSrv *http.Server) {
	p.markClosing()

	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()

	var srvErr error
	srvDone := make(chan struct{})
	go func() {
		srvErr = httpsSrv.Shutdown(srvCtx)
		close(srvDone)
	}()

	allDone := make(chan struct{})
	go func() {
		p.tunnelWG.Wait()
		<-srvDone
		close(allDone)
	}()

	select {
	case <-allDone:
		p.closeActiveTunnels()
	case <-ctx.Done():
		p.closeActiveTunnels()
		timer := time.NewTimer(tunnelForceCloseGrace)
		defer timer.Stop()
		select {
		case <-allDone:
		case <-timer.C:
			slog.Warn("HTTPS server shutdown timeout, forcing close")
			srvCancel()
			_ = httpsSrv.Close()
			<-srvDone
		}
	}
	if srvErr != nil && !errors.Is(srvErr, context.Canceled) {
		_ = httpsSrv.Close()
	}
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

func localConnAddrPort(r *http.Request) (netip.AddrPort, bool) {
	a, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	ap := a.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), ap.IsValid()
}

// isLoopTarget reports whether target is the proxy's own listener. Other ports on
// this server are ordinary targets.
func (p *proxyServer) isLoopTarget(r *http.Request, target string) bool {
	la, ok := localConnAddrPort(r)
	if !ok || !p.isSelfTarget(r, target) {
		return false
	}
	_, portStr, _ := net.SplitHostPort(target)
	port, _ := strconv.ParseUint(portStr, 10, 16)
	return uint16(port) == la.Port()
}

// isSelfTarget reports whether hostport names this server. Without valid credentials
// such requests get a 404, so that probes do not find the proxy.
func (p *proxyServer) isSelfTarget(r *http.Request, hostport string) bool {
	host, portStr, hasPort, err := parseHostPort(hostport, "443")
	if err != nil {
		return false
	}
	host = strings.TrimRight(host, ".")
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return slices.ContainsFunc(p.selfHosts, func(d string) bool { return strings.EqualFold(host, d) })
	}
	ip = ip.Unmap()
	// Without ALLOW_PRIVATE_IPS any port on our own non-loopback address counts;
	// otherwise (or on loopback) only the listener's exact address:port does.
	anyPort := !p.allowPrivateIPs && !ip.IsLoopback()
	if anyPort && slices.Contains(p.selfIPs, ip) {
		return true
	}
	la, ok := localConnAddrPort(r)
	if !ok || la.Addr() != ip {
		return false
	}
	if anyPort {
		return true
	}
	port, _ := strconv.ParseUint(portStr, 10, 16)
	if !hasPort && r.Method != http.MethodConnect && r.URL.IsAbs() && strings.EqualFold(r.URL.Scheme, "http") {
		port = 80
	}
	return uint16(port) == la.Port()
}

func parseHostPort(raw, defaultPort string) (host, port string, hasPort bool, err error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.IndexFunc(s, func(r rune) bool {
		return r <= ' ' || r == 0x7f || strings.ContainsRune("/@\\?#", r)
	}) != -1 {
		return "", "", false, errors.New("invalid target")
	}

	bracketed := strings.HasPrefix(s, "[")
	if h, p, splitErr := net.SplitHostPort(s); splitErr == nil {
		num, pErr := strconv.ParseUint(p, 10, 16)
		if h == "" || pErr != nil || num == 0 {
			return "", "", false, errors.New("invalid host or port")
		}
		host, port, hasPort = h, strconv.FormatUint(num, 10), true
	} else if bracketed && strings.HasSuffix(s, "]") {
		host, port = s[1:len(s)-1], defaultPort
	} else {
		host, port = s, defaultPort
	}

	if host == "." || strings.HasSuffix(host, "..") || strings.ContainsAny(host, "[]") {
		return "", "", false, errors.New("invalid host")
	}
	if bracketed || strings.Contains(host, ":") {
		if ip, ipErr := netip.ParseAddr(host); ipErr != nil || !ip.Is6() {
			return "", "", false, errors.New("invalid ipv6 host")
		}
	}
	return host, port, hasPort, nil
}

func normalizeConnectTarget(hostport string) (string, error) {
	host, port, _, err := parseHostPort(hostport, "443")
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(host, port), nil
}

func canonicalHTTPHost(raw string) (httpHost, target string, err error) {
	host, port, hasPort, err := parseHostPort(raw, "80")
	if err != nil {
		return "", "", err
	}
	target = net.JoinHostPort(host, port)
	if hasPort {
		return target, target, nil
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]", target, nil
	}
	return host, target, nil
}

func normalizeDomain(raw string) (string, error) {
	host, _, _, err := parseHostPort(raw, "443")
	if err != nil {
		return "", fmt.Errorf("invalid PROXY_DOMAINS entry %q", raw)
	}
	host = strings.ToLower(strings.TrimRight(host, "."))
	if _, ipErr := netip.ParseAddr(host); ipErr == nil {
		return "", fmt.Errorf("invalid PROXY_DOMAINS entry %q: IP addresses are not supported by ACME TLS", raw)
	}
	return host, nil
}

func normalizeDomainSlice(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	for _, raw := range in {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		h, err := normalizeDomain(raw)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out, nil
}

var (
	globalUnicastV6 = netip.MustParsePrefix("2000::/3")

	blockedV4Prefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network" (reaches localhost on Linux)
		netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT
		netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
		netip.MustParsePrefix("192.88.99.0/24"),  // RFC 7526 deprecated 6to4 relay anycast
		netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 benchmarking
		netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
		netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112 reserved, includes broadcast
	}

	// Only the exceptions inside 2000::/3; everything outside of it is blocked anyway.
	blockedV6Prefixes = []netip.Prefix{
		netip.MustParsePrefix("2001::/32"),     // RFC 4380 Teredo
		netip.MustParsePrefix("2001:2::/48"),   // RFC 5180 benchmarking
		netip.MustParsePrefix("2001:10::/28"),  // RFC 4843 ORCHID
		netip.MustParsePrefix("2001:20::/28"),  // RFC 7343 ORCHIDv2
		netip.MustParsePrefix("2001:db8::/32"), // RFC 3849 documentation
		netip.MustParsePrefix("2002::/16"),     // RFC 3056 6to4
		netip.MustParsePrefix("3fff::/20"),     // RFC 9637 documentation
	}
)

func isBlockedTargetIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return true
	}
	if ip.Is4() {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
			return true
		}
		return slices.ContainsFunc(blockedV4Prefixes, func(p netip.Prefix) bool { return p.Contains(ip) })
	}
	return !globalUnicastV6.Contains(ip) ||
		slices.ContainsFunc(blockedV6Prefixes, func(p netip.Prefix) bool { return p.Contains(ip) })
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

	fromFile := make(map[string]bool)
	scanner := bufio.NewScanner(f)
	for lineNo := 1; scanner.Scan(); lineNo++ {
		line := scanner.Text()
		if lineNo == 1 {
			line = strings.TrimPrefix(line, "\uFEFF")
		}
		line = strings.TrimSpace(line)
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
		if key = strings.TrimSpace(key); key == "" {
			return fmt.Errorf("line %d: empty key", lineNo)
		}
		parsedVal, err := parseEnvValue(val)
		if err != nil {
			return fmt.Errorf("line %d (%s): %w", lineNo, key, err)
		}
		// Keys already in the process environment win; within the file the last
		// definition wins, matching shell, systemd EnvironmentFile and Docker.
		if !fromFile[key] {
			if _, exists := os.LookupEnv(key); exists {
				continue
			}
			fromFile[key] = true
		}
		if err := os.Setenv(key, parsedVal); err != nil {
			return fmt.Errorf("line %d (%s): %w", lineNo, key, err)
		}
	}
	return scanner.Err()
}

// parseEnvValue takes the text after '=' untrimmed: in an unquoted value a '#'
// starts a comment only after whitespace, so "KEY= # note" is empty while
// "KEY=#abc" keeps its value.
func parseEnvValue(raw string) (string, error) {
	v := strings.TrimSpace(raw)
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
	for i := 1; i < len(raw); i++ {
		if raw[i] == '#' && (raw[i-1] == ' ' || raw[i-1] == '\t') {
			return strings.TrimSpace(raw[:i]), nil
		}
	}
	return v, nil
}

func strEnv(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func boolEnv(k string, def bool) (bool, error) {
	switch v := strings.ToLower(strings.TrimSpace(os.Getenv(k))); v {
	case "":
		return def, nil
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean %q (expected true|false|1|0|yes|no|on|off)", v)
	}
}

func loadConfig() (config, error) {
	var err error
	cfg := config{
		Domains:              strings.Split(os.Getenv("PROXY_DOMAINS"), ","),
		ProxyUser:            os.Getenv("PROXY_USER"),
		ProxyPass:            os.Getenv("PROXY_PASS"),
		AcmeEmail:            strings.TrimSpace(os.Getenv("ACME_EMAIL")),
		CertCacheDir:         strEnv("CERT_CACHE_DIR", "./cert-cache"),
		ListenHTTP:           strEnv("LISTEN_HTTP", ":80"),
		ListenHTTPS:          strEnv("LISTEN_HTTPS", ":443"),
		UpstreamDialTimeout:  10 * time.Second,
		TunnelIdleTimeout:    time.Hour,
		MaxConcurrentTunnels: 4096,
		LogLevel:             strEnv("LOG_LEVEL", "info"),
		LogFormat:            strEnv("LOG_FORMAT", "text"),
	}
	setBool := func(k string, dst *bool) {
		if err == nil {
			if *dst, err = boolEnv(k, *dst); err != nil {
				err = fmt.Errorf("%s: %w", k, err)
			}
		}
	}
	setDur := func(k string, dst *time.Duration) {
		if raw := strings.TrimSpace(os.Getenv(k)); err == nil && raw != "" {
			if *dst, err = time.ParseDuration(raw); err != nil {
				err = fmt.Errorf("%s: %w", k, err)
			}
		}
	}
	setBool("ALLOW_NO_AUTH", &cfg.AllowNoAuth)
	setBool("ALLOW_PRIVATE_IPS", &cfg.AllowPrivateIPs)
	setBool("ACME_STAGING", &cfg.AcmeStaging)
	setBool("LOG_SOURCE", &cfg.LogSource)
	setDur("UPSTREAM_DIAL_TIMEOUT", &cfg.UpstreamDialTimeout)
	setDur("TUNNEL_IDLE_TIMEOUT", &cfg.TunnelIdleTimeout)
	if raw := strings.TrimSpace(os.Getenv("MAX_CONCURRENT_TUNNELS")); err == nil && raw != "" {
		if cfg.MaxConcurrentTunnels, err = strconv.Atoi(raw); err != nil {
			err = fmt.Errorf("MAX_CONCURRENT_TUNNELS: %w", err)
		}
	}
	if err != nil {
		return config{}, err
	}
	err = cfg.validate() // also normalizes cfg.Domains, so it must run before cfg is copied
	return cfg, err
}

func (c *config) validate() error {
	norm, err := normalizeDomainSlice(c.Domains)
	if err != nil {
		return err
	}
	if len(norm) == 0 {
		return errors.New("PROXY_DOMAINS is required (e.g. proxy.yourdomain.com)")
	}
	c.Domains = norm
	if c.AcmeEmail != "" {
		local, domain, ok := strings.Cut(c.AcmeEmail, "@")
		domain = strings.ToLower(strings.TrimRight(strings.TrimSpace(domain), "."))
		if !ok || local == "" || domain == "" || strings.ContainsAny(c.AcmeEmail, " \t") {
			return fmt.Errorf("invalid ACME_EMAIL %q", c.AcmeEmail)
		}
		for _, reserved := range []string{"example.com", "example.org", "example.net"} {
			if domain == reserved || strings.HasSuffix(domain, "."+reserved) {
				return fmt.Errorf("ACME_EMAIL %q uses reserved example domain; leave empty or set a real email", c.AcmeEmail)
			}
		}
	}
	if strings.Contains(c.ProxyUser, ":") {
		return errors.New("PROXY_USER must not contain ':'")
	}
	if (c.ProxyUser == "") != (c.ProxyPass == "") {
		return errors.New("PROXY_USER and PROXY_PASS must be both set or both empty")
	}
	if c.ProxyUser == "" && !c.AllowNoAuth {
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
