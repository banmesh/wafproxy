package proxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"wafproxy/internal/config"
	"wafproxy/internal/waf"
)

var (
	sharedTransport  = newTransport()
	sharedBufferPool = newBufferPool()
)

func envInt(name string, def int) int {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		log.Printf("env %s=%q invalid, using default %d", name, v, def)
		return def
	}
	return n
}

func envDuration(name string, def time.Duration) time.Duration {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		log.Printf("env %s=%q invalid, using default %s", name, v, def)
		return def
	}
	return d
}

func newTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConns = envInt("WAFPROXY_MAX_IDLE_CONNS", 0)
	t.MaxIdleConnsPerHost = envInt("WAFPROXY_MAX_IDLE_CONNS_PER_HOST", 256)
	t.MaxConnsPerHost = envInt("WAFPROXY_MAX_CONNS_PER_HOST", 0)
	t.IdleConnTimeout = envDuration("WAFPROXY_IDLE_CONN_TIMEOUT", 90*time.Second)
	t.ResponseHeaderTimeout = envDuration("WAFPROXY_RESPONSE_HEADER_TIMEOUT", 30*time.Second)
	t.ForceAttemptHTTP2 = true
	return t
}

type bufferPool struct{ pool sync.Pool }

func newBufferPool() *bufferPool {
	return &bufferPool{pool: sync.Pool{New: func() any {
		b := make([]byte, 32*1024)
		return &b
	}}}
}

func (p *bufferPool) Get() []byte {
	return *p.pool.Get().(*[]byte)
}

func (p *bufferPool) Put(b []byte) {
	p.pool.Put(&b)
}

type app struct {
	waf           *waf.Engine
	checkWAF      *waf.Engine // used by Check; same as waf without check_rules
	mode          string
	logAllowed    bool
	logExclusions bool
	proxy         http.Handler
}

type Router struct {
	trusted  []netip.Prefix
	apps     map[string]*app
	fallback *waf.Engine // inspects requests that match no route
	emit     func(map[string]any)
	debug    bool
}

type clientKey struct{}
type requestIDKey struct{}

type client struct{ ip, proto string }

func New(c *config.Config, emit func(map[string]any), debug bool) (*Router, error) {
	if c == nil || len(c.Apps) == 0 {
		return nil, fmt.Errorf("config: no apps")
	}
	if emit == nil {
		emit = func(map[string]any) {}
	}
	rt := &Router{trusted: c.TrustedProxies, apps: map[string]*app{}, emit: emit, debug: debug}
	fallback, err := waf.New("detect", nil, "")
	if err != nil {
		return nil, fmt.Errorf("fallback waf: %w", err)
	}
	rt.fallback = fallback
	for _, a := range c.Apps {
		host := strings.ToLower(a.Host)
		u, err := url.Parse(a.Backend)
		if !a.ForwardAuth && (err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https")) {
			return nil, fmt.Errorf("%s: bad backend %q", host, a.Backend)
		}
		if host == "" || rt.apps[host] != nil {
			return nil, fmt.Errorf("empty or duplicate host %q", host)
		}
		engine, err := waf.New(a.Mode, a.Plugins, a.Rules)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", host, err)
		}
		checkEngine := engine
		if a.CheckRules != "" {
			if checkEngine, err = waf.New(a.Mode, a.Plugins, a.Rules, a.CheckRules); err != nil {
				return nil, fmt.Errorf("%s: check_rules: %w", host, err)
			}
		}
		var backend http.Handler // stays nil for forward_auth apps
		if !a.ForwardAuth {
			backend = newProxy(u)
		}
		rt.apps[host] = &app{
			waf: engine, checkWAF: checkEngine, mode: a.Mode, logAllowed: a.LogAllowed,
			logExclusions: a.LogExclusions, proxy: backend,
		}
	}
	return rt, nil
}

func newProxy(backend *url.URL) http.Handler {
	return &httputil.ReverseProxy{
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(backend)
			p.Out.Host = p.In.Host
			c, _ := p.In.Context().Value(clientKey{}).(client)
			p.Out.Header.Set("X-Forwarded-For", c.ip)
			p.Out.Header.Set("X-Real-IP", c.ip)
			p.Out.Header.Set("X-Forwarded-Proto", c.proto)
			p.Out.Header.Set("X-Forwarded-Host", p.In.Host)
			if id, _ := p.In.Context().Value(requestIDKey{}).(string); id != "" {
				p.Out.Header.Set("X-Request-ID", id)
			}
		},
		/*		ModifyResponse: func(res *http.Response) error {
				if id, _ := res.Request.Context().Value(requestIDKey{}).(string); id != "" {
					res.Header.Set("X-Request-ID", id)
				}
				return nil
			},*/
		ModifyResponse: func(res *http.Response) error {
			res.Header.Del("X-Request-ID") // ServeHTTP has already set it
			return nil
		},
		Transport:  sharedTransport,
		BufferPool: sharedBufferPool,
	}
}

func isTrusted(s string, trusted []netip.Prefix) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && slices.ContainsFunc(trusted, func(p netip.Prefix) bool { return p.Contains(a.Unmap()) })
}

// NeedsCheck reports whether any app is reachable only through Check.
func (rt *Router) NeedsCheck() bool {
	for _, a := range rt.apps {
		if a.proxy == nil {
			return true
		}
	}
	return false
}

// clientOf trusts forwarding headers only when the peer is a trusted proxy.
func clientOf(r *http.Request, trusted []netip.Prefix) client {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	c := client{ip: host, proto: "http"}
	if r.TLS != nil {
		c.proto = "https"
	}
	if !isTrusted(host, trusted) {
		return c
	}
	if r.Header.Get("X-Forwarded-Proto") == "https" {
		c.proto = "https"
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for _, hop := range slices.Backward(hops) {
		s := strings.TrimSpace(hop)
		s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
		a, err := netip.ParseAddr(s)
		if err != nil {
			break
		}
		c.ip = a.String()
		if !isTrusted(c.ip, trusted) {
			break
		}
	}
	return c
}

// statusRecorder captures the HTTP status the backend actually returned so
// the post-proxy event carries the real value rather than a placeholder.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController (used by ReverseProxy for flush/hijack
// and deadline calls) reach the underlying ResponseWriter.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func newRequestID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b[:])
}

// ServeHTTP inspects a request and proxies it to the app's backend.
func (rt *Router) ServeHTTP(w http.ResponseWriter, r *http.Request) { rt.serve(w, r, false) }

// Check answers Traefik's forwardAuth: it rebuilds the original request from
// the X-Forwarded-* headers, inspects it and replies 200 or the block status.
// Nothing is proxied, so events for passed requests have status 0.
// Only peers in trusted_proxies may call it, otherwise anyone who can reach the
// listener could forge the logged client IP.
func (rt *Router) Check(w http.ResponseWriter, r *http.Request) {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		peer = r.RemoteAddr
	}
	if !isTrusted(peer, rt.trusted) {
		log.Printf("check: untrusted peer %q", peer)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	method := r.Header.Get("X-Forwarded-Method")
	host := r.Header.Get("X-Forwarded-Host")
	u, err := url.ParseRequestURI(r.Header.Get("X-Forwarded-Uri"))
	if method == "" || host == "" || err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	req := r.Clone(r.Context())
	req.Method, req.Host, req.URL = method, host, u
	req.RequestURI = u.RequestURI()
	req.Header.Del("X-Forwarded-Method")
	req.Header.Del("X-Forwarded-Uri")
	body := req.Body // serve may wrap req.Body; drain the original
	rt.serve(w, req, true)
	// Coraza reads only the first part of a body. Drain the rest so Traefik can
	// finish sending it instead of hitting a closed connection.
	_, _ = io.Copy(io.Discard, body)
}

func (rt *Router) serve(w http.ResponseWriter, r *http.Request, checkOnly bool) {
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}

	// Accept a client-supplied ID (capped) so a caller can correlate; else generate.
	reqID := r.Header.Get("X-Request-ID")
	if reqID == "" || len(reqID) > 128 || !validRequestID(reqID) {
		reqID = newRequestID()
	}
	w.Header().Set("X-Request-ID", reqID)
	ctx := context.WithValue(r.Context(), requestIDKey{}, reqID)
	r = r.WithContext(ctx)

	c := clientOf(r, rt.trusted)

	// An exact entry wins over "*". forward_auth apps have nothing to proxy to.
	a := rt.apps[host]
	if a == nil {
		a = rt.apps["*"]
	}
	if a == nil || (!checkOnly && a.proxy == nil) {
		result := rt.fallback.Inspect(r, c.ip)
		info := waf.EventInfo{
			IP: c.ip, Host: host, Method: r.Method, Mode: "detect",
			RequestID: reqID, URI: r.URL, Status: http.StatusNotFound,
		}
		var ev map[string]any
		if rt.debug || result.Err != nil {
			ev = result.DebugEvent(info)
		} else {
			ev = result.Event(info)
		}
		ev["action"] = "noroute"
		rt.emit(ev)
		http.NotFound(w, r)
		return
	}

	engine := a.waf
	if checkOnly {
		engine = a.checkWAF
	}
	result := engine.Inspect(r, c.ip)
	var excludedRuleIDs []string
	if a.logExclusions {
		excludedRuleIDs = engine.ExcludedRuleIDs()
	}
	info := waf.EventInfo{
		IP: c.ip, Host: host, Method: r.Method, Mode: a.mode,
		RequestID: reqID, URI: r.URL, LogAllowed: a.logAllowed,
		ExcludedRuleIDs: excludedRuleIDs,
	}

	if result.Err != nil {
		info.Status = result.Status
		rt.emit(result.DebugEvent(info))
		if result.Status == http.StatusBadRequest {
			http.Error(w, "bad request", http.StatusBadRequest)
		} else {
			http.Error(w, "waf error", http.StatusInternalServerError)
		}
		return
	}

	if result.Blocked {
		info.Status = result.Status
		if rt.debug {
			rt.emit(result.DebugEvent(info))
		} else {
			rt.emit(result.Event(info))
		}
		http.Error(w, http.StatusText(result.Status), result.Status)
		return
	}

	// Passed (clean or detect-only match). Wrap w to capture the backend's
	// status so the event reflects the actual response code.
	sr := &statusRecorder{ResponseWriter: w}
	if checkOnly {
		w.WriteHeader(http.StatusOK)
	} else {
		a.proxy.ServeHTTP(sr, r.WithContext(context.WithValue(r.Context(), clientKey{}, c)))
	}

	if result.ShouldEmit() || (a.logAllowed && result.Allowed) || len(excludedRuleIDs) > 0 || rt.debug {
		info.Status = sr.status
		if info.Status == 0 && !checkOnly {
			info.Status = http.StatusOK
		}
		if rt.debug {
			rt.emit(result.DebugEvent(info))
		} else {
			rt.emit(result.Event(info))
		}
	}
}

func validRequestID(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x21 || c > 0x7e { // printable ASCII, no spaces or controls
			return false
		}
	}
	return true
}
