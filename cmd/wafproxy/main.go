package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"wafproxy/internal/config"
	wlog "wafproxy/internal/log"
	"wafproxy/internal/proxy"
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

func envInt64(name string, def int64) int64 {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		log.Printf("env %s=%q invalid, using default %d", name, v, def)
		return def
	}
	return n
}

func load(path string, emit func(map[string]any), debug bool) (*proxy.Router, error) {
	c, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	return proxy.New(c, emit, debug)
}

func main() {
	cfgPath := flag.String("config", "/etc/wafproxy/config.json", "config file")
	flag.Parse()

	debug := false
	if v := os.Getenv("WAFPROXY_DEBUG"); v != "" {
		if b, err := strconv.ParseBool(v); err != nil {
			log.Printf("env WAFPROXY_DEBUG=%q invalid, debug disabled", v)
		} else {
			debug = b
		}
	}

	// Rotated file sink (optional). EVENT_LOG_MAX_BYTES=0 disables rotation.
	var fileLogger *wlog.Logger
	if p := os.Getenv("EVENT_LOG"); p != "" {
		maxBytes := envInt64("EVENT_LOG_MAX_BYTES", 100<<20) // 100 MiB default
		maxFiles := envInt("EVENT_LOG_MAX_FILES", 5)
		var err error
		fileLogger, err = wlog.Open(p, maxBytes, maxFiles)
		if err != nil {
			log.Fatal(err)
		}
		defer func() {
			if err := fileLogger.Close(); err != nil {
				log.Printf("close event log: %v", err)
			}
		}()
	}

	stdout := log.New(os.Stdout, "", 0)
	emit := func(ev map[string]any) {
		b, _ := json.Marshal(ev)
		if fileLogger != nil {
			fileLogger.WriteLine(b)
		}
		stdout.Print(string(b))
	}

	first, err := load(*cfgPath, emit, debug)
	if err != nil {
		log.Fatal(err)
	}

	tfw := ""
	if fwa := os.Getenv("WAFPROXY_CHECK_ADDR"); fwa != "" {
		tfw = fwa
	}
	var current atomic.Pointer[proxy.Router]
	current.Store(first)
	startup := map[string]any{
		"event": "startup",
		"ts":    time.Now().UTC().Format(time.RFC3339),
		//"debug": debug,
	}
	if tfw != "" {
		startup["check_port"] = tfw
	}
	startup["debug"] = debug
	emit(startup)

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			next, err := load(*cfgPath, emit, debug)
			if err != nil {
				log.Printf("reload failed, keeping old config: %v", err)
				emit(map[string]any{
					"event":  "reload",
					"ts":     time.Now().UTC().Format(time.RFC3339),
					"action": "error",
					"error":  err.Error(),
				})
				continue
			}
			current.Store(next)
			log.Print("config reloaded")
			emit(map[string]any{
				"event":  "reload",
				"ts":     time.Now().UTC().Format(time.RFC3339),
				"action": "ok",
			})
		}
	}()

	health := &http.Server{
		Addr:              ":8081",
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok\n"))
		}),
	}
	go func() {
		if err := health.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			log.Printf("health server: %v", err)
		}
	}()

	srv := &http.Server{
		Addr:              ":8080",
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { current.Load().ServeHTTP(w, r) }),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	// Optional Traefik forwardAuth listener, e.g. WAFPROXY_CHECK_ADDR=:8082.
	var check *http.Server
	if os.Getenv("WAFPROXY_CHECK_ADDR") == "" && first.NeedsCheck() {
		log.Print("warning: config has forward_auth apps but WAFPROXY_CHECK_ADDR is unset")
	}
	if addr := os.Getenv("WAFPROXY_CHECK_ADDR"); addr != "" {
		check = &http.Server{
			Addr:              addr,
			Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { current.Load().Check(w, r) }),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second, // matches Traefik's forwardAuth timeout
			IdleTimeout:       90 * time.Second,
			// Traefik adds its X-Forwarded-* headers to the client's.
			MaxHeaderBytes: 80 << 10,
		}
		go func() {
			log.Printf("check listening on %s", addr)
			if err := check.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				log.Fatal(err)
			}
		}()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(c)
		_ = health.Shutdown(c)
		if check != nil {
			_ = check.Shutdown(c)
		}
	}()
	log.Printf("listening on %s", srv.Addr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
