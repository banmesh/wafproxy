// Command backend is a debug app to put behind Traefik or a WAF proxy.
// It answers requests with a summary of what it received.
//
// Query parameters (debug mode only):
//   - ?status=503 sets the response status code.
//   - ?delay=2s delays the response before the request body is read.
//
// WARNING: Debug mode echoes request headers, including cookies and credentials.
// Never enable it on an endpoint accessible to untrusted users.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"syscall"
	"time"
)

const (
	bodyShown       = 2 << 10 // Maximum request-body bytes included in the debug response.
	maxBody         = 1 << 20 // Maximum request-body size accepted by the backend.
	maxDelay        = time.Minute
	shutdownTimeout = 10 * time.Second
)

func handler(text string, debug bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		status := http.StatusOK

		if debug {
			q := r.URL.Query()
			if s, err := strconv.Atoi(q.Get("status")); err == nil && s >= 200 && s <= 599 {
				status = s
			}

			if d, err := time.ParseDuration(q.Get("delay")); err == nil && d > 0 {
				timer := time.NewTimer(min(d, maxDelay))
				defer timer.Stop()

				select {
				case <-timer.C:
				case <-r.Context().Done():
					return
				}
			}
		}

		// Bound the amount of data read so a request cannot make this debug
		// backend consume an unbounded amount of memory or I/O.
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)

		var head bytes.Buffer
		n, err := io.CopyN(&head, r.Body, bodyShown)
		if err == io.EOF {
			err = nil
		} else if err == nil {
			var rest int64
			rest, err = io.Copy(io.Discard, r.Body)
			n += rest
		}

		if err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "read body", http.StatusBadRequest)
			return
		}

		if debug {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(status)

			_, _ = fmt.Fprintf(w, "%s\n\n%s %s %s\nHost: %s\nRemote: %s\n",
				text, r.Method, r.RequestURI, r.Proto, r.Host, r.RemoteAddr)
			for _, k := range slices.Sorted(maps.Keys(r.Header)) {
				for _, v := range r.Header[k] {
					_, _ = fmt.Fprintf(w, "%s: %s\n", k, v)
				}
			}
			_, _ = fmt.Fprintf(w, "\nbody: %d bytes\n%s", n, head.Bytes())

			// Log the path only, keeping query values and headers out of logs.
			log.Printf("%s %q host=%q status=%d bytes=%d", r.Method, r.URL.Path, r.Host, status, n)
			return
		}

		_, _ = fmt.Fprintf(w, "%s %d rid=%t\n", r.Method, n, r.Header.Get("X-Request-ID") != "")
	}
}

func main() {
	addr := flag.String("addr", "127.0.0.1:9001", "listen address")
	text := flag.String("text", "hello-from-backend", "first line of every response")
	healthAddr := flag.String("health-addr", ":8081", "health server address")
	debug := flag.Bool("debug", false, "enable debug logging (exposes request headers and credentials)")
	flag.Parse()

	health := &http.Server{
		Addr:              *healthAddr,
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
		Addr:              *addr,
		Handler:           handler(*text, *debug),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	serverErr := make(chan error, 1)
	go func() {
		log.Printf("listening on %s", *addr)
		serverErr <- srv.ListenAndServe()
	}()

	select {
	case err := <-serverErr:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("graceful shutdown failed: %v", err)
			if closeErr := srv.Close(); closeErr != nil {
				log.Printf("server close failed: %v", closeErr)
			}
		}
	}
}
