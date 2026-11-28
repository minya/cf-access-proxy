// Command cf-access-proxy checks the Cloudflare Access token on every request
// and forwards the good ones to an upstream with no login of its own. See
// package cfaccess and README.md.
//
//	cf-access-proxy              serve
//	cf-access-proxy healthcheck  exit 0 if the running proxy is ready
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/minya/cf-access-proxy/cfaccess"
)

var version = "dev"

// healthAddr is loopback inside the container: the Docker health check can
// reach it, the tunnel cannot.
const healthAddr = "127.0.0.1:8081"

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck(healthAddr))
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

// healthcheck asks the running proxy's /healthz at addr: exit code 0 if it
// is ready, 1 if not.
func healthcheck(addr string) int {
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + addr + "/healthz")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "healthz:", resp.Status)
		return 1
	}
	return 0
}

func run(log *slog.Logger) error {
	upstream, err := url.Parse(env("UPSTREAM_URL", ""))
	if err != nil || (upstream.Scheme != "http" && upstream.Scheme != "https") || upstream.Host == "" {
		return fmt.Errorf("UPSTREAM_URL must be an http(s) URL, got %q", os.Getenv("UPSTREAM_URL"))
	}
	var logPath func(string) string
	switch m := env("LOG_PATHS", "redacted"); m {
	case "redacted":
		logPath = cfaccess.RedactPath
	case "full":
		logPath = cfaccess.FullPath
	default:
		return fmt.Errorf("LOG_PATHS must be redacted or full, got %q", m)
	}
	v, err := cfaccess.New(os.Getenv("CF_TEAM_DOMAIN"), os.Getenv("CF_ACCESS_AUD"),
		strings.Split(os.Getenv("ALLOWED_EMAILS"), ","), log)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go v.Run(ctx)

	ln, err := net.Listen("tcp", env("LISTEN_ADDR", "0.0.0.0:8080"))
	if err != nil {
		return err
	}
	hl, err := net.Listen("tcp", healthAddr)
	if err != nil {
		ln.Close()
		return err
	}
	log.Info("cf-access-proxy", "version", version, "addr", ln.Addr().String(), "upstream", upstream.String(), "log_paths", env("LOG_PATHS", "redacted"))

	errc := make(chan error, 2)
	go func() { errc <- serve(ctx, ln, cfaccess.Handler(v, upstream, log, cfaccess.WithLogPath(logPath)), log) }()
	go func() { errc <- serve(ctx, hl, healthHandler(v), log) }()
	err = <-errc
	stop()
	if err2 := <-errc; err == nil {
		err = err2
	}
	return err
}

// healthHandler serves /healthz: 200 once the signing keys are loaded, 503
// before (the proxy refuses every request until then).
func healthHandler(v interface{ Ready() bool }) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if !v.Ready() {
			http.Error(w, "signing keys not loaded", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok\n"))
	})
	return mux
}

// serve runs one server until ctx ends, then shuts it down with a short
// grace period. Request contexts do not derive from ctx: a request in
// progress (a page save) keeps its context and finishes within the grace
// period; what is still open after it is closed.
func serve(ctx context.Context, ln net.Listener, h http.Handler, log *slog.Logger) error {
	hs := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := hs.Shutdown(sctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Warn("shutdown: closing connections that are still open", "err", err)
		hs.Close()
	}
	return nil
}
