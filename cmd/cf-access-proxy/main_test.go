package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// A shutdown lets a request in progress finish (a page save must not be
// cut off by a restart), as httputil.ReverseProxy gives up as soon as the
// request context ends.
func TestServeShutdownLetsRequestFinish(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	slow := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-time.After(500 * time.Millisecond):
			io.WriteString(w, "saved")
		case <-r.Context().Done():
			http.Error(w, "cancelled", http.StatusBadGateway)
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, ln, slow, quietLog()) }()

	type result struct {
		status int
		body   string
		err    error
	}
	res := make(chan result, 1)
	go func() {
		resp, err := http.Get("http://" + ln.Addr().String() + "/")
		if err != nil {
			res <- result{err: err}
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		res <- result{status: resp.StatusCode, body: string(b)}
	}()
	<-started
	cancel() // SIGTERM
	r := <-res
	if r.err != nil || r.status != http.StatusOK || r.body != "saved" {
		t.Fatalf("request during shutdown: status %d body %q err %v", r.status, r.body, r.err)
	}
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}
}

type readyFlag struct{ atomic.Bool }

func (f *readyFlag) Ready() bool { return f.Load() }

// F12: /healthz reports 503 until the keys load, then 200, and the
// healthcheck subcommand turns that into its exit code.
func TestHealthzAndHealthcheck(t *testing.T) {
	var ready readyFlag
	srv := httptest.NewServer(healthHandler(&ready))
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	if code := healthcheck(addr); code != 1 {
		t.Errorf("healthcheck before the keys load = %d, want 1", code)
	}
	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("/healthz before the keys load = %d, want 503", resp.StatusCode)
	}

	ready.Store(true)
	if code := healthcheck(addr); code != 0 {
		t.Errorf("healthcheck when ready = %d, want 0", code)
	}
	srv.Close()
	if code := healthcheck(addr); code != 1 {
		t.Errorf("healthcheck with nothing listening = %d, want 1", code)
	}
}

// The health listener is on loopback, out of the tunnel's reach.
func TestHealthAddrIsLoopback(t *testing.T) {
	host, _, err := net.SplitHostPort(healthAddr)
	if err != nil {
		t.Fatal(err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		t.Fatalf("healthAddr %q is not a loopback address", healthAddr)
	}
}
