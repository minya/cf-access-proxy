package cfaccess

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"
)

// TokenHeader is where Cloudflare Access puts its JWT.
const TokenHeader = "Cf-Access-Jwt-Assertion"

// cookieName is Access's browser session cookie. It is a bearer credential
// for the Access app, so it is not passed on to the upstream.
const cookieName = "CF_Authorization"

// Option changes how Handler works.
type Option func(*options)

type options struct {
	logPath func(string) string
}

// WithLogPath sets what of a request path goes to the log. The default is
// RedactPath; pass FullPath for an upstream whose paths are not sensitive.
func WithLogPath(f func(path string) string) Option {
	return func(o *options) { o.logPath = f }
}

// Handler checks every request's Access token and forwards the good ones to
// upstream. There are no exceptions: every path needs a valid token.
func Handler(v *Verifier, upstream *url.URL, log *slog.Logger, opts ...Option) http.Handler {
	o := options{logPath: RedactPath}
	for _, opt := range opts {
		opt(&o)
	}
	logPath := o.logPath
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upstream)
			pr.Out.Host = pr.In.Host // keep the public host name for the upstream
			pr.SetXForwarded()
			// Requests only arrive here through Cloudflare's HTTPS edge; the
			// tunnel hop is plain HTTP. The upstream uses this for Secure cookies.
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
			pr.Out.Header.Del(TokenHeader)
			stripCookie(pr.Out, cookieName)
		},
		FlushInterval: -1, // stream responses as they come
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Error("upstream", "path", logPath(r.URL.Path), "err", err)
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
		},
	}
	// Access adds its token to any request that carries the owner's
	// CF_Authorization cookie, whatever site made the browser send it, and an
	// upstream with no login of its own has no session to check the origin
	// against. So a write (any method but GET, HEAD, OPTIONS) must come from
	// the page's own origin: Sec-Fetch-Site same-origin, or an Origin equal to
	// the Host.
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
	}))
	upstreamH := cop.Handler(rp)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		email, err := check(v, r)
		switch {
		case errors.Is(err, errMissing):
			http.Error(sw, "unauthorized", http.StatusUnauthorized)
		case errors.Is(err, ErrNoKeys):
			http.Error(sw, "not ready", http.StatusServiceUnavailable)
		case err != nil:
			http.Error(sw, "forbidden", http.StatusForbidden)
		default:
			upstreamH.ServeHTTP(sw, r)
		}
		// Query strings and bodies are never logged, and the path only as
		// far as the log-path option allows: they can carry private data.
		attrs := []any{"method", r.Method, "path", logPath(r.URL.Path), "status", sw.status,
			"dur_ms", time.Since(start).Milliseconds()}
		if email != "" {
			attrs = append(attrs, "email", email)
		}
		if ip := r.Header.Get("CF-Connecting-IP"); ip != "" {
			attrs = append(attrs, "client", ip) // logs only, never for decisions
		}
		if err != nil {
			attrs = append(attrs, "deny", err.Error())
			log.Warn("http", attrs...)
			return
		}
		log.Info("http", attrs...)
	})
}

var errMissing = errors.New("no Access token")

func check(v *Verifier, r *http.Request) (string, error) {
	tok := r.Header.Get(TokenHeader)
	if tok == "" {
		return "", errMissing
	}
	return v.Verify(tok)
}

// stripCookie removes one cookie by name and passes the others on byte for
// byte (re-serializing parsed cookies could alter or drop values).
func stripCookie(r *http.Request, name string) {
	lines := r.Header.Values("Cookie")
	r.Header.Del("Cookie")
	var kept []string
	for _, line := range lines {
		for _, part := range strings.Split(line, ";") {
			part = strings.TrimSpace(part)
			n, _, _ := strings.Cut(part, "=")
			if part != "" && strings.TrimSpace(n) != name {
				kept = append(kept, part)
			}
		}
	}
	if len(kept) > 0 {
		r.Header.Set("Cookie", strings.Join(kept, "; "))
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(s int) { w.status = s; w.ResponseWriter.WriteHeader(s) }
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// RedactPath, the default log path, keeps only a system prefix of p: its
// first segment when that starts with a dot, else "/(page)". It suits
// upstreams whose paths are document names, such as SilverBullet's
// (/Skin/Case, /.fs/Skin/Case.md -> "/(page)", "/.fs").
func RedactPath(p string) string {
	seg, _, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	switch {
	case seg == "":
		return "/"
	case strings.HasPrefix(seg, "."):
		return "/" + seg
	default:
		return "/(page)"
	}
}

// FullPath logs the whole request path (never the query string).
func FullPath(p string) string { return p }
