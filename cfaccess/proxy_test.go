package cfaccess

import (
	"bytes"
	"crypto/rsa"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

type seen struct {
	host, token, cookie, proto, path, query string
}

func newProxy(t *testing.T, loadKeys bool) (http.Handler, *seen) {
	t.Helper()
	return newProxyLog(t, loadKeys, quietLog())
}

func newProxyLog(t *testing.T, loadKeys bool, log *slog.Logger, opts ...Option) (http.Handler, *seen) {
	t.Helper()
	a, _ := testKeys(t)
	cs := newCertsServer(t, map[string]*rsa.PublicKey{"kid-a": &a.PublicKey})
	v, _ := newTestVerifier(t, cs, loadKeys)
	got := &seen{}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*got = seen{r.Host, r.Header.Get(TokenHeader), r.Header.Get("Cookie"),
			r.Header.Get("X-Forwarded-Proto"), r.URL.Path, r.URL.RawQuery}
		io.WriteString(w, "upstream ok")
	}))
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL)
	return Handler(v, u, log, opts...), got
}

func do(h http.Handler, token, cookie string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "https://notes.example.com/Skin/Case?x=1", nil)
	if token != "" {
		r.Header.Set(TokenHeader, token)
	}
	if cookie != "" {
		r.Header.Set("Cookie", cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestProxyForwardsGoodToken(t *testing.T) {
	h, got := newProxy(t, true)
	w := do(h, sign(t, tokenOpts{}), `CF_Authorization=secret; theme=dark; other="a b"`)
	if w.Code != http.StatusOK || w.Body.String() != "upstream ok" {
		t.Fatalf("status %d body %q", w.Code, w.Body)
	}
	if got.token != "" {
		t.Error("Access token forwarded upstream")
	}
	if got.cookie != `theme=dark; other="a b"` {
		t.Errorf("cookies upstream = %q", got.cookie)
	}
	if got.host != "notes.example.com" || got.proto != "https" {
		t.Errorf("host=%q proto=%q", got.host, got.proto)
	}
	if got.path != "/Skin/Case" || got.query != "x=1" {
		t.Errorf("path=%q query=%q", got.path, got.query)
	}
}

func TestProxyOnlyAccessCookie(t *testing.T) {
	h, got := newProxy(t, true)
	if w := do(h, sign(t, tokenOpts{}), "CF_Authorization=secret"); w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	if got.cookie != "" {
		t.Errorf("cookie upstream = %q, want none", got.cookie)
	}
}

func TestProxyRefuses(t *testing.T) {
	h, got := newProxy(t, true)
	cases := map[string]struct {
		token string
		want  int
	}{
		"missing":         {"", http.StatusUnauthorized},
		"garbage":         {"abc.def.ghi", http.StatusForbidden},
		"wrong audience":  {sign(t, tokenOpts{aud: "other"}), http.StatusForbidden},
		"not allowlisted": {sign(t, tokenOpts{email: "x@example.com"}), http.StatusForbidden},
	}
	for name, c := range cases {
		*got = seen{}
		w := do(h, c.token, "")
		if w.Code != c.want {
			t.Errorf("%s: status %d, want %d", name, w.Code, c.want)
		}
		if got.path != "" {
			t.Errorf("%s: request reached upstream", name)
		}
	}
}

func TestProxyNotReady(t *testing.T) {
	h, got := newProxy(t, false)
	if w := do(h, sign(t, tokenOpts{}), ""); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", w.Code)
	}
	if got.path != "" {
		t.Error("request reached upstream before keys loaded")
	}
}

// By default page names stay out of the log; only a system prefix of a path
// is kept.
func TestProxyLogOmitsPageNames(t *testing.T) {
	var buf bytes.Buffer
	h, _ := newProxyLog(t, true, slog.New(slog.NewTextHandler(&buf, nil)))
	for _, p := range []string{"/Skin/Case", "/.fs/Skin/Case.md"} {
		r := httptest.NewRequest(http.MethodGet, "https://notes.example.com"+p, nil)
		r.Header.Set(TokenHeader, sign(t, tokenOpts{}))
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	out := buf.String()
	if strings.Contains(out, "Skin") || strings.Contains(out, "Case") {
		t.Errorf("log carries a page name:\n%s", out)
	}
	for _, want := range []string{"path=/(page)", "path=/.fs"} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %s:\n%s", want, out)
		}
	}
}

func TestProxyLogFullPath(t *testing.T) {
	var buf bytes.Buffer
	h, _ := newProxyLog(t, true, slog.New(slog.NewTextHandler(&buf, nil)), WithLogPath(FullPath))
	r := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/items?secret=1", nil)
	r.Header.Set(TokenHeader, sign(t, tokenOpts{}))
	h.ServeHTTP(httptest.NewRecorder(), r)
	out := buf.String()
	if !strings.Contains(out, "path=/api/items") || strings.Contains(out, "secret") {
		t.Errorf("want the full path and no query:\n%s", out)
	}
}

func TestRedactPath(t *testing.T) {
	for in, want := range map[string]string{
		"/": "/", "": "/", "/Skin/Case": "/(page)", "/index.md": "/(page)",
		"/.fs/Skin/Case.md": "/.fs", "/.config": "/.config", "/.ping": "/.ping",
		"/.client/app.js": "/.client",
	} {
		if got := RedactPath(in); got != want {
			t.Errorf("RedactPath(%q) = %q, want %q", in, got, want)
		}
	}
}

// Access lets a request through on the owner's cookie whatever site sent
// it, so the proxy refuses a cross-site write itself.
func TestProxyRefusesCrossSiteWrite(t *testing.T) {
	h, got := newProxy(t, true)
	cases := []struct {
		name, method string
		hdr          map[string]string
		want         int
	}{
		{"same-origin save", http.MethodPut, map[string]string{"Sec-Fetch-Site": "same-origin"}, http.StatusOK},
		{"same-origin post", http.MethodPost, map[string]string{"Origin": "https://notes.example.com"}, http.StatusOK},
		{"cross-site post", http.MethodPost, map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		{"same-site post", http.MethodPost, map[string]string{"Sec-Fetch-Site": "same-site"}, http.StatusForbidden},
		{"foreign origin", http.MethodPost, map[string]string{"Origin": "https://evil.example"}, http.StatusForbidden},
		{"cross-site read", http.MethodGet, map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusOK},
	}
	for _, c := range cases {
		*got = seen{}
		r := httptest.NewRequest(c.method, "https://notes.example.com/.fs/Skin/Case.md", strings.NewReader("{}"))
		r.Header.Set(TokenHeader, sign(t, tokenOpts{}))
		for k, v := range c.hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s: status %d, want %d", c.name, w.Code, c.want)
		}
		if reached := got.path != ""; reached != (c.want == http.StatusOK) {
			t.Errorf("%s: reached upstream = %v", c.name, reached)
		}
	}
}
