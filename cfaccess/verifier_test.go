package cfaccess

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	testIssuer = "https://team.cloudflareaccess.com"
	testAud    = "aud-tag-123"
	testEmail  = "me@example.com"
)

var (
	keyOnce sync.Once
	keyA    *rsa.PrivateKey
	keyB    *rsa.PrivateKey
)

func testKeys(t *testing.T) (*rsa.PrivateKey, *rsa.PrivateKey) {
	t.Helper()
	keyOnce.Do(func() {
		var err error
		if keyA, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
		if keyB, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
	})
	return keyA, keyB
}

// certsServer serves a JWKS whose contents and health tests can change.
type certsServer struct {
	*httptest.Server
	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	fail    bool
	fetches atomic.Int32
}

func newCertsServer(t *testing.T, keys map[string]*rsa.PublicKey) *certsServer {
	cs := &certsServer{keys: keys}
	cs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cs.fetches.Add(1)
		cs.mu.Lock()
		defer cs.mu.Unlock()
		if cs.fail {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		var doc struct {
			Keys []map[string]string `json:"keys"`
		}
		for kid, k := range cs.keys {
			doc.Keys = append(doc.Keys, map[string]string{
				"kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig",
				"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
			})
		}
		json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(cs.Close)
	return cs
}

func (cs *certsServer) set(keys map[string]*rsa.PublicKey, fail bool) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.keys, cs.fail = keys, fail
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// fakeClock is a settable clock for the refresh-gap logic.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newTestVerifier(t *testing.T, cs *certsServer, load bool) (*Verifier, *fakeClock) {
	t.Helper()
	v, err := newVerifier(testIssuer, cs.URL, testAud, []string{" Me@Example.com "}, cs.Client(), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	clk := &fakeClock{t: time.Now()}
	v.now = clk.now
	if load {
		if err := v.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	return v, clk
}

type tokenOpts struct {
	key    *rsa.PrivateKey
	kid    string
	iss    string
	aud    string
	email  string
	exp    time.Time
	noExp  bool
	method jwt.SigningMethod
}

func sign(t *testing.T, o tokenOpts) string {
	t.Helper()
	a, _ := testKeys(t)
	if o.key == nil {
		o.key = a
	}
	if o.kid == "" {
		o.kid = "kid-a"
	}
	if o.iss == "" {
		o.iss = testIssuer
	}
	if o.aud == "" {
		o.aud = testAud
	}
	if o.email == "" {
		o.email = testEmail
	}
	if o.exp.IsZero() {
		o.exp = time.Now().Add(time.Hour)
	}
	c := claims{Email: o.email, RegisteredClaims: jwt.RegisteredClaims{
		Issuer: o.iss, Audience: jwt.ClaimStrings{o.aud}, IssuedAt: jwt.NewNumericDate(time.Now()),
	}}
	if !o.noExp {
		c.ExpiresAt = jwt.NewNumericDate(o.exp)
	}
	m := o.method
	if m == nil {
		m = jwt.SigningMethodRS256
	}
	tok := jwt.NewWithClaims(m, c)
	tok.Header["kid"] = o.kid
	var key any = o.key
	switch m {
	case jwt.SigningMethodHS256:
		key = []byte("shared-secret")
	case jwt.SigningMethodNone:
		key = jwt.UnsafeAllowNoneSignatureType
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestVerify(t *testing.T) {
	a, b := testKeys(t)
	cs := newCertsServer(t, map[string]*rsa.PublicKey{"kid-a": &a.PublicKey})
	v, _ := newTestVerifier(t, cs, true)

	email, err := v.Verify(sign(t, tokenOpts{}))
	if err != nil || email != testEmail {
		t.Fatalf("good token: email=%q err=%v", email, err)
	}
	if _, err := v.Verify(sign(t, tokenOpts{email: "ME@example.COM"})); err != nil {
		t.Fatalf("email case must not matter: %v", err)
	}

	bad := map[string]tokenOpts{
		"wrong audience":  {aud: "other-app"},
		"wrong issuer":    {iss: "https://evil.cloudflareaccess.com"},
		"expired":         {exp: time.Now().Add(-time.Hour)},
		"no expiry":       {noExp: true},
		"HS256":           {method: jwt.SigningMethodHS256},
		"alg none":        {method: jwt.SigningMethodNone},
		"wrong key":       {key: b},
		"not allowlisted": {email: "someone@example.com"},
		"no kid match":    {kid: "kid-zzz"},
	}
	for name, o := range bad {
		if _, err := v.Verify(sign(t, o)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := v.Verify("not-a-jwt"); err == nil {
		t.Error("garbage: accepted")
	}
	// Within the leeway an just-expired token still passes.
	if _, err := v.Verify(sign(t, tokenOpts{exp: time.Now().Add(-10 * time.Second)})); err != nil {
		t.Errorf("within leeway: %v", err)
	}
}

func TestVerifyBeforeKeysLoaded(t *testing.T) {
	a, _ := testKeys(t)
	cs := newCertsServer(t, map[string]*rsa.PublicKey{"kid-a": &a.PublicKey})
	v, _ := newTestVerifier(t, cs, false)
	if _, err := v.Verify(sign(t, tokenOpts{})); err != ErrNoKeys {
		t.Fatalf("got %v, want ErrNoKeys", err)
	}
}

func TestUnknownKidRefreshesRateLimited(t *testing.T) {
	a, b := testKeys(t)
	cs := newCertsServer(t, map[string]*rsa.PublicKey{"kid-a": &a.PublicKey})
	v, clk := newTestVerifier(t, cs, true)

	// Cloudflare rotates to kid-b. Right after a fetch, the gap blocks a refetch.
	cs.set(map[string]*rsa.PublicKey{"kid-a": &a.PublicKey, "kid-b": &b.PublicKey}, false)
	tok := sign(t, tokenOpts{key: b, kid: "kid-b"})
	before := cs.fetches.Load()
	if _, err := v.Verify(tok); err == nil {
		t.Fatal("accepted inside the refresh gap")
	}
	if got := cs.fetches.Load() - before; got != 0 {
		t.Fatalf("fetched %d times inside the gap", got)
	}

	clk.add(minRefreshGap + time.Second)
	if _, err := v.Verify(tok); err != nil {
		t.Fatalf("after gap: %v", err)
	}
	if got := cs.fetches.Load() - before; got != 1 {
		t.Fatalf("fetched %d times, want 1", got)
	}

	// A burst of forged kids triggers at most one fetch per gap.
	clk.add(minRefreshGap + time.Second)
	before = cs.fetches.Load()
	for i := range 20 {
		v.Verify(sign(t, tokenOpts{kid: "forged-" + strings.Repeat("x", i)}))
	}
	if got := cs.fetches.Load() - before; got != 1 {
		t.Fatalf("forged kids caused %d fetches, want 1", got)
	}
}

func TestRefreshFailureKeepsKeys(t *testing.T) {
	a, _ := testKeys(t)
	cs := newCertsServer(t, map[string]*rsa.PublicKey{"kid-a": &a.PublicKey})
	v, _ := newTestVerifier(t, cs, true)
	cs.set(nil, true)
	if err := v.Refresh(context.Background()); err == nil {
		t.Fatal("refresh against a failing server succeeded")
	}
	if _, err := v.Verify(sign(t, tokenOpts{})); err != nil {
		t.Fatalf("old keys dropped: %v", err)
	}
	cs.set(map[string]*rsa.PublicKey{}, false) // empty key set is also a failure
	if err := v.Refresh(context.Background()); err == nil {
		t.Fatal("empty key set accepted")
	}
	if _, err := v.Verify(sign(t, tokenOpts{})); err != nil {
		t.Fatalf("old keys dropped after empty set: %v", err)
	}
}

func TestNewValidation(t *testing.T) {
	cases := []struct {
		team, aud string
		emails    []string
	}{
		{"", testAud, []string{testEmail}},
		{"https://team.cloudflareaccess.com", testAud, []string{testEmail}},
		{"team.cloudflareaccess.com/x", testAud, []string{testEmail}},
		{"team.cloudflareaccess.com", "", []string{testEmail}},
		{"team.cloudflareaccess.com", testAud, nil},
		{"team.cloudflareaccess.com", testAud, []string{" , "}},
	}
	for _, c := range cases {
		if _, err := New(c.team, c.aud, c.emails, quietLog()); err == nil {
			t.Errorf("New(%q, %q, %q) accepted", c.team, c.aud, c.emails)
		}
	}
	v, err := New(" Team.CloudflareAccess.com ", testAud, []string{testEmail}, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	if v.issuer != testIssuer || v.certsURL != testIssuer+"/cdn-cgi/access/certs" {
		t.Errorf("issuer=%q certs=%q", v.issuer, v.certsURL)
	}
}

func TestRSAKeyRejectsWeakKeys(t *testing.T) {
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	n := base64.RawURLEncoding.EncodeToString(small.N.Bytes())
	if _, err := rsaKey(n, "AQAB"); err == nil {
		t.Error("1024-bit key accepted")
	}
	a, _ := testKeys(t)
	n = base64.RawURLEncoding.EncodeToString(a.N.Bytes())
	if _, err := rsaKey(n, "AQ"); err == nil { // e = 1
		t.Error("e=1 accepted")
	}
}

// One key in the set that does not parse is skipped; the good keys load.
func TestRefreshSkipsBadKey(t *testing.T) {
	a, _ := testKeys(t)
	weak := &rsa.PublicKey{N: big.NewInt(99991), E: 65537}
	cs := newCertsServer(t, map[string]*rsa.PublicKey{"kid-a": &a.PublicKey, "bad": weak})
	v, _ := newTestVerifier(t, cs, false)
	if err := v.Refresh(context.Background()); err != nil {
		t.Fatalf("refresh with one bad key: %v", err)
	}
	if _, err := v.Verify(sign(t, tokenOpts{})); err != nil {
		t.Fatalf("token signed by the good key: %v", err)
	}
	cs.set(map[string]*rsa.PublicKey{"bad": weak}, false)
	if err := v.Refresh(context.Background()); err == nil {
		t.Fatal("refresh with only a bad key succeeded")
	}
}

// runVerifier starts Run with a short schedule and stops it at cleanup,
// checking that it returns once its context ends.
func runVerifier(t *testing.T, v *Verifier, every time.Duration) {
	t.Helper()
	v.refreshEvery, v.retryFirst, v.retryMax = every, 5*time.Millisecond, 20*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { v.Run(ctx); close(stopped) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-stopped:
		case <-time.After(2 * time.Second):
			t.Error("Run did not return after its context ended")
		}
	})
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// Run retries until the first fetch works, then refreshes on schedule.
func TestRunLoadsThenRefreshes(t *testing.T) {
	a, b := testKeys(t)
	cs := newCertsServer(t, map[string]*rsa.PublicKey{"kid-a": &a.PublicKey})
	cs.set(map[string]*rsa.PublicKey{"kid-a": &a.PublicKey}, true)
	v, _ := newTestVerifier(t, cs, false)
	runVerifier(t, v, 50*time.Millisecond)

	waitFor(t, "two failed first fetches", func() bool { return cs.fetches.Load() >= 2 })
	if v.Ready() {
		t.Fatal("ready while the certs endpoint fails")
	}
	cs.set(map[string]*rsa.PublicKey{"kid-a": &a.PublicKey}, false)
	waitFor(t, "the first load", v.Ready)

	// A scheduled refresh picks up a rotated key set: kid-a removed.
	cs.set(map[string]*rsa.PublicKey{"kid-b": &b.PublicKey}, false)
	waitFor(t, "the scheduled refresh", func() bool {
		v.mu.RLock()
		defer v.mu.RUnlock()
		return v.keys["kid-b"] != nil && v.keys["kid-a"] == nil
	})
}

// After a failed scheduled refresh, Run retries soon, not an hour later.
func TestRunRetriesSoonAfterFailedRefresh(t *testing.T) {
	a, _ := testKeys(t)
	cs := newCertsServer(t, map[string]*rsa.PublicKey{"kid-a": &a.PublicKey})
	v, _ := newTestVerifier(t, cs, false)
	runVerifier(t, v, 300*time.Millisecond)
	waitFor(t, "the first load", v.Ready)
	n := cs.fetches.Load()
	cs.set(map[string]*rsa.PublicKey{"kid-a": &a.PublicKey}, true)
	waitFor(t, "the failed scheduled refresh", func() bool { return cs.fetches.Load() > n })
	failedAt := cs.fetches.Load()
	time.Sleep(100 * time.Millisecond) // a third of the refresh interval
	if got := cs.fetches.Load() - failedAt; got < 3 {
		t.Fatalf("%d retries within 100 ms of a failed refresh; want a quick backoff", got)
	}
	if !v.Ready() {
		t.Fatal("a failed refresh dropped the current keys")
	}
}
