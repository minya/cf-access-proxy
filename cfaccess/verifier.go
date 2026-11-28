// Package cfaccess checks Cloudflare Access tokens and puts that check in
// front of an upstream that has no login of its own.
//
// Cloudflare Access adds a signed JWT to every request it lets through, in
// the Cf-Access-Jwt-Assertion header. Checking it here means a request that
// reached the upstream some other way than through Access (a tunnel route to
// the wrong service, a published port) is refused instead of served.
package cfaccess

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// ErrNoKeys means the signing keys have never been fetched, so no token can
// be checked yet. The handler answers 503 rather than letting anything pass.
var ErrNoKeys = errors.New("cfaccess: signing keys not loaded yet")

const (
	refreshEvery   = time.Hour        // Cloudflare rotates keys every few weeks
	minRefreshGap  = time.Minute      // unknown kid can force a fetch this often
	fetchTimeout   = 10 * time.Second // per certs request
	maxCertsBody   = 1 << 20
	clockLeeway    = 30 * time.Second
	retryFirst     = 2 * time.Second // while no keys have loaded yet
	retryMax       = time.Minute
	unknownKidWait = 5 * time.Second
)

// Verifier checks Access JWTs for one Access application.
type Verifier struct {
	issuer   string // https://<team>.cloudflareaccess.com
	certsURL string
	audience string
	allowed  map[string]bool // lowercased emails
	client   *http.Client
	log      *slog.Logger
	now      func() time.Time

	// Run's schedule: the refresh interval, and the backoff after a failed
	// fetch (the constants of the same names; tests shorten them).
	refreshEvery, retryFirst, retryMax time.Duration

	mu        sync.RWMutex
	keys      map[string]*rsa.PublicKey // by kid; nil until the first fetch
	refreshMu sync.Mutex                // one fetch at a time
	lastFetch time.Time                 // last attempt, success or not
}

// New returns a Verifier for the Access team domain (a bare host such as
// "myteam.cloudflareaccess.com"), the application's AUD tag, and the emails
// allowed in. All three are required: an empty allowlist would refuse
// everyone, so it is a configuration error rather than a silent lockout.
func New(teamDomain, audience string, emails []string, log *slog.Logger) (*Verifier, error) {
	team := strings.ToLower(strings.TrimSpace(teamDomain))
	if team == "" || strings.ContainsAny(team, "/:@?# ") {
		return nil, fmt.Errorf("cfaccess: team domain %q must be a bare host name, like myteam.cloudflareaccess.com", teamDomain)
	}
	issuer := "https://" + team
	return newVerifier(issuer, issuer+"/cdn-cgi/access/certs", audience, emails, &http.Client{Timeout: fetchTimeout}, log)
}

func newVerifier(issuer, certsURL, audience string, emails []string, client *http.Client, log *slog.Logger) (*Verifier, error) {
	audience = strings.TrimSpace(audience)
	if audience == "" {
		return nil, errors.New("cfaccess: audience (the Access application's AUD tag) is required")
	}
	allowed := map[string]bool{}
	for _, e := range emails {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		local, domain, ok := strings.Cut(e, "@")
		if !ok || local == "" || domain == "" || strings.ContainsAny(e, ", ;") {
			return nil, fmt.Errorf("cfaccess: allowed email %q is not an email address", e)
		}
		allowed[e] = true
	}
	if len(allowed) == 0 {
		return nil, errors.New("cfaccess: at least one allowed email is required")
	}
	return &Verifier{
		issuer: issuer, certsURL: certsURL, audience: audience, allowed: allowed,
		client: client, log: log, now: time.Now,
		refreshEvery: refreshEvery, retryFirst: retryFirst, retryMax: retryMax,
	}, nil
}

// Run keeps the signing keys fresh until ctx ends: it refreshes every hour,
// and after a failed fetch it retries with a backoff (2 s doubling to 1 min),
// before the first load and after it alike. A failed refresh keeps the
// current keys, but a key that Cloudflare removed should not stay trusted
// for another hour because of one failed fetch.
func (v *Verifier) Run(ctx context.Context) {
	wait := time.Duration(0)
	retry := v.retryFirst
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		err := v.Refresh(ctx)
		if err == nil {
			wait, retry = v.refreshEvery, v.retryFirst
			continue
		}
		if ctx.Err() != nil {
			return
		}
		if v.Ready() {
			v.log.Warn("cfaccess: key refresh failed, keeping the current keys", "err", err, "retry_in", retry)
		} else {
			v.log.Error("cfaccess: cannot load signing keys; refusing all requests until this works", "err", err, "retry_in", retry)
		}
		wait = retry
		retry = min(retry*2, v.retryMax)
	}
}

// Ready reports whether signing keys have been loaded.
func (v *Verifier) Ready() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.keys != nil
}

// Refresh fetches the signing keys. On failure the current keys stay.
func (v *Verifier) Refresh(ctx context.Context) error {
	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()
	return v.refreshLocked(ctx)
}

func (v *Verifier) refreshLocked(ctx context.Context) error {
	v.lastFetch = v.now()
	keys, err := v.fetch(ctx)
	if err != nil {
		return err
	}
	v.mu.Lock()
	v.keys = keys
	v.mu.Unlock()
	return nil
}

type jwk struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (v *Verifier) fetch(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.certsURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch certs: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch certs: HTTP %d", resp.StatusCode)
	}
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxCertsBody)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode certs: %w", err)
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range doc.Keys {
		if k.Kty != "RSA" || k.Kid == "" {
			continue
		}
		pub, err := rsaKey(k.N, k.E)
		if err != nil {
			// Skip it: one bad key must not keep the good ones out. A token
			// signed with it fails as an unknown key id.
			v.log.Warn("cfaccess: skipping a signing key that does not parse", "kid", k.Kid, "err", err)
			continue
		}
		keys[k.Kid] = pub
	}
	if len(keys) == 0 {
		return nil, errors.New("certs: no usable RSA keys in response")
	}
	return keys, nil
}

func rsaKey(n64, e64 string) (*rsa.PublicKey, error) {
	nb, err := base64.RawURLEncoding.DecodeString(n64)
	if err != nil {
		return nil, fmt.Errorf("modulus: %w", err)
	}
	eb, err := base64.RawURLEncoding.DecodeString(e64)
	if err != nil {
		return nil, fmt.Errorf("exponent: %w", err)
	}
	n := new(big.Int).SetBytes(nb)
	e := new(big.Int).SetBytes(eb)
	if n.BitLen() < 2048 {
		return nil, fmt.Errorf("modulus is %d bits, want at least 2048", n.BitLen())
	}
	if !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 {
		return nil, errors.New("exponent out of range")
	}
	return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
}

// key returns the key for kid. An unknown kid forces one fetch (keys may have
// just rotated), at most once per minGap so forged kids cannot hammer
// Cloudflare.
func (v *Verifier) key(kid string) (*rsa.PublicKey, error) {
	v.mu.RLock()
	keys := v.keys
	k := keys[kid]
	v.mu.RUnlock()
	if keys == nil {
		return nil, ErrNoKeys
	}
	if k != nil {
		return k, nil
	}
	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()
	v.mu.RLock()
	k = v.keys[kid] // another request may have refreshed meanwhile
	v.mu.RUnlock()
	if k != nil {
		return k, nil
	}
	if v.now().Sub(v.lastFetch) < minRefreshGap {
		return nil, fmt.Errorf("unknown key id %q", kid)
	}
	ctx, cancel := context.WithTimeout(context.Background(), unknownKidWait)
	defer cancel()
	if err := v.refreshLocked(ctx); err != nil {
		v.log.Warn("cfaccess: refresh for unknown key id failed", "kid", kid, "err", err)
	}
	v.mu.RLock()
	k = v.keys[kid]
	v.mu.RUnlock()
	if k == nil {
		return nil, fmt.Errorf("unknown key id %q", kid)
	}
	return k, nil
}

type claims struct {
	jwt.RegisteredClaims
	Email string `json:"email"`
}

// Verify checks token and returns the email it was issued to.
func (v *Verifier) Verify(token string) (string, error) {
	if !v.Ready() {
		return "", ErrNoKeys
	}
	var c claims
	_, err := jwt.ParseWithClaims(token, &c, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("token has no key id")
		}
		return v.key(kid)
	},
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer(v.issuer),
		jwt.WithAudience(v.audience),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(clockLeeway),
		jwt.WithTimeFunc(v.now),
	)
	if err != nil {
		if errors.Is(err, ErrNoKeys) {
			return "", ErrNoKeys
		}
		return "", err
	}
	email := strings.ToLower(strings.TrimSpace(c.Email))
	if email == "" {
		return "", errors.New("token has no email (service token?)")
	}
	if !v.allowed[email] {
		return email, fmt.Errorf("email %q is not on the allowlist", email)
	}
	return email, nil
}
