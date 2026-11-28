# cf-access-proxy

A reverse proxy that checks the Cloudflare Access token on every request
and forwards only the good ones to an upstream that has no login of its own.

Cloudflare Access adds a signed JWT to each request it lets through, in the
`Cf-Access-Jwt-Assertion` header. The proxy verifies it, so a request that
reaches the upstream some other way (a tunnel route pointing at the wrong
service, a published port) is refused instead of served.

## What it checks

- RS256 signature against the team's keys from
  `https://<team>/cdn-cgi/access/certs` (refreshed hourly; an unknown key id
  forces one rate-limited refetch, for rotations). RSA keys under 2048 bits
  are ignored.
- Issuer `https://<team>`, audience = the Access application's AUD tag,
  expiry required (30 s clock leeway).
- The token's email is on `ALLOWED_EMAILS`, on top of the Access policy.
  Service tokens (no email) are refused.
- Writes (any method but GET, HEAD, OPTIONS) must be same-origin: Access adds
  its token to any request carrying the `CF_Authorization` cookie, whatever
  site made the browser send it.

Missing token: 401. Bad token: 403. Keys not loaded yet: 503 for everything.
The token header and the `CF_Authorization` cookie are not passed upstream.

## Configuration

| Variable | Required | Meaning |
|---|---|---|
| `CF_TEAM_DOMAIN` | yes | Zero Trust team domain, e.g. `myteam.cloudflareaccess.com` |
| `CF_ACCESS_AUD` | yes | The Access application's "Application Audience (AUD) Tag" |
| `ALLOWED_EMAILS` | yes | Comma-separated emails let through |
| `UPSTREAM_URL` | yes | `http(s)://host:port` of the upstream |
| `LISTEN_ADDR` | no | Default `0.0.0.0:8080` |
| `LOG_PATHS` | no | `redacted` (default): only a dot-prefixed first segment, else `/(page)`; `full`: the whole path. Query strings are never logged. |

`/healthz` is served on `127.0.0.1:8081` only (200 once the keys are
loaded); `cf-access-proxy healthcheck` queries it for Docker's health check.

## Use with Docker Compose

Build it from a checkout next to your project:

```yaml
services:
  cf-access-proxy:
    build: ../cf-access-proxy
    restart: unless-stopped
    environment:
      - CF_TEAM_DOMAIN
      - CF_ACCESS_AUD
      - ALLOWED_EMAILS
      - UPSTREAM_URL=http://app:3000
    read_only: true
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
```

Point the tunnel's Public Hostname at `http://cf-access-proxy:8080`, and keep
the upstream on a network that cloudflared cannot reach directly.

## Use as a library

```go
import "github.com/minya/cf-access-proxy/cfaccess"

v, err := cfaccess.New(teamDomain, aud, emails, log)
go v.Run(ctx) // loads and refreshes the signing keys
h := cfaccess.Handler(v, upstreamURL, log, cfaccess.WithLogPath(cfaccess.FullPath))
```

`Verifier.Verify(token)` alone checks a token and returns its email, for
servers that want the check without the proxy.
