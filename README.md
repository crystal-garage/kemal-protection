# kemal-protection

[![CI](https://github.com/crystal-garage/kemal-protection/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/crystal-garage/kemal-protection/actions/workflows/ci.yml)
[![GitHub release](https://img.shields.io/github/release/crystal-garage/kemal-protection.svg)](https://github.com/crystal-garage/kemal-protection/releases)
[![License](https://img.shields.io/github/license/crystal-garage/kemal-protection.svg)](https://github.com/crystal-garage/kemal-protection/blob/main/LICENSE)

Protection for [Kemal](https://kemalcr.com) apps, in the spirit of Rack::Protection: one
handler for each protection, added with `use`.

It has two kinds of handlers:

- **Security headers.** Each handler builds its header once, when the app starts, and raises
  `Kemal::Protection::Error` for a value that would break the header, such as an unknown
  directive, a line break or a separator.
- **Request checks.** Each one refuses a request that fails it: `403 Forbidden`, and a warning
  in the log (`kemal.protection`) with the reason.

## Installation

1. Add the dependency to your `shard.yml`:

   ```yaml
   dependencies:
     kemal-protection:
       github: crystal-garage/kemal-protection
   ```

2. Run `shards install`

## Usage

```crystal
require "kemal"
require "kemal-protection"

use Kemal::Protection::ContentSecurityPolicy.new({
  "default-src"     => ["'self'"],
  "object-src"      => ["'none'"],
  "frame-ancestors" => ["'none'"],
  "base-uri"        => ["'none'"],
  "form-action"     => ["'self'"],
})
use Kemal::Protection::FrameOptions.new(:deny)
use Kemal::Protection::NoSniff.new
use Kemal::Protection::ReferrerPolicy.new("same-origin")
use Kemal::Protection::CrossOrigin.new
use Kemal::Protection::PermissionsPolicy.new
use Kemal::Protection::StrictTransport.new

Kemal.run
```

| Handler | Header | Default |
|---|---|---|
| `ContentSecurityPolicy.new(policy, report_only: false)` | `Content-Security-Policy` (or `-Report-Only`) | none: give the directives |
| `FrameOptions.new(option)` | `X-Frame-Options` | `:deny`; or `:same_origin` |
| `NoSniff.new` | `X-Content-Type-Options` | `nosniff` |
| `ReferrerPolicy.new(policy)` | `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `CrossOrigin.new(opener:, resource:, embedder:)` | `Cross-Origin-Opener-Policy`, `-Resource-Policy`, `-Embedder-Policy` | `same-origin`, `same-origin`, not set |
| `PermissionsPolicy.new(features)` | `Permissions-Policy` | `camera=(), geolocation=(), microphone=()` |
| `StrictTransport.new(max_age:, include_subdomains:, preload:)` | `Strict-Transport-Security` | `max-age=31536000`, HTTPS requests only |

### Request checks

```crystal
use Kemal::Protection::HostAuthorization.new(["example.com", ".example.com", "localhost"])
use Kemal::Protection::IpSpoofing.new
use Kemal::Protection::HttpOrigin.new
```

| Handler | Refuses |
|---|---|
| `HttpOrigin.new(permitted_origins: [] of String, same_site: false)` | a POST, PUT, PATCH or DELETE from a page of another site. `Sec-Fetch-Site` decides when the browser sends it; otherwise `Origin` must be the request's own origin. A request with neither, such as one from curl, passes. |
| `HostAuthorization.new(hosts)` | a `Host` or `X-Forwarded-Host` that is not in the list (DNS rebinding, forged links). A name that starts with `.` also allows its subdomains; a `Regex` must match the whole host name; ports are ignored. |
| `IpSpoofing.new` | a request whose `Client-IP` or `X-Real-IP` is not in `X-Forwarded-For` |

`HttpOrigin` is a second line of defense against CSRF. Keep your form tokens.

To answer a refused request in another way, give a block to `on_reject`:

```crystal
check = Kemal::Protection::HostAuthorization.new(["example.com"])
check.on_reject do |env, reason|
  env.response.status_code = 421
  env.response.print "Unknown host"
end
use check
```

### Paths with dot segments

`PathTraversal.new` removes `.` and `..` segments, also percent-encoded ones, from the request
path before the route runs: `/files/../admin` becomes `/admin`. Add it before the other
handlers. Kemal's static file handler already redirects such paths, so `PathTraversal` only
matters when you turn static files off with `serve_static false`.

### A header for one route

The handlers run before the route, so a route can set its own header:

```crystal
STRICT_CSP = Kemal::Protection::ContentSecurityPolicy.build({
  "default-src" => ["'none'"],
  "sandbox"     => [] of String,
})

get "/files/:id" do |env|
  env.response.headers["Content-Security-Policy"] = STRICT_CSP
  # ...
end
```

### HTTPS behind a proxy

`StrictTransport` sends the header only when `X-Forwarded-Proto` is `https`, as RFC 6797
asks. Use it only when a proxy sets that header and clients can not reach Kemal directly.
When the proxy sends HSTS itself, leave this handler out.

### Static files

Kemal serves the files in `public/` before the `use` handlers run, so these headers do not
reach them. Kemal sends `X-Content-Type-Options: nosniff` for static files itself; the other
headers only act on HTML pages.

## Development

```sh
shards install
crystal spec
```

## Contributing

1. Fork it (<https://github.com/crystal-garage/kemal-protection/fork>)
2. Create your feature branch (`git checkout -b my-new-feature`)
3. Commit your changes (`git commit -am 'Add some feature'`)
4. Push to the branch (`git push origin my-new-feature`)
5. Create a new Pull Request

## Contributors

- [Anton Maminov](https://github.com/mamantoha) - creator and maintainer
