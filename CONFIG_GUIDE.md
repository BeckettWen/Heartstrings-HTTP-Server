# Heartstrings Configuration User Guide

`heartstrings_server_release` is a fully config-driven server. Every port, protocol, post-quantum encryption setting, TLS certificate, and routing rule is defined in a custom, non-JSON config file (`heartstrings.conf`).

---

## 1. Folder Structure & Running the Server

By default, `heartstrings_server_release` automatically loads `heartstrings.conf` from **the same folder as the executable**:

```text
build/
├── heartstrings_server_release
├── heartstrings.conf
├── certs/               # optional, required when protocol=https
│   ├── cert.pem
│   └── key.pem
└── www/                 # your static files
    ├── index.html
    ├── about.html
    ├── blog.html
    └── static/
        ├── index.html
        └── app.js
```

Start the server with no arguments to use the sibling `heartstrings.conf`:

```sh
./build/heartstrings_server_release
```

Or point to a custom config file explicitly:

```sh
./build/heartstrings_server_release /path/to/my.conf
# or
./build/heartstrings_server_release --config=/path/to/my.conf
```

> **Path resolution:** Relative paths in the config (`www/index.html`, `certs/cert.pem`, etc.) are resolved relative to the directory containing the config file. Absolute paths are used as-is.

---

## 2. Config File Syntax

Each server instance is defined inside a `config <name> ... :: econfig` block:

```text
# Comments start with # and run to the end of the line.

config main
:: protocol=http
:: post_quantum=off
:: port=35894
:: domain=localhost
:: rules(
    "@"          => "www/index.html",
    "/about"     => "www/about.html",
    "/static/*"  => "www/static",
    "blog"       => "www/blog.html",
    "docs/guide" => "www/guide.html"
)
:: econfig
```

### Syntax rules
- **Whitespace & newlines are flexible** — both multi-line and single-line blocks are valid:
  ```text
  config main :: protocol=http :: port=8080 :: domain=localhost :: rules( "@" => "www/index.html" ) :: econfig
  ```
- **Multiple blocks per file** — you can define multiple `config <name> ... :: econfig` blocks in one file (e.g., an HTTP server and an HTTPS server running concurrently). Each block must have a unique `<name>`.
- **Quotes & escapes** — double-quoted strings (`"..."`) support `\"`, `\\`, `\n`, `\r`, and `\t`. Unquoted bare values work for simple tokens (`8080`, `localhost`, `https`, `on`).
- **Trailing commas** — allowed inside `rules(...)`.

---

## 3. Directive Reference

| Directive | Required | Values | Description |
| --- | --- | --- | --- |
| `port` | **Yes** | `1`–`65535` | TCP port to listen on. |
| `protocol` | No | `http`, `https` | Transport protocol. Defaults to `https` if `tls_cert`/`tls_key` are set, otherwise `http`. |
| `post_quantum` (alias `pqc`) | No | `on`, `off`, `true`, `false`, `1`, `0` | Enables hybrid Post-Quantum TLS (`X25519MLKEM768`) when `protocol=https`, and enables OHTTP when `pq_module` is set. Defaults to `off` (unless `pq_module` is provided). |
| `domain` | Conditional | Hostname (e.g. `example.com`, `localhost`) | Base domain for host/subdomain matching. Required if any rule uses `@` or a subdomain. Case-insensitive; trailing `.` is stripped. |
| `tls_cert` | For `https` | File path | PEM certificate chain file. |
| `tls_key` | For `https` | File path | PEM private key file. |
| `client_ca` | No | File path | CA bundle for verifying client certificates (mTLS). |
| `require_client_cert` | No | `true`/`false`/`on`/`off` | Require clients to present a valid certificate signed by `client_ca`. |
| `pq_module` | For OHTTP | File path | Path to `libheartstrings_post_quantum.dylib` / `.so` / `.dll`. |
| `pq_route` | No | Absolute path | OHTTP encrypted POST endpoint path (default: `/secure`). |
| `max_connections` | No | Positive integer | Maximum concurrent connections (default: `128`). |
| `memory_budget` | No | Positive integer (bytes) | Global payload memory budget shared across all connections (default: `536870912` / 512 MiB). |
| `bind` (alias `bind_address`) | No | IPv4 or IPv6 literal | Network interface to bind (e.g. `"127.0.0.1"`, `"::1"`, `"0.0.0.0"`). Defaults to dual-stack `::` with IPv4 fallback. |
| `request_timeout_ms` | No | Positive integer (ms) | Maximum time to receive a complete HTTP request (default: `30000` / 30s). |
| `tls_handshake_timeout_ms` | No | Positive integer (ms) | Maximum time to complete a TLS handshake (default: `10000` / 10s). |
| `shutdown_timeout_ms` | No | Positive integer (ms) | Graceful drain period for in-flight requests on shutdown (default: `5000` / 5s). |
| `rate_limit` | No | Positive integer | Maximum successful requests per IP per window (default: `150`). |
| `rate_limit_window_s` | No | Positive integer (s) | Fixed rate-limit window duration in seconds (default: `15`). |
| `rate_limit_max_tracked_ips` | No | Positive integer | Maximum distinct IPs tracked per window to bound memory (default: `65536`). |
| `trusted_proxies` | No | Comma-separated IPs | Peer proxy IPs allowed to supply client IP via `X-Forwarded-For` (e.g. `"127.0.0.1,::1"`). |
| `access_log` | No | `"In memory"`, `"On disk"`, `"Off"` | Access logging destination (default: `"Off"`). `"In memory"` stores entries in a single pre-allocated FIFO ring chunk that evicts oldest entries on overflow. |
| `access_log_memory_bytes` | No | Positive integer `>= 20` | Size of the single in-memory log chunk in bytes when `access_log="In memory"` (default: `1048576` / 1 MiB). |
| `access_log_file` | No | File path | Log file path when `access_log="On disk"` (default: `"access.log"` next to config). |
| `log_format` | No | `text`, `json` | Access log record format (default: `text`). |
| `security_headers` | No | `on`, `off` | Emits `X-Content-Type-Options`, `X-Frame-Options`, and `Referrer-Policy` (default: `on`). |
| `hsts` | No | `on`, `off` | Emits `Strict-Transport-Security` on HTTPS responses (default: `off`). |
| `hsts_max_age` | No | Positive integer (s) | `max-age` value for `Strict-Transport-Security` (default: `31536000`). |
| `cache_control` | No | Header value string | `Cache-Control` header applied to static file responses (e.g. `"public, max-age=3600"`). |
| `health_route` | No | Absolute path | Enables a JSON health-check endpoint (e.g. `"/healthz"`). |
| `metrics_route` | No | Absolute path | Enables a Prometheus/OpenMetrics counters endpoint (e.g. `"/metrics"`). |
| `redirect_https_port` | No | `1`–`65535` | On HTTP blocks, redirects all requests with `308 Permanent Redirect` to HTTPS on the given port. |
| `error_page_404` / `error_page_500` | No | File path | Custom HTML file served for `404` or `500` responses instead of plain text. |
| `db_crud` | No | `on`, `off`, `true`, `false`, `1`, `0` | Enables server-side database CRUD endpoints for this block (default: `off`). |
| `db_backend` | No | `foundationdb` (alias `fdb`), `script`, `both` | Selects the CRUD backend when `db_crud=on` (default: `foundationdb`, using the bundled Apple FoundationDB runtime). |
| `db_route` | No | Absolute path | Base URL path for native FoundationDB CRUD endpoints (default: `"/api/db"`). |
| `fdb_cluster_file` | No | File path | Path to the FoundationDB `fdb.cluster` file (defaults to system default if omitted). |
| `fdb_library` | No | File path | Explicit path to `libfdb_c.dylib` / `.so`. Defaults to the bundled `<exe_dir>/foundationdb/lib/libfdb_c.dylib` before checking system paths. |
| `fdb_api_version` | No | Positive integer | FoundationDB C API version (default: `730`). |
| `fdb_key_prefix` | No | String | Namespace prefix automatically prepended to all FoundationDB keys (default: `"<config_name>/"`). |
| `fdb_timeout_ms` | No | Positive integer (ms) | Per-transaction FoundationDB timeout (default: `5000`). |
| `script_routes(...)` | For `script`/`both` | `"<METHOD> /path" => "<script>"` | Allowlisted preset CRUD scripts invoked via `stdin`/`stdout` pipes. |
| `script_crud_timeout_ms` | No | Positive integer (ms) | Max execution time per preset CRUD script call (default: `5000`). |
| `script_crud_max_output_bytes` | No | Positive integer (bytes) | Max `stdout` bytes captured from a preset CRUD script (default: `1048576` / 1 MiB). |
| `db_auth_token` | No | String or `"env:VAR"` | Optional Bearer token required on `Authorization: Bearer <token>` for CRUD endpoints. |
| `rules(...)` | Conditional | `"<key>" => "<target>"` entries | Routing table. Required unless `redirect_https_port` or `db_crud=on` is set. |

---

## 4. Protocol & Post-Quantum Encryption Modes

### Plain HTTP (no encryption)
```text
config plain
:: protocol=http
:: post_quantum=off
:: port=8080
:: domain=localhost
:: rules(
    "@" => "www/index.html"
)
:: econfig
```

### Classical HTTPS (TLS without post-quantum key exchange)
Uses classical curves (`X25519:P-256:P-384`) and explicitly disables `X25519MLKEM768`:
```text
config https_classical
:: protocol=https
:: post_quantum=off
:: port=8443
:: domain=localhost
:: tls_cert="certs/cert.pem"
:: tls_key="certs/key.pem"
:: rules(
    "@" => "www/index.html"
)
:: econfig
```

### Post-Quantum HTTPS (`X25519MLKEM768` + classical fallback)
With OpenSSL 3.5+, negotiates hybrid `X25519MLKEM768` in TLS 1.3 for modern browsers while falling back to `X25519:P-256:P-384`:
```text
config https_pqc
:: protocol=https
:: post_quantum=on
:: port=35894
:: domain=localhost
:: tls_cert="certs/cert.pem"
:: tls_key="certs/key.pem"
:: rules(
    "@" => "www/index.html"
)
:: econfig
```

### Post-Quantum HTTPS + Application-Layer OHTTP
Adds an encrypted OHTTP POST endpoint (`X-Wing: ML-KEM-768 + X25519`) alongside PQC TLS:
```text
config https_pqc_ohttp
:: protocol=https
:: post_quantum=on
:: port=35894
:: domain=localhost
:: tls_cert="certs/cert.pem"
:: tls_key="certs/key.pem"
:: pq_module="libheartstrings_post_quantum.dylib"
:: pq_route="/secure"
:: rules(
    "@" => "www/index.html"
)
:: econfig
```

---

## 5. Routing Rules (`rules(...)`)

Heartstrings **only serves routes explicitly declared in `rules(...)`**. Any unmatched host or URL path returns `404 Not Found`.

### Supported rule patterns (assuming `domain=example.com`)

| Rule in `rules(...)` | Matches `Host` | Matches URL Path | Serves |
| --- | --- | --- | --- |
| `"@" => "www/index.html"` | `example.com` | `/` | `www/index.html` |
| `"/about" => "www/about.html"` | `example.com` *(or any host if `domain` omitted)* | `/about`, `/about/` | `www/about.html` |
| `"/static/*" => "www/static"` | `example.com` *(or any host if `domain` omitted)* | `/static/...` | Files inside `www/static/` (`index.html` for `/static/`) |
| `"blog" => "www/blog.html"` | `blog.example.com` | `/` | `www/blog.html` |
| `"docs/guide" => "www/guide.html"` | `docs.example.com` | `/guide`, `/guide/` | `www/guide.html` |
| `"blog/assets/*" => "www/blog_assets"` | `blog.example.com` | `/assets/...` | Files inside `www/blog_assets/` |

> A target path ending in `/` (e.g. `"/static" => "www/static/"`) is also treated as a directory prefix rule.

### Matching behavior & security
- **Host normalization:** `Host` headers are matched case-insensitively with any `:port` or trailing `.` stripped.
- **Trailing slashes:** Exact URL path rules match both `/about` and `/about/`.
- **Query strings:** Ignored during route lookup (`/about?v=2` matches `/about`).
- **Lookup priority:**
  1. Exact host + path route
  2. Longest matching host + directory prefix
  3. Exact host-agnostic path route (when `domain` is omitted)
  4. Longest matching host-agnostic directory prefix
- **Path traversal protection:** Directory rules reject `..`, `.`, `\`, NUL bytes, percent-encoded traversal (`%2e`, `%2f`, `%5c`, `%00`), and any canonical path resolving outside the configured directory root.

---

## 6. Multi-Block Example (HTTP + Post-Quantum HTTPS)

```text
config http_site
:: protocol=http
:: post_quantum=off
:: port=8080
:: domain=localhost
:: rules(
    "@"         => "www/index.html",
    "/about"    => "www/about.html",
    "/static/*" => "www/static"
)
:: econfig

config https_site
:: protocol=https
:: post_quantum=on
:: port=8443
:: domain=localhost
:: tls_cert="certs/cert.pem"
:: tls_key="certs/key.pem"
:: rules(
    "@"         => "www/index.html",
    "/about"    => "www/about.html",
    "/static/*" => "www/static",
    "blog"      => "www/blog.html"
)
:: econfig
```

---

## 7. Common Validation Errors

- **`Config '...' is missing required 'port' directive`** — add `:: port=<1..65535>`.
- **`Config '...' with protocol=https requires both 'tls_cert' and 'tls_key'`** — provide both certificate and private key paths.
- **`Config '...' has post_quantum=on with protocol=http, which requires 'pq_module'`** — either switch to `protocol=https` or supply `pq_module`.
- **`Config '...' specifies 'pq_module' while post_quantum=off`** — set `post_quantum=on` or remove `pq_module`.
- **`Config '...' uses '@' / subdomain rule without a domain`** — add `:: domain=localhost` (or use path-only rules starting with `/`).
- **`Unexpected end of file before ':: econfig'`** — every `config <name>` block must end with `:: econfig`.
