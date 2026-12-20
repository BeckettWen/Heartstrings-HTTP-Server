# Heartstrings

**Sequential code:** X-18

Heartstrings is a C++23 HTTP/HTTPS server with a native macOS `kqueue` backend and a portable POSIX `poll` backend. It includes a self-written HTTP/1.x request parser and response serializer, a custom non-JSON config parser, host/subdomain and URL path routing, optional OpenSSL TLS with toggleable hybrid post-quantum key exchange (`X25519MLKEM768`), an optional Rust OHTTP post-quantum module, an embedded 1D-CNN connection pattern detector (`off`/`shadow`/`enforce`), server-side FoundationDB and allowlisted script CRUD gateways, and a bounded macOS task scheduler.

The overall project version is defined in [`ProjectVersionInfo.h`](ProjectVersionInfo.h) (currently **Alpenglow (Release)**), which is the single source of truth used by `ServerMain.cpp` at runtime. `Subsystems/VersionInfo.h` describes the subsystem version separately (**Selenium 10286 (Release)**); it is not the X-18 project version.

## Project layout

```text
Http_Handling/
  HttpParser.hpp              HTTP/1.x request parser
  HttpSerializer.h            HTTP/1.x response serializer
NetworkingCore/
  non_blocking_native.h       macOS HTTP/HTTPS server (kqueue) and in-project request storage
  PortableServer.hpp          Portable POSIX HTTP/HTTPS server (poll)
  ApplicationHandler.hpp      Host, URL path, directory-prefix, ETag/Range, and CRUD router & handler
  ConfigParser.hpp            Custom Option A config file parser (no JSON dependency)
  ConnectionMemoryBudget.hpp  Lazy per-connection payload memory budget
  FoundationDBGateway.hpp     Dynamic Apple FoundationDB CRUD gateway (libfdb_c)
  ScriptCrudGateway.hpp       Allowlisted preset CRUD script runner (posix_spawn + pipes)
  PostQuantumGateway.hpp      C++ bridge to the Rust OHTTP post-quantum module
  ServerMain.cpp              Standalone config-driven server executable (heartstrings_server_release)
  PlatformFileHandler.swift   macOS file-open and response-metadata implementation
  Heartstrings.hpp            Compiled, dependency-hiding C++ server API
  Heartstrings.cpp            Implementation of the compiled API
FoundationDB/
  fetch_foundationdb.sh       Helper to fetch bundled Apple FoundationDB runtime
PostQuantum/
  Cargo.toml                  Optional Rust OHTTP post-quantum library (X-Wing: ML-KEM-768 + X25519)
Subsystems/
  AccessLogger.hpp            In-memory FIFO ring buffer and on-disk (text/JSON) access logger
  ConnectionPatternGuard.hpp  Per-IP sliding-window connection pattern guard (off/shadow/enforce)
  IPRateLimiter.hpp           Per-IP bounded-LRU fixed-window rate limiter
  PatternDetector.hpp         Zero-dependency 1D-CNN connection anomaly classifier
  StateMachine.hpp            Connection state-machine subsystem
  ThreadPool.hpp              Queued task scheduler (persistent worker pool)
  VersionInfo.h               Subsystem version information
tests/
  config_parser_tests.cpp     Config parser and host/path routing unit tests
  core_bugfix_tests.cpp       Core regression and hardening unit tests
  db_crud_tests.cpp           FoundationDB and allowlisted script CRUD tests
  general_server_tests.cpp    End-to-end test for heartstrings_server_release + sibling config
  handler_tests.cpp           Application handler, access logger, and rate-limiter tests
  pattern_detection_tests.cpp 1D-CNN pattern detector and server shadow/enforce tests
  portable_server_tests.cpp   Portable POSIX server tests
  post_quantum_portable_tests.cpp  OHTTP post-quantum tests
  tier1_hardening_tests.cpp   Security hardening, TLS, proxy, and Range/ETag tests
  tests.cpp                   Xcode / macOS GoogleTest suite
  fixtures/                   TLS test certificates, pattern CNN weights, and config/www fixtures
CONFIG_GUIDE.md               Config file user guide and directive reference
USAGE.md                      Build, TLS cert setup, and run instructions
API_httpparser.md             HTTP parser API reference
API_httpserializer.md         HTTP serializer API reference
API_tls.md                    TLS configuration and behavior
API_applicationhandler.md     File routing and handler API
API_xcode_library.md          Xcode XCFramework consumption guide
ProjectVersionInfo.h          X-18 project version information
```

## Quick start (standalone server)

Build the standalone `heartstrings_server_release` executable with CMake (C++23 + OpenSSL 3):

```sh
cmake -B build -DCMAKE_BUILD_TYPE=Release -DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3
cmake --build build --config Release --target heartstrings heartstrings_server_release
```

The build places `heartstrings.conf` and sample `www/` files directly next to the executable:

```text
build/
├── heartstrings_server_release
├── heartstrings.conf
└── www/
    ├── index.html
    ├── about.html
    ├── blog.html
    ├── guide.html
    └── static/
```

Run the server directly — it automatically loads `heartstrings.conf` from its own folder and strictly serves only the rules defined in that config:

```sh
./build/heartstrings_server_release
# or specify a custom config path:
./build/heartstrings_server_release /path/to/server.conf
```

Example `heartstrings.conf` (see [CONFIG_GUIDE.md](CONFIG_GUIDE.md) for all options):

```text
config main
:: protocol=https
:: post_quantum=on
:: port=35894
:: domain=localhost
:: tls_cert="certs/cert.pem"
:: tls_key="certs/key.pem"
:: rules(
    "@"          => "www/index.html",
    "/about"     => "www/about.html",
    "/static/*"  => "www/static",
    "blog"       => "www/blog.html",
    "docs/guide" => "www/guide.html"
)
:: econfig
```

## Server capabilities

1. **Config-driven multi-instance execution:** One `heartstrings.conf` file can define one or more `config <name> ... :: econfig` blocks, each with its own port, `protocol=http|https`, `post_quantum=on|off`, TLS certificates, connection/memory limits, and routing rules.
2. **Host, URL path, and directory routing:** Supports root domain (`"@"`), subdomains (`"blog"`), exact URL paths (`"/about"`, with trailing-slash normalization), and directory prefix rules (`"/static/*"`, `"blog/assets/*"`) with canonical path-traversal protection. Unlisted hosts and paths return `404 Not Found`.
3. **Bounded streaming, caching & HTTP/1.x framing:** `GET` streams linked files in 64 KiB chunks with `Content-Length`, `ETag` / `Last-Modified` (`304 Not Modified`), and single-range `Range` (`206 Partial Content` / `416`) support; `HEAD` returns headers without a body; unsupported methods return `405`. Keep-alive and pipelined requests are handled in order.
4. **TLS & Post-Quantum encryption:**
   - **Classical TLS** (`protocol=https`, `post_quantum=off`): `X25519:P-256:P-384`.
   - **Hybrid Post-Quantum TLS** (`protocol=https`, `post_quantum=on`): prefers `X25519MLKEM768` (OpenSSL 3.5+) with classical fallbacks.
   - **Optional OHTTP Post-Quantum endpoint** (`pq_module`): application-layer X-Wing (`ML-KEM-768 + X25519`) encryption on `pq_route` (default `/secure`); see [PostQuantum/README.md](PostQuantum/README.md).
5. **Connection Pattern Detection (1D CNN):** Built-in zero-dependency event-sequence CNN (`PatternDetector` + `ConnectionPatternGuard`) supporting `off`, `shadow` (logs suspicious connection warnings to `stderr`), and `enforce` (automatically drops suspicious connections after a configurable minimum event count) with bounded-LRU IP tracking, trusted-proxy `X-Forwarded-For` support, and Prometheus counters.
6. **Server-side Database & Script CRUD:** Optional dynamic CRUD endpoints backed by Apple FoundationDB (`libfdb_c`, dynamically loaded) and/or allowlisted preset scripts executed via `posix_spawn` + pipes with constant-time Bearer token authentication.
7. **Observability, hardening & resource limits:** Default cap of 128 concurrent connections (`set_maximum_connections`), 512 MiB payload memory budget (`set_memory_budget`), per-IP bounded-LRU rate limiting, trusted proxy resolution, security headers & HSTS, optional `/health` and Prometheus `/metrics` routes, in-memory ring-buffer or on-disk (`text`/`json`) access logging, 30-second idle keep-alive timeout, and absolute request-read deadlines (`408 Request Timeout`). Parser limits: 16 MiB body, 64 KiB headers, 100 header fields.

## Embedding the C++ library

Include `NetworkingCore/Heartstrings.hpp` and link against `heartstrings`:

```cpp
Heartstrings::Server server(8080);
if (auto limited = server.set_maximum_connections(64); !limited) {
    // Handle limited.error(). Configure before start().
}
if (auto budget = server.set_memory_budget(256 * 1024 * 1024); !budget) {
    // Handle budget.error().
}
if (auto linked = server.File_Link("localhost", "/", "www/index.html"); !linked) {
    // Handle linked.error().
}
if (auto dir = server.Directory_Link("localhost", "/static", "www/static"); !dir) {
    // Handle dir.error().
}
if (auto started = server.start(); !started) {
    // Handle started.error().
}

// Blocks until server.stop() is called from another thread.
if (auto result = server.run(); !result) {
    // Handle result.error().
}
```

For prebuilt Xcode consumption without a separate OpenSSL installation, see the [XCFramework guide](API_xcode_library.md).

## Build and run tests

### CMake (macOS / Linux / POSIX)

```sh
cmake -B build -DCMAKE_BUILD_TYPE=Release -DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3
cmake --build build --config Release
ctest --test-dir build --output-on-failure
```

### Xcode (macOS native suite)

```sh
xcodebuild \
  -project X-18.xcodeproj \
  -scheme test \
  -configuration Debug \
  -destination 'platform=macOS' \
  -derivedDataPath /tmp/X-18-DerivedData \
  build

/tmp/X-18-DerivedData/Build/Products/Debug/test
```

## Documentation & API references

- [Configuration User Guide](CONFIG_GUIDE.md)
- [Build & TLS Usage Guide](USAGE.md)
- [HTTP parser API](API_httpparser.md)
- [HTTP serializer API](API_httpserializer.md)
- [TLS API and configuration](API_tls.md)
- [Application handler and routing API](API_applicationhandler.md)
- [Xcode library API and XCFramework](API_xcode_library.md)
- [Post-Quantum OHTTP module](PostQuantum/README.md)
