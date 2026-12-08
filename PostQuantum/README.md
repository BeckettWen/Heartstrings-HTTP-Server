# Optional post-quantum encrypted endpoint

This experimental, unaudited module is **off by default**. It uses OHTTP
(RFC 9458) with X-Wing (ML-KEM-768 + X25519), HKDF-SHA256 and AES-128-GCM.
It encrypts a binary HTTP request and response inside an ordinary HTTP POST,
over either HTTP or HTTPS. It does not encrypt existing static routes or make
ordinary browsers compatible with the encrypted endpoint.

## Build and enable

Install Rust and Cargo, then build the module and example client (tested with
Rust 1.100.1):

```sh
cargo build --release --locked --manifest-path PostQuantum/Cargo.toml --lib --example client
```

The shared library is `PostQuantum/target/release/libheartstrings_post_quantum.dylib`
on macOS or `PostQuantum/target/release/libheartstrings_post_quantum.so` on
Linux. If `CARGO_TARGET_DIR` is set, it is in that directory instead. Build for
the same platform and architecture as the server. The module is loaded at
runtime only when enabled; loading a shared library executes its code, so use
only a trusted module path.

```cpp
#include "NetworkingCore/Heartstrings.hpp"

Heartstrings::Server server(8080);
auto enabled = server.enable_post_quantum(
    "/absolute/path/to/libheartstrings_post_quantum.dylib", "/secure",
    [](const std::vector<std::uint8_t>& request) {
        // Authorize and process the application data here.
        return request;
    });
if (!enabled) { /* handle enabled.error() */ }
auto config = server.post_quantum_configuration();
if (!config) { /* handle config.error() */ }
// Distribute *config to clients using an authenticated channel.
```

Call these methods before `start()`. The handler may run concurrently and must
be thread-safe. The named endpoint accepts only outer `POST` requests with
`Content-Type: message/ohttp-req`. Its encapsulated binary HTTP message must be
a `POST` to the same path without headers or trailers. The handler receives the
inner body and returns the response body. The endpoint takes precedence over a
static route with the same path. Invalid encryption receives a generic outer
400; invalid inner requests and handler failures receive encrypted errors.
The maximum application body is 1 MiB minus 4096 bytes.

For a compatible example, save the **authenticated** single configuration
returned by `post_quantum_configuration()` as `config.bin`, then run:

```sh
printf 'hello' | PostQuantum/target/release/examples/client config.bin /secure https://localhost:8443/secure
```

The client uses `curl` with normal TLS certificate verification. If using a
test CA, append its file path as the fourth argument. Never trust a
configuration downloaded over unauthenticated HTTP: an attacker could replace
it and read or alter the messages.

## Security and operational limits

This is not yet recommended for production or independently audited. It does
not authenticate clients; applications must implement authorization in the
encrypted payload. It does not provide forward secrecy if the gateway key is
later compromised. Each enablement generates a fresh, in-memory gateway key,
so clients need a newly authenticated configuration after a restart.

An in-memory replay cache rejects repeated encapsulations and fails closed at
10,000 accepted requests; restart the server and redistribute the new
configuration when full. Do not share a key across independent gateway
instances. Requests and responses are buffered; this is not encrypted streaming.
The macOS backend reserves additional managed memory for the module, while the
portable backend checks a per-connection budget. The replay cache, user handler
allocations and Rust allocator overhead are not fully accounted for.
Apply external rate limiting: malformed requests still consume cryptographic
work, and the server's successful-request limiter is not a complete DoS defense.

Plain HTTP exposes the outer URL, headers, IP addresses and message sizes.
HTTPS is recommended even when using this module. The dependency is pinned to
an upstream revision fixing trace logging of derived keys; do not enable its
`unsafe-print-secrets` feature.

Tests:

```sh
cargo test --locked --manifest-path PostQuantum/Cargo.toml
```

To run the macOS HTTP/HTTPS integration test, set `HEARTSTRINGS_PQ_MODULE` to
the built shared library and `HEARTSTRINGS_PQ_CLIENT` to the built client
executable when running the Xcode `test` executable. Without both variables the
integration test is skipped.
The portable-backend test uses the same environment variables.
