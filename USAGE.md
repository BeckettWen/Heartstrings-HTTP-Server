# Heartstrings HTTP/HTTPS & Post-Quantum Usage

## Build

### 1. C++ Server & Demo (CMake Release)
```sh
cmake -B build -DCMAKE_BUILD_TYPE=Release -DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3
cmake --build build --config Release
```

### 2. Optional OHTTP Post-Quantum Module (Rust / Cargo)
```sh
cargo build --release --locked --manifest-path PostQuantum/Cargo.toml --lib --example client
cp PostQuantum/target/release/libheartstrings_post_quantum.dylib build/
cp PostQuantum/target/release/examples/client build/ohttp_client
```

---

## Local TLS Certificate Setup (macOS)

Generate a self-signed certificate with a `localhost` Subject Alternative Name (SAN):
```sh
mkdir -p build/certs
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout build/certs/key.pem -out build/certs/cert.pem -days 365 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

Trust it in your macOS login keychain:
```sh
security add-trusted-cert -d -r trustRoot -k ~/Library/Keychains/login.keychain-db build/certs/cert.pem
```

To remove the certificate later (or when expired):
```sh
security delete-certificate -c "localhost" ~/Library/Keychains/login.keychain-db
```

---

## Running `heartstrings_server_release`

`heartstrings_server_release` is fully config-driven and only serves routes defined in the config file. By default, it automatically loads `heartstrings.conf` from the **same folder as the executable**:

```sh
./build/heartstrings_server_release
# or specify a custom config path:
./build/heartstrings_server_release path/to/custom.conf
./build/heartstrings_server_release --config=path/to/custom.conf
```

### Config Format

Comments start with `#`, whitespace/newlines are flexible, and multiple `config ... :: econfig` blocks can appear in one file.

#### 1. Plain HTTP (no TLS, no post-quantum)
```text
config main
:: protocol=http
:: post_quantum=off
:: port=35894
:: domain=localhost
:: rules(
    "@"          => "www/index.html",
    "blog"       => "www/blog.html",
    "docs/guide" => "www/guide.html"
)
:: econfig
```

#### 2. Classical HTTPS (TLS without post-quantum)
```text
config secure_classical
:: protocol=https
:: post_quantum=off
:: port=35894
:: domain=localhost
:: tls_cert="certs/cert.pem"
:: tls_key="certs/key.pem"
:: rules(
    "@" => "www/index.html"
)
:: econfig
```

#### 3. Post-Quantum HTTPS (`X25519MLKEM768`)
OpenSSL 3.5+ negotiates `X25519MLKEM768` in TLS 1.3 for modern browsers, with classical fallbacks (`X25519:P-256:P-384`):
```text
config secure_pq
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

#### 4. Post-Quantum HTTPS + Application-Layer OHTTP (`/secure`)
For non-browser/OHTTP clients using X-Wing (`ML-KEM-768 + X25519`):
```text
config pqc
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

### Supported Directives
- `protocol=http|https` (optional; defaults to `https` if `tls_cert`/`tls_key` are provided, otherwise `http`)
- `post_quantum=on|off` (or `pqc=on|off`; enables hybrid PQC TLS `X25519MLKEM768` for `https`, and OHTTP when `pq_module` is set)
- `port=<1..65535>` (required)
- `domain=<domain>` (required for subdomain or `@` rules)
- `tls_cert="<path>"`, `tls_key="<path>"` (required for `protocol=https`)
- `client_ca="<path>"`, `require_client_cert=true|false`
- `pq_module="<path>"`, `pq_route="/secure"`
- `max_connections=<N>`, `memory_budget=<bytes>`
- `rules( "<key>" => "<file_or_dir_path>", ... )` (required):
  - `"@"` → root domain `/`
  - `"/path"` → exact URL path on `domain` (or any host if `domain` is omitted; trailing slashes normalized)
  - `"/prefix/*"` (or target ending in `/`) → directory prefix routing with traversal protection (serves files inside the directory and `index.html` for directory roots)
  - `"subdomain"` → `subdomain.<domain>` at `/`
  - `"subdomain/path"` or `"subdomain/prefix/*"` → URL path or directory routing on `subdomain.<domain>`
