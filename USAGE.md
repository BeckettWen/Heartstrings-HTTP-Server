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

## Running `heartstrings_server_release` (Port `35894`)

### 1. Plain HTTP (no encryption)
```sh
./build/heartstrings_server_release --mode=http --port=35894
```
Open `http://localhost:35894` in a browser.

### 2. Browser-Transparent Post-Quantum HTTPS (`X25519MLKEM768`)
OpenSSL 3.5+ negotiates `X25519MLKEM768` in TLS 1.3 for modern browsers, with classical fallbacks (`X25519:P-256:P-384`):
```sh
./build/heartstrings_server_release --mode=https --port=35894 \
  --cert=build/certs/cert.pem --key=build/certs/key.pem
```
Open `https://localhost:35894` in a browser.

### 3. HTTPS + Application-Layer OHTTP (`/secure`)
For non-browser/OHTTP clients using X-Wing (`ML-KEM-768 + X25519`):
```sh
./build/heartstrings_server_release --mode=pqc-ohttp --port=35894 \
  --cert=build/certs/cert.pem --key=build/certs/key.pem \
  --pq-module=build/libheartstrings_post_quantum.dylib
```

### Options
- `--file=<path>`: File to serve at `/` (default: `/tmp/heartstrings_demo.html`)
- `--port=<port>`: Listening port (default: `35894`)
- `--mode=http|https|pqc-ohttp`: Server mode (default: `https`)
