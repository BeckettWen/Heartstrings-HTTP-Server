//! Experimental OHTTP/X-Wing module for the Heartstrings server.
//!
//! The caller must supply RFC 9292 binary HTTP messages and authenticate the
//! gateway configuration before creating a client. This crate does not provide
//! application authorization or a security audit.

use std::collections::HashSet;
use std::sync::Mutex;

use ohttp::hpke::{Aead, Kdf, Kem};
use ohttp::{ClientRequest, ClientResponse, KeyConfig, Server, SymmetricSuite};

mod ffi;

const KEY_ID: u8 = 1;
const KEM_ID: u16 = 0x647a;
const KDF_ID: u16 = 1;
const AEAD_ID: u16 = 1;
const ENCAPSULATED_KEY_LENGTH: usize = 1120;
const PUBLIC_KEY_LENGTH: usize = 1216;
const HEADER_LENGTH: usize = 7;
const TAG_LENGTH: usize = 16;
pub const MAX_MESSAGE_LENGTH: usize = 1024 * 1024;
pub const MAX_REPLAY_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidMessage,
    InvalidConfiguration,
    Replay,
    ReplayCapacityReached,
    Crypto,
}

/// An ephemeral gateway key and a bounded, fail-closed replay cache.
///
/// A fresh random key is generated for every gateway. Never persist or reuse the
/// key across gateways: replay protection relies on the cache and key having
/// the same lifetime. The gateway rejects new requests once the cache is full.
pub struct Gateway {
    server: Server,
    configuration: Vec<u8>,
    seen: Mutex<HashSet<Vec<u8>>>,
    replay_capacity: usize,
}

impl Gateway {
    pub fn new() -> Result<Self, Error> {
        Self::with_replay_capacity(MAX_REPLAY_ENTRIES)
    }

    fn with_replay_capacity(replay_capacity: usize) -> Result<Self, Error> {
        if replay_capacity == 0 {
            return Err(Error::InvalidConfiguration);
        }
        let suite = SymmetricSuite::new(Kdf::HkdfSha256, Aead::Aes128Gcm);
        let config = KeyConfig::new(KEY_ID, Kem::XWing, vec![suite]).map_err(|_| Error::Crypto)?;
        let configuration = config.encode().map_err(|_| Error::Crypto)?;
        let server = Server::new(config).map_err(|_| Error::Crypto)?;
        Ok(Self {
            server,
            configuration,
            seen: Mutex::new(HashSet::new()),
            replay_capacity,
        })
    }

    /// A single RFC 9458 key configuration. Distribute it with authenticated
    /// integrity protection; fetching it over plain HTTP is not sufficient.
    pub fn configuration(&self) -> &[u8] {
        &self.configuration
    }

    /// Process an RFC 9458 request and return its encrypted response.
    /// The callback receives and returns complete binary HTTP messages.
    /// The callback is invoked at most once for each authenticated request.
    pub fn handle(
        &self,
        encapsulated: &[u8],
        handler: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Result<Vec<u8>, Error> {
        if encapsulated.len() < HEADER_LENGTH + ENCAPSULATED_KEY_LENGTH + TAG_LENGTH
            || encapsulated.len()
                > MAX_MESSAGE_LENGTH + HEADER_LENGTH + ENCAPSULATED_KEY_LENGTH + TAG_LENGTH
            || encapsulated[..HEADER_LENGTH] != request_header()
        {
            return Err(Error::InvalidMessage);
        }

        let (plaintext, response) = self
            .server
            .decapsulate(encapsulated)
            .map_err(|_| Error::Crypto)?;
        let enc = &encapsulated[HEADER_LENGTH..HEADER_LENGTH + ENCAPSULATED_KEY_LENGTH];
        {
            let mut seen = self.seen.lock().map_err(|_| Error::Crypto)?;
            if seen.contains(enc) {
                return Err(Error::Replay);
            }
            if seen.len() == self.replay_capacity {
                return Err(Error::ReplayCapacityReached);
            }
            seen.insert(enc.to_vec());
        }
        let result = handler(&plaintext);
        if result.len() > MAX_MESSAGE_LENGTH {
            return Err(Error::InvalidMessage);
        }
        response.encapsulate(&result).map_err(|_| Error::Crypto)
    }
}

fn request_header() -> [u8; HEADER_LENGTH] {
    let [k0, k1] = KEM_ID.to_be_bytes();
    let [d0, d1] = KDF_ID.to_be_bytes();
    let [a0, a1] = AEAD_ID.to_be_bytes();
    [KEY_ID, k0, k1, d0, d1, a0, a1]
}

/// Encrypt a binary HTTP request using a configuration authenticated by the
/// caller. The returned response context must be used for this request only.
pub fn encrypt_request(
    authenticated_configuration: &[u8],
    message: &[u8],
) -> Result<(Vec<u8>, ClientResponse), Error> {
    // Require exactly the configured post-quantum suite; never downgrade.
    let c = authenticated_configuration;
    let suite_offset = 3 + PUBLIC_KEY_LENGTH;
    if c.len() != suite_offset + 6
        || c[..3] != request_header()[..3]
        || c[suite_offset..] != [0, 4, 0, 1, 0, 1]
    {
        return Err(Error::InvalidConfiguration);
    }
    if message.len() > MAX_MESSAGE_LENGTH {
        return Err(Error::InvalidMessage);
    }
    ClientRequest::from_encoded_config(c)
        .map_err(|_| Error::InvalidConfiguration)?
        .encapsulate(message)
        .map_err(|_| Error::Crypto)
}

pub fn decrypt_response(context: ClientResponse, response: &[u8]) -> Result<Vec<u8>, Error> {
    if response.len() > MAX_MESSAGE_LENGTH + 32 {
        return Err(Error::InvalidMessage);
    }
    context.decapsulate(response).map_err(|_| Error::Crypto)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const REQUEST: &[u8] = b"\x00\x03GET\x05https\x0bexample.com\x01/\x00\x00\x00";
    const RESPONSE: &[u8] = b"\x01\x40\xc8\x00\x05hello\x00";

    #[test]
    fn gateway_is_safe_to_share_between_threads() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Gateway>();
    }

    #[test]
    fn round_trip_and_reject_replay() {
        let gateway = Gateway::new().unwrap();
        let (request, context) = encrypt_request(gateway.configuration(), REQUEST).unwrap();
        assert!(!request.windows(REQUEST.len()).any(|bytes| bytes == REQUEST));
        let response = gateway
            .handle(&request, |body| {
                assert_eq!(body, REQUEST);
                RESPONSE.to_vec()
            })
            .unwrap();
        assert_eq!(decrypt_response(context, &response).unwrap(), RESPONSE);
        assert_eq!(
            gateway
                .handle(&request, |_| panic!("replayed"))
                .unwrap_err(),
            Error::Replay
        );
    }

    #[test]
    fn rejects_tampering_and_wrong_key() {
        let gateway = Gateway::new().unwrap();
        let other = Gateway::new().unwrap();
        let (mut request, context) = encrypt_request(gateway.configuration(), REQUEST).unwrap();
        assert_eq!(
            other.handle(&request, |_| RESPONSE.to_vec()).unwrap_err(),
            Error::Crypto
        );
        *request.last_mut().unwrap() ^= 1;
        assert_eq!(
            gateway
                .handle(&request, |_| panic!("tampered"))
                .unwrap_err(),
            Error::Crypto
        );
        *request.last_mut().unwrap() ^= 1;
        let mut response = gateway.handle(&request, |_| RESPONSE.to_vec()).unwrap();
        *response.last_mut().unwrap() ^= 1;
        assert_eq!(
            decrypt_response(context, &response).unwrap_err(),
            Error::Crypto
        );
    }

    #[test]
    fn cache_fails_closed_and_rejects_wrong_suite() {
        let gateway = Gateway::with_replay_capacity(1).unwrap();
        let (request, _) = encrypt_request(gateway.configuration(), REQUEST).unwrap();
        gateway.handle(&request, |_| RESPONSE.to_vec()).unwrap();
        let (mut second, _) = encrypt_request(gateway.configuration(), REQUEST).unwrap();
        second[6] = 3;
        assert_eq!(
            gateway
                .handle(&second, |_| panic!("wrong suite"))
                .unwrap_err(),
            Error::InvalidMessage
        );
        second[6] = 1;
        assert_eq!(
            gateway.handle(&second, |_| panic!("full")).unwrap_err(),
            Error::ReplayCapacityReached
        );
        let mut config = gateway.configuration().to_vec();
        *config.last_mut().unwrap() = 3;
        assert!(matches!(
            encrypt_request(&config, REQUEST),
            Err(Error::InvalidConfiguration)
        ));
    }

    #[test]
    fn concurrent_replays_invoke_handler_once() {
        let gateway = Arc::new(Gateway::new().unwrap());
        let (request, _) = encrypt_request(gateway.configuration(), REQUEST).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let gateway = Arc::clone(&gateway);
                let calls = Arc::clone(&calls);
                let request = request.clone();
                std::thread::spawn(move || {
                    gateway.handle(&request, |_| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        RESPONSE.to_vec()
                    })
                })
            })
            .collect();
        let results: Vec<_> = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn exchanges_binary_http_messages() {
        use std::io::Cursor;

        let gateway = Gateway::new().unwrap();
        let mut inner = bhttp::Message::request(
            b"POST".to_vec(),
            b"https".to_vec(),
            b"example.com".to_vec(),
            b"/data".to_vec(),
        );
        inner.write_content(b"private request");
        let mut encoded = Vec::new();
        inner
            .write_bhttp(bhttp::Mode::KnownLength, &mut encoded)
            .unwrap();
        let (request, context) = encrypt_request(gateway.configuration(), &encoded).unwrap();
        let response = gateway
            .handle(&request, |plaintext| {
                let decoded = bhttp::Message::read_bhttp(&mut Cursor::new(plaintext)).unwrap();
                assert_eq!(decoded.control().method(), Some(&b"POST"[..]));
                assert_eq!(decoded.content(), b"private request");
                let mut inner_response = bhttp::Message::response(bhttp::StatusCode::OK);
                inner_response.write_content(b"private response");
                let mut encoded_response = Vec::new();
                inner_response
                    .write_bhttp(bhttp::Mode::KnownLength, &mut encoded_response)
                    .unwrap();
                encoded_response
            })
            .unwrap();
        let plaintext = decrypt_response(context, &response).unwrap();
        let decoded = bhttp::Message::read_bhttp(&mut Cursor::new(plaintext)).unwrap();
        assert_eq!(decoded.content(), b"private response");
    }

    #[test]
    fn rejects_invalid_lengths_and_configurations() {
        let gateway = Gateway::new().unwrap();
        assert_eq!(
            gateway.handle(&[], |_| panic!("truncated")).unwrap_err(),
            Error::InvalidMessage
        );
        assert!(matches!(
            encrypt_request(&[], REQUEST),
            Err(Error::InvalidConfiguration)
        ));
        assert!(matches!(
            encrypt_request(gateway.configuration(), &vec![0; MAX_MESSAGE_LENGTH + 1]),
            Err(Error::InvalidMessage)
        ));
        let (request, _) = encrypt_request(gateway.configuration(), REQUEST).unwrap();
        assert_eq!(
            gateway
                .handle(&request, |_| vec![0; MAX_MESSAGE_LENGTH + 1])
                .unwrap_err(),
            Error::InvalidMessage
        );
        assert_eq!(
            gateway
                .handle(&request, |_| panic!("replayed"))
                .unwrap_err(),
            Error::Replay
        );
    }
}
