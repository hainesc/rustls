use std::sync::Arc;
use std::sync::atomic::AtomicBool;

/// Configuration for the REALITY anti-probing protocol extension.
#[derive(Clone, Debug)]
pub struct RealityConfig {
    /// Server's static public key (X25519, 32 bytes).
    pub public_key: [u8; 32],

    /// Short ID for client identification (8 bytes).
    pub short_id: [u8; 8],

    /// Protocol version indicator in Session ID header (default: `[1, 8, 0, 0]`).
    pub version: [u8; 4],

    /// When `true`, if the server certificate is not a REALITY HMAC certificate,
    /// fall back to the configured `ServerVerifier` (e.g. WebPKI) instead of
    /// immediately aborting with `BadSignature`.
    pub allow_webpki_fallback: bool,

    /// Optional flag set to `true` when the server certificate passes REALITY HMAC verification.
    pub verified_flag: Option<Arc<AtomicBool>>,
}

impl RealityConfig {
    /// Create a new `RealityConfig` with the server's static public key and an 8-byte short ID.
    pub fn new(public_key: [u8; 32], short_id: [u8; 8]) -> Self {
        Self {
            public_key,
            short_id,
            version: [1, 8, 0, 0],
            allow_webpki_fallback: false,
            verified_flag: None,
        }
    }

    /// Set a custom 4-byte version indicator.
    pub fn with_version(mut self, version: [u8; 4]) -> Self {
        self.version = version;
        self
    }

    /// Enable WebPKI fallback when the peer presents a non-REALITY certificate,
    /// recording whether REALITY HMAC verification succeeded in `verified_flag`.
    pub fn with_webpki_fallback(mut self, verified_flag: Arc<AtomicBool>) -> Self {
        self.allow_webpki_fallback = true;
        self.verified_flag = Some(verified_flag);
        self
    }
}

