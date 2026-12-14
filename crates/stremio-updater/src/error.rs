#[derive(Debug, thiserror::Error)]
pub enum UpdaterError {
    #[error("no trusted root keys are configured")]
    NoRootKeys,
    #[error("malformed descriptor: {0}")]
    Malformed(String),
    #[error("unexpected payload type {0:?}")]
    PayloadType(String),
    #[error("invalid {0} public key")]
    InvalidKey(&'static str),
    #[error("composite signature has length {0}, expected 7920")]
    SignatureLength(usize),
    #[error("ed25519 signature is invalid")]
    Ed25519Signature,
    #[error("slh-dsa signature is invalid")]
    SlhDsaSignature,
    #[error("no valid signature from a trusted key")]
    Untrusted,
    #[error("delegation rejected: {0}")]
    Delegation(String),
    #[error("release rejected: {0}")]
    Release(String),
    #[error("offered version {offered} is not newer than {current}")]
    Downgrade { offered: String, current: String },
    #[error("url rejected: {0}")]
    Url(String),
    #[error("http request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("unexpected http status {0}")]
    HttpStatus(u16),
    #[error("response exceeds {0} bytes")]
    TooLarge(u64),
    #[error("size mismatch: expected {expected} bytes, got {actual}")]
    SizeMismatch { expected: u64, actual: u64 },
    #[error("sha256 mismatch")]
    HashMismatch,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("key generation failed: {0}")]
    KeyGeneration(String),
    #[error("os signature verification failed: {0}")]
    OsVerify(String),
}
