pub mod crypto;
pub mod error;
pub mod fetch;
pub mod os_verify;
pub mod policy;
pub mod types;
pub mod verify;

#[cfg(feature = "signing")]
pub use crypto::CompositeKeypair;
pub use crypto::CompositePublicKey;
pub use error::UpdaterError;
pub use fetch::{
    download_verified_installer, fetch_check_response, fetch_descriptor_bytes, rehash_open_file,
};
pub use policy::{TrustPolicy, PRODUCTION_ROOT_KEYS};
pub use types::*;
pub use verify::{verify_descriptor_bytes, VerifyContext};
