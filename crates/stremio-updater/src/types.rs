use semver::Version;
use serde::{Deserialize, Serialize};
use url::Url;

pub const DELEGATION_PAYLOAD_TYPE: &str = "application/vnd.stremio.update-delegation+json;v=1";
pub const RELEASE_PAYLOAD_TYPE: &str = "application/vnd.stremio.update-release+json;v=1";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResponse {
    pub version_desc: Url,
    pub version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DescriptorEnvelope {
    pub signed: SignedBlock,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedBlock {
    pub delegation: DsseEnvelope,
    pub release: DsseEnvelope,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DsseEnvelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<DsseSignature>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DsseSignature {
    pub keyid: String,
    pub sig: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DelegationPayload {
    pub keyid: String,
    pub ed25519_pk: String,
    pub slh_dsa_pk: String,
    pub products: Vec<String>,
    pub seq: u64,
    pub not_before: String,
    pub expires: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReleasePayload {
    pub product: String,
    pub channel: String,
    pub arch: String,
    pub version: String,
    pub issued_at: String,
    pub file: ReleaseFile,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReleaseFile {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRelease {
    pub product: String,
    pub channel: String,
    pub arch: String,
    pub version: Version,
    pub issued_at: String,
    pub url: Url,
    pub relative_path: String,
    pub size: u64,
    pub sha256: String,
    pub delegation_seq: u64,
    pub delegation_expires: i64,
}
