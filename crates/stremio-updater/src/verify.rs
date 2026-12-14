use std::collections::HashSet;

use base64::{engine::general_purpose::STANDARD, Engine};
use semver::Version;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use url::Url;

use crate::{
    crypto::{is_lower_hex, keyid, pae, CompositePublicKey},
    error::UpdaterError,
    policy::TrustPolicy,
    types::{
        DelegationPayload, DescriptorEnvelope, DsseEnvelope, ReleasePayload, VerifiedRelease,
        DELEGATION_PAYLOAD_TYPE, RELEASE_PAYLOAD_TYPE,
    },
};

pub const MAX_INSTALLER_SIZE: u64 = 1024 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct VerifyContext {
    pub product: String,
    pub channel: String,
    pub arch: String,
    pub current_version: Version,
    pub allow_same_version: bool,
    pub now_unix: i64,
}

pub fn verify_descriptor_bytes(
    raw: &[u8],
    ctx: &VerifyContext,
    policy: &TrustPolicy,
) -> Result<VerifiedRelease, UpdaterError> {
    if policy.root_keys.is_empty() {
        return Err(UpdaterError::NoRootKeys);
    }
    let envelope: DescriptorEnvelope =
        serde_json::from_slice(raw).map_err(|e| UpdaterError::Malformed(e.to_string()))?;

    let delegation_bytes = open_envelope(
        &envelope.signed.delegation,
        DELEGATION_PAYLOAD_TYPE,
        &policy.root_keys,
    )?;
    let delegation: DelegationPayload = serde_json::from_slice(&delegation_bytes)
        .map_err(|e| UpdaterError::Malformed(format!("delegation payload: {e}")))?;
    let delegated_key = check_delegation(&delegation, ctx, policy)?;
    let delegation_expires = parse_time(&delegation.expires)?;

    let release_bytes = open_envelope(
        &envelope.signed.release,
        RELEASE_PAYLOAD_TYPE,
        std::slice::from_ref(&delegated_key),
    )?;
    let release: ReleasePayload = serde_json::from_slice(&release_bytes)
        .map_err(|e| UpdaterError::Malformed(format!("release payload: {e}")))?;
    let (version, url) = check_release(&release, ctx, policy)?;

    Ok(VerifiedRelease {
        product: release.product,
        channel: release.channel,
        arch: release.arch,
        version,
        issued_at: release.issued_at,
        url,
        relative_path: release.file.path,
        size: release.file.size,
        sha256: release.file.sha256,
        delegation_seq: delegation.seq,
        delegation_expires,
    })
}

fn open_envelope(
    envelope: &DsseEnvelope,
    payload_type: &str,
    trusted: &[CompositePublicKey],
) -> Result<Vec<u8>, UpdaterError> {
    if envelope.payload_type != payload_type {
        return Err(UpdaterError::PayloadType(envelope.payload_type.clone()));
    }
    let payload = STANDARD
        .decode(&envelope.payload)
        .map_err(|_| UpdaterError::Malformed("payload is not base64".into()))?;
    let message = pae(payload_type, &payload);
    let mut seen = HashSet::new();
    for signature in &envelope.signatures {
        if !seen.insert(signature.keyid.as_str()) {
            continue;
        }
        let Some(key) = trusted.iter().find(|k| k.keyid() == signature.keyid) else {
            continue;
        };
        let Ok(sig) = STANDARD.decode(&signature.sig) else {
            continue;
        };
        if key.verify(&message, &sig).is_ok() {
            return Ok(payload);
        }
    }
    Err(UpdaterError::Untrusted)
}

fn check_delegation(
    delegation: &DelegationPayload,
    ctx: &VerifyContext,
    policy: &TrustPolicy,
) -> Result<CompositePublicKey, UpdaterError> {
    if delegation.seq < policy.min_delegation_seq {
        return Err(UpdaterError::Delegation(format!(
            "seq {} is below minimum {}",
            delegation.seq, policy.min_delegation_seq
        )));
    }
    if !delegation.products.iter().any(|p| p == &ctx.product) {
        return Err(UpdaterError::Delegation(format!(
            "not valid for product {}",
            ctx.product
        )));
    }
    let key = CompositePublicKey::from_hex(&delegation.ed25519_pk, &delegation.slh_dsa_pk)?;
    if keyid(&key.ed25519, &key.slh_dsa) != delegation.keyid {
        return Err(UpdaterError::Delegation(
            "keyid does not match public keys".into(),
        ));
    }
    let not_before = parse_time(&delegation.not_before)?;
    let expires = parse_time(&delegation.expires)?;
    let now = ctx.now_unix.max(policy.build_time_unix);
    if now < not_before {
        return Err(UpdaterError::Delegation("not yet valid".into()));
    }
    if now >= expires {
        return Err(UpdaterError::Delegation("expired".into()));
    }
    Ok(key)
}

fn check_release(
    release: &ReleasePayload,
    ctx: &VerifyContext,
    policy: &TrustPolicy,
) -> Result<(Version, Url), UpdaterError> {
    for (field, actual, expected) in [
        ("product", &release.product, &ctx.product),
        ("channel", &release.channel, &ctx.channel),
        ("arch", &release.arch, &ctx.arch),
    ] {
        if actual != expected {
            return Err(UpdaterError::Release(format!(
                "{field} is {actual:?}, expected {expected:?}"
            )));
        }
    }
    let version = Version::parse(&release.version)
        .map_err(|e| UpdaterError::Release(format!("invalid version: {e}")))?;
    if ctx.channel == "stable" && !version.pre.is_empty() {
        return Err(UpdaterError::Release(format!(
            "prerelease version {version} is not allowed on stable channel"
        )));
    }
    let ordering = version.cmp_precedence(&ctx.current_version);
    let acceptable = if ctx.allow_same_version {
        ordering.is_ge()
    } else {
        ordering.is_gt()
    };
    if !acceptable {
        return Err(UpdaterError::Downgrade {
            offered: version.to_string(),
            current: ctx.current_version.to_string(),
        });
    }
    let file = &release.file;
    if file.size == 0 || file.size > MAX_INSTALLER_SIZE {
        return Err(UpdaterError::Release(format!(
            "invalid file size {}",
            file.size
        )));
    }
    if file.sha256.len() != 64 || !is_lower_hex(&file.sha256) {
        return Err(UpdaterError::Release("invalid sha256".into()));
    }
    if !is_safe_relative_path(&file.path) {
        return Err(UpdaterError::Release(format!(
            "unsafe file path {:?}",
            file.path
        )));
    }
    let url = policy
        .download_origin
        .join(&file.path)
        .map_err(|e| UpdaterError::Url(e.to_string()))?;
    if !is_under_origin(&url, &policy.download_origin) {
        return Err(UpdaterError::Url(format!(
            "{url} escapes the download origin"
        )));
    }
    Ok((version, url))
}

pub(crate) fn is_safe_relative_path(path: &str) -> bool {
    !path.is_empty()
        && path.split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
        })
}

pub(crate) fn is_under_origin(url: &Url, origin: &Url) -> bool {
    url.scheme() == origin.scheme()
        && url.host_str() == origin.host_str()
        && url.port_or_known_default() == origin.port_or_known_default()
        && url.username().is_empty()
        && url.password().is_none()
        && url.path().starts_with(origin.path())
}

fn parse_time(value: &str) -> Result<i64, UpdaterError> {
    OffsetDateTime::parse(value, &Rfc3339)
        .map(|t| t.unix_timestamp())
        .map_err(|_| UpdaterError::Delegation(format!("invalid RFC 3339 timestamp {value:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_path_rules() {
        for ok in [
            "stremio-shell-ng/v5.0.0/StremioSetup_x64.exe",
            "a",
            "a/b.c_d+e-f",
            "x/.hidden",
        ] {
            assert!(is_safe_relative_path(ok), "{ok}");
        }
        for bad in [
            "",
            "/abs",
            "a//b",
            "a/",
            "./a",
            "a/../b",
            "..",
            "a/.",
            "a\\b",
            "a b",
            "a?b",
            "a#b",
            "a%2e",
            "https://evil/x",
            "a/ü",
        ] {
            assert!(!is_safe_relative_path(bad), "{bad}");
        }
    }

    #[test]
    fn origin_rules() {
        let origin = Url::parse("https://dl.strem.io/").unwrap();
        assert!(is_under_origin(&origin.join("a/b").unwrap(), &origin));
        assert!(is_under_origin(
            &Url::parse("https://dl.strem.io/p/[versions]/v1_x64.json?from=website").unwrap(),
            &origin
        ));
        for bad in [
            "http://dl.strem.io/a",
            "https://dl.strem.io.evil.com/a",
            "https://dl.strem.io:8443/a",
            "https://user@dl.strem.io/a",
        ] {
            assert!(
                !is_under_origin(&Url::parse(bad).unwrap(), &origin),
                "{bad}"
            );
        }
    }
}
