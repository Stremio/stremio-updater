use std::{
    io::{Read, Write},
    net::TcpListener,
    path::PathBuf,
    sync::OnceLock,
    thread,
};

use base64::{engine::general_purpose::STANDARD, Engine};
use semver::Version;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use stremio_updater::{
    download_verified_installer, fetch_check_response, fetch_descriptor_bytes,
    verify_descriptor_bytes, CompositeKeypair, DelegationPayload, DsseEnvelope, ReleaseFile,
    ReleasePayload, TrustPolicy, UpdaterError, VerifyContext, DELEGATION_PAYLOAD_TYPE,
    RELEASE_PAYLOAD_TYPE,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use url::Url;

const NOW: i64 = 1_800_000_000;
const DAY: i64 = 86_400;
const BUILD_TIME: i64 = 1_790_000_000;
const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct Keys {
    root: CompositeKeypair,
    other_root: CompositeKeypair,
    release: CompositeKeypair,
    default_delegation: DsseEnvelope,
    default_release: DsseEnvelope,
}

fn keys() -> &'static Keys {
    static KEYS: OnceLock<Keys> = OnceLock::new();
    KEYS.get_or_init(|| {
        let root = CompositeKeypair::generate().unwrap();
        let other_root = CompositeKeypair::generate().unwrap();
        let release = CompositeKeypair::generate().unwrap();
        let default_delegation =
            sign_json(DELEGATION_PAYLOAD_TYPE, &delegation(&release), &[&root]);
        let default_release = sign_json(RELEASE_PAYLOAD_TYPE, &release_payload(), &[&release]);
        Keys {
            root,
            other_root,
            release,
            default_delegation,
            default_release,
        }
    })
}

fn rfc3339(unix: i64) -> String {
    OffsetDateTime::from_unix_timestamp(unix)
        .unwrap()
        .format(&Rfc3339)
        .unwrap()
}

fn delegation(key: &CompositeKeypair) -> DelegationPayload {
    let public = key.public_key();
    DelegationPayload {
        keyid: public.keyid(),
        ed25519_pk: hex::encode(public.ed25519),
        slh_dsa_pk: hex::encode(public.slh_dsa),
        products: vec!["stremio-shell-ng".into(), "stremio-shell-macos".into()],
        seq: 1,
        not_before: rfc3339(NOW - DAY),
        expires: rfc3339(NOW + 730 * DAY),
    }
}

fn release_payload() -> ReleasePayload {
    ReleasePayload {
        product: "stremio-shell-ng".into(),
        channel: "stable".into(),
        arch: "x64".into(),
        version: "5.1.0".into(),
        issued_at: rfc3339(NOW),
        file: ReleaseFile {
            path: "stremio-shell-ng/v5.1.0/StremioSetup_x64.exe".into(),
            size: 1234,
            sha256: SHA.into(),
        },
    }
}

fn sign_bytes(payload_type: &str, payload: &[u8], signers: &[&CompositeKeypair]) -> DsseEnvelope {
    DsseEnvelope {
        payload_type: payload_type.into(),
        payload: STANDARD.encode(payload),
        signatures: signers
            .iter()
            .map(|k| k.sign_dsse(payload_type, payload).unwrap())
            .collect(),
    }
}

fn sign_json(
    payload_type: &str,
    payload: &impl serde::Serialize,
    signers: &[&CompositeKeypair],
) -> DsseEnvelope {
    sign_bytes(payload_type, &serde_json::to_vec(payload).unwrap(), signers)
}

fn descriptor(delegation: &DsseEnvelope, release: &DsseEnvelope) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "version": "5.1.0",
        "tag": "v5.1.0",
        "released": rfc3339(NOW),
        "arch": "x64",
        "files": [{"url": "https://dl.strem.io/x", "checksum": SHA, "os": "windows"}],
        "signed": {"delegation": delegation, "release": release},
    }))
    .unwrap()
}

fn policy() -> TrustPolicy {
    TrustPolicy {
        root_keys: vec![keys().root.public_key()],
        build_time_unix: BUILD_TIME,
        ..TrustPolicy::production()
    }
}

fn ctx() -> VerifyContext {
    VerifyContext {
        product: "stremio-shell-ng".into(),
        channel: "stable".into(),
        arch: "x64".into(),
        current_version: Version::new(5, 0, 0),
        allow_same_version: false,
        now_unix: NOW,
    }
}

fn verify_with_release(
    release: &ReleasePayload,
) -> Result<stremio_updater::VerifiedRelease, UpdaterError> {
    let k = keys();
    let release = sign_json(RELEASE_PAYLOAD_TYPE, release, &[&k.release]);
    verify_descriptor_bytes(
        &descriptor(&k.default_delegation, &release),
        &ctx(),
        &policy(),
    )
}

fn verify_with_delegation(
    payload: &DelegationPayload,
    ctx: &VerifyContext,
    policy: &TrustPolicy,
) -> Result<stremio_updater::VerifiedRelease, UpdaterError> {
    let k = keys();
    let delegation = sign_json(DELEGATION_PAYLOAD_TYPE, payload, &[&k.root]);
    verify_descriptor_bytes(&descriptor(&delegation, &k.default_release), ctx, policy)
}

fn default_descriptor() -> Vec<u8> {
    descriptor(&keys().default_delegation, &keys().default_release)
}

#[test]
fn valid_descriptor_verifies() {
    let verified = verify_descriptor_bytes(&default_descriptor(), &ctx(), &policy()).unwrap();
    assert_eq!(verified.product, "stremio-shell-ng");
    assert_eq!(verified.channel, "stable");
    assert_eq!(verified.arch, "x64");
    assert_eq!(verified.version, Version::new(5, 1, 0));
    assert_eq!(
        verified.url.as_str(),
        "https://dl.strem.io/stremio-shell-ng/v5.1.0/StremioSetup_x64.exe"
    );
    assert_eq!(verified.size, 1234);
    assert_eq!(verified.sha256, SHA);
    assert_eq!(verified.delegation_seq, 1);
    assert_eq!(verified.delegation_expires, NOW + 730 * DAY);
}

#[test]
fn empty_root_keys_fail_closed() {
    let policy = TrustPolicy {
        root_keys: vec![],
        ..policy()
    };
    assert!(matches!(
        verify_descriptor_bytes(&default_descriptor(), &ctx(), &policy),
        Err(UpdaterError::NoRootKeys)
    ));
    assert!(matches!(
        verify_descriptor_bytes(&default_descriptor(), &ctx(), &TrustPolicy::production()),
        Err(UpdaterError::NoRootKeys)
    ));
}

#[test]
fn legacy_descriptor_without_signed_block_is_rejected() {
    let raw = br#"{"version":"5.1.0","tag":"v5.1.0","files":[]}"#;
    assert!(matches!(
        verify_descriptor_bytes(raw, &ctx(), &policy()),
        Err(UpdaterError::Malformed(_))
    ));
}

#[test]
fn additive_unknown_fields_are_ignored() {
    let k = keys();
    let mut delegation = serde_json::to_value(delegation(&k.release)).unwrap();
    delegation["future"] = json!({"nested": true});
    let mut release = serde_json::to_value(release_payload()).unwrap();
    release["notes"] = json!("hello");
    release["file"]["mirror"] = json!("https://example.com");
    let mut delegation = sign_json(DELEGATION_PAYLOAD_TYPE, &delegation, &[&k.root]);
    let release = sign_json(RELEASE_PAYLOAD_TYPE, &release, &[&k.release]);
    delegation.signatures.insert(
        0,
        stremio_updater::DsseSignature {
            keyid: "unknown".into(),
            sig: "AAAA".into(),
        },
    );
    let mut raw: Value = serde_json::from_slice(&descriptor(&delegation, &release)).unwrap();
    raw["extra"] = json!([1, 2, 3]);
    raw["signed"]["future"] = json!(1);
    raw["signed"]["release"]["extra"] = json!(1);
    verify_descriptor_bytes(&serde_json::to_vec(&raw).unwrap(), &ctx(), &policy()).unwrap();
}

#[test]
fn tampered_payloads_are_rejected() {
    let k = keys();
    let mut release = k.default_release.clone();
    let mut payload = release_payload();
    payload.file.sha256 = "b".repeat(64);
    release.payload = STANDARD.encode(serde_json::to_vec(&payload).unwrap());
    assert!(matches!(
        verify_descriptor_bytes(
            &descriptor(&k.default_delegation, &release),
            &ctx(),
            &policy()
        ),
        Err(UpdaterError::Untrusted)
    ));

    let mut delegation = k.default_delegation.clone();
    let mut payload = self::delegation(&k.release);
    payload.seq = 99;
    delegation.payload = STANDARD.encode(serde_json::to_vec(&payload).unwrap());
    assert!(matches!(
        verify_descriptor_bytes(
            &descriptor(&delegation, &k.default_release),
            &ctx(),
            &policy()
        ),
        Err(UpdaterError::Untrusted)
    ));
}

#[test]
fn corrupted_signature_halves_are_rejected() {
    let k = keys();
    for offset in [5, 64 + 500] {
        let mut release = k.default_release.clone();
        let mut sig = STANDARD.decode(&release.signatures[0].sig).unwrap();
        sig[offset] ^= 0x10;
        release.signatures[0].sig = STANDARD.encode(sig);
        assert!(matches!(
            verify_descriptor_bytes(
                &descriptor(&k.default_delegation, &release),
                &ctx(),
                &policy()
            ),
            Err(UpdaterError::Untrusted)
        ));
    }
}

#[test]
fn untrusted_signers_are_rejected() {
    let k = keys();
    let delegation = sign_json(
        DELEGATION_PAYLOAD_TYPE,
        &delegation(&k.release),
        &[&k.other_root],
    );
    assert!(matches!(
        verify_descriptor_bytes(
            &descriptor(&delegation, &k.default_release),
            &ctx(),
            &policy()
        ),
        Err(UpdaterError::Untrusted)
    ));

    let release = sign_json(RELEASE_PAYLOAD_TYPE, &release_payload(), &[&k.root]);
    assert!(matches!(
        verify_descriptor_bytes(
            &descriptor(&k.default_delegation, &release),
            &ctx(),
            &policy()
        ),
        Err(UpdaterError::Untrusted)
    ));

    let mut relabeled = k.default_release.clone();
    relabeled.signatures[0].keyid = k.root.keyid();
    assert!(matches!(
        verify_descriptor_bytes(
            &descriptor(&k.default_delegation, &relabeled),
            &ctx(),
            &policy()
        ),
        Err(UpdaterError::Untrusted)
    ));
}

#[test]
fn rotation_accepts_any_trusted_root() {
    let k = keys();
    let delegation = sign_json(
        DELEGATION_PAYLOAD_TYPE,
        &delegation(&k.release),
        &[&k.other_root, &k.root],
    );
    let raw = descriptor(&delegation, &k.default_release);
    verify_descriptor_bytes(&raw, &ctx(), &policy()).unwrap();
    let only_other = TrustPolicy {
        root_keys: vec![k.other_root.public_key()],
        ..policy()
    };
    verify_descriptor_bytes(&raw, &ctx(), &only_other).unwrap();
}

#[test]
fn duplicate_keyids_are_counted_once() {
    let k = keys();
    let mut delegation = k.default_delegation.clone();
    let good = delegation.signatures[0].clone();
    let mut bad = good.clone();
    let mut sig = STANDARD.decode(&bad.sig).unwrap();
    sig[0] ^= 1;
    bad.sig = STANDARD.encode(sig);
    delegation.signatures = vec![bad, good];
    assert!(matches!(
        verify_descriptor_bytes(
            &descriptor(&delegation, &k.default_release),
            &ctx(),
            &policy()
        ),
        Err(UpdaterError::Untrusted)
    ));
}

#[test]
fn payload_types_are_enforced() {
    let k = keys();
    let mut release = k.default_release.clone();
    release.payload_type = DELEGATION_PAYLOAD_TYPE.into();
    assert!(matches!(
        verify_descriptor_bytes(
            &descriptor(&k.default_delegation, &release),
            &ctx(),
            &policy()
        ),
        Err(UpdaterError::PayloadType(_))
    ));
    let swapped = sign_json(DELEGATION_PAYLOAD_TYPE, &release_payload(), &[&k.root]);
    assert!(
        verify_descriptor_bytes(&descriptor(&swapped, &k.default_release), &ctx(), &policy())
            .is_err()
    );
}

#[test]
fn downgrade_and_same_version() {
    let raw = default_descriptor();
    let mut same = ctx();
    same.current_version = Version::new(5, 1, 0);
    assert!(matches!(
        verify_descriptor_bytes(&raw, &same, &policy()),
        Err(UpdaterError::Downgrade { .. })
    ));
    same.allow_same_version = true;
    verify_descriptor_bytes(&raw, &same, &policy()).unwrap();
    let mut newer = ctx();
    newer.current_version = Version::new(5, 2, 0);
    newer.allow_same_version = true;
    assert!(matches!(
        verify_descriptor_bytes(&raw, &newer, &policy()),
        Err(UpdaterError::Downgrade { .. })
    ));
    let mut prerelease = release_payload();
    prerelease.version = "5.0.0-rc.1".into();
    assert!(matches!(
        verify_with_release(&prerelease),
        Err(UpdaterError::Release(_))
    ));
    prerelease.version = "5.2.0-rc.1".into();
    assert!(matches!(
        verify_with_release(&prerelease),
        Err(UpdaterError::Release(_))
    ));
    let mut rc_release = prerelease.clone();
    rc_release.channel = "rc".into();
    let k = keys();
    let rc_env = sign_json(RELEASE_PAYLOAD_TYPE, &rc_release, &[&k.release]);
    let mut rc_ctx = ctx();
    rc_ctx.channel = "rc".into();
    verify_descriptor_bytes(
        &descriptor(&k.default_delegation, &rc_env),
        &rc_ctx,
        &policy(),
    )
    .unwrap();
    let mut build_meta = release_payload();
    build_meta.version = "5.0.0+build.2".into();
    assert!(matches!(
        verify_with_release(&build_meta),
        Err(UpdaterError::Downgrade { .. })
    ));
    prerelease.version = "not-a-version".into();
    assert!(matches!(
        verify_with_release(&prerelease),
        Err(UpdaterError::Release(_))
    ));
}

#[test]
fn product_channel_arch_must_match() {
    let raw = default_descriptor();
    for (product, channel, arch) in [
        ("stremio-shell-macos", "stable", "x64"),
        ("stremio-shell-ng", "rc", "x64"),
        ("stremio-shell-ng", "stable", "arm64"),
        ("stremio-shell-ng", "stable", ""),
    ] {
        let ctx = VerifyContext {
            product: product.into(),
            channel: channel.into(),
            arch: arch.into(),
            ..ctx()
        };
        assert!(matches!(
            verify_descriptor_bytes(&raw, &ctx, &policy()),
            Err(UpdaterError::Release(_))
        ));
    }
    let mut payload = delegation(&keys().release);
    payload.products = vec!["stremio-shell-macos".into()];
    assert!(matches!(
        verify_with_delegation(&payload, &ctx(), &policy()),
        Err(UpdaterError::Delegation(_))
    ));
}

#[test]
fn delegation_validity_window_and_clock_floor() {
    let base = delegation(&keys().release);

    let mut expired = base.clone();
    expired.expires = rfc3339(NOW - 1);
    assert!(matches!(
        verify_with_delegation(&expired, &ctx(), &policy()),
        Err(UpdaterError::Delegation(_))
    ));

    let mut boundary = base.clone();
    boundary.expires = rfc3339(NOW);
    assert!(verify_with_delegation(&boundary, &ctx(), &policy()).is_err());

    let mut future = base.clone();
    future.not_before = rfc3339(NOW + 1);
    assert!(matches!(
        verify_with_delegation(&future, &ctx(), &policy()),
        Err(UpdaterError::Delegation(_))
    ));

    let mut stale_clock = ctx();
    stale_clock.now_unix = 0;
    let mut floor_expired = base.clone();
    floor_expired.not_before = rfc3339(BUILD_TIME - 10 * DAY);
    floor_expired.expires = rfc3339(BUILD_TIME - DAY);
    assert!(matches!(
        verify_with_delegation(&floor_expired, &stale_clock, &policy()),
        Err(UpdaterError::Delegation(_))
    ));

    let mut floor_valid = base.clone();
    floor_valid.not_before = rfc3339(BUILD_TIME - DAY);
    floor_valid.expires = rfc3339(BUILD_TIME + DAY);
    verify_with_delegation(&floor_valid, &stale_clock, &policy()).unwrap();

    let mut bad_time = base;
    bad_time.expires = "2027-13-01".into();
    assert!(verify_with_delegation(&bad_time, &ctx(), &policy()).is_err());
}

#[test]
fn delegation_seq_revocation() {
    let raw = default_descriptor();
    let revoked = TrustPolicy {
        min_delegation_seq: 2,
        ..policy()
    };
    assert!(matches!(
        verify_descriptor_bytes(&raw, &ctx(), &revoked),
        Err(UpdaterError::Delegation(_))
    ));
    let mut payload = delegation(&keys().release);
    payload.seq = 2;
    verify_with_delegation(&payload, &ctx(), &revoked).unwrap();
}

#[test]
fn delegation_keyid_must_match_keys() {
    let k = keys();
    let mut payload = delegation(&k.release);
    payload.keyid = k.root.keyid();
    assert!(matches!(
        verify_with_delegation(&payload, &ctx(), &policy()),
        Err(UpdaterError::Delegation(_))
    ));
    let mut payload = delegation(&k.release);
    payload.ed25519_pk = payload.ed25519_pk.to_uppercase();
    assert!(matches!(
        verify_with_delegation(&payload, &ctx(), &policy()),
        Err(UpdaterError::InvalidKey(_))
    ));
}

#[test]
fn file_entry_is_validated() {
    for path in [
        "stremio-shell-ng/../evil.exe",
        "/stremio-shell-ng/v5.1.0/a.exe",
        "https://evil.example/a.exe",
        "//evil.example/a.exe",
        "a\\..\\b.exe",
        "a/./b.exe",
        "a?x=1",
        "",
    ] {
        let mut payload = release_payload();
        payload.file.path = path.into();
        assert!(
            matches!(verify_with_release(&payload), Err(UpdaterError::Release(_))),
            "{path}"
        );
    }
    for size in [0, 1024 * 1024 * 1024 + 1] {
        let mut payload = release_payload();
        payload.file.size = size;
        assert!(matches!(
            verify_with_release(&payload),
            Err(UpdaterError::Release(_))
        ));
    }
    for sha in ["A".repeat(64), "a".repeat(63), "g".repeat(64)] {
        let mut payload = release_payload();
        payload.file.sha256 = sha;
        assert!(matches!(
            verify_with_release(&payload),
            Err(UpdaterError::Release(_))
        ));
    }
    let mut max = release_payload();
    max.file.size = 1024 * 1024 * 1024;
    verify_with_release(&max).unwrap();
}

#[test]
fn invalid_base64_is_rejected() {
    let k = keys();
    let mut release = k.default_release.clone();
    release.payload = "***".into();
    assert!(matches!(
        verify_descriptor_bytes(
            &descriptor(&k.default_delegation, &release),
            &ctx(),
            &policy()
        ),
        Err(UpdaterError::Malformed(_))
    ));
}

type Routes = Vec<(&'static str, u16, Vec<u8>)>;

fn serve(routes: impl FnOnce(&Url) -> Routes) -> Url {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = Url::parse(&format!(
        "http://127.0.0.1:{}/",
        listener.local_addr().unwrap().port()
    ))
    .unwrap();
    let routes = routes(&base);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..n]);
            }
            let line = String::from_utf8_lossy(&request);
            let target = line.split_whitespace().nth(1).unwrap_or("/");
            let path = target.split('?').next().unwrap_or("/").to_string();
            let (status, body) = routes
                .iter()
                .find(|(p, _, _)| *p == path)
                .map(|(_, s, b)| (*s, b.clone()))
                .unwrap_or((404, Vec::new()));
            let head = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
        }
    });
    base
}

fn local_policy(base: &Url) -> TrustPolicy {
    TrustPolicy {
        download_origin: base.clone(),
        check_hosts: vec![],
        ..policy()
    }
}

fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "stremio-updater-test-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn check_response_and_descriptor_fetching() {
    let product = "stremio-shell-ng";
    let base = serve(|base| {
        let good = json!({
            "versionDesc": base.join("stremio-shell-ng/[versions]/v5.1.0_x64.json?from=website&init=1").unwrap(),
            "version": "5.1.0",
            "extra": 1,
        });
        let bad = json!({
            "versionDesc": base.join("stremio-shell-macos/x.json").unwrap(),
            "version": "5.1.0",
        });
        vec![
            ("/ok", 200, serde_json::to_vec(&good).unwrap()),
            ("/bad", 200, serde_json::to_vec(&bad).unwrap()),
            ("/big", 200, vec![b' '; 16 * 1024 + 1]),
            ("/err", 500, b"{}".to_vec()),
            ("/desc", 200, default_descriptor()),
            ("/hugedesc", 200, vec![b'x'; 128 * 1024 + 1]),
        ]
    });
    let policy = local_policy(&base);
    let response = fetch_check_response(&base.join("ok").unwrap(), product, &policy).unwrap();
    assert_eq!(response.version, "5.1.0");
    assert!(matches!(
        fetch_check_response(&base.join("bad").unwrap(), product, &local_policy(&base)),
        Err(UpdaterError::Url(_))
    ));
    assert!(matches!(
        fetch_check_response(&base.join("big").unwrap(), product, &local_policy(&base)),
        Err(UpdaterError::TooLarge(_))
    ));
    assert!(matches!(
        fetch_check_response(&base.join("err").unwrap(), product, &local_policy(&base)),
        Err(UpdaterError::HttpStatus(500))
    ));
    assert!(matches!(
        fetch_check_response(
            &Url::parse("https://evil.example/updater/check").unwrap(),
            product,
            &local_policy(&base)
        ),
        Err(UpdaterError::Url(_))
    ));

    let local = local_policy(&base);
    let raw = fetch_descriptor_bytes(&base.join("desc?from=website").unwrap(), &local).unwrap();
    assert_eq!(raw, default_descriptor());
    assert!(matches!(
        fetch_descriptor_bytes(&base.join("hugedesc").unwrap(), &local),
        Err(UpdaterError::TooLarge(_))
    ));
    assert!(matches!(
        fetch_descriptor_bytes(&Url::parse("https://dl.strem.io/x.json").unwrap(), &local),
        Err(UpdaterError::Url(_))
    ));
}

#[test]
fn installer_download_is_verified() {
    let body = b"fake installer bytes".to_vec();
    let sha = hex::encode(Sha256::digest(&body));
    let base = serve(|_| {
        vec![
            ("/p/v5.1.0/good.exe", 200, body.clone()),
            ("/p/v5.1.0/bad.exe", 200, b"tampered installer!!".to_vec()),
            (
                "/p/v5.1.0/long.exe",
                200,
                [body.clone(), b"x".to_vec()].concat(),
            ),
        ]
    });
    let policy = local_policy(&base);
    let dir = scratch_dir("download");
    let release = |name: &str| stremio_updater::VerifiedRelease {
        product: "p".into(),
        channel: "stable".into(),
        arch: "x64".into(),
        version: Version::new(5, 1, 0),
        issued_at: rfc3339(NOW),
        url: base.join(&format!("p/v5.1.0/{name}")).unwrap(),
        relative_path: format!("p/v5.1.0/{name}"),
        size: body.len() as u64,
        sha256: sha.clone(),
        delegation_seq: 1,
        delegation_expires: NOW + DAY,
    };

    let mut progress = 0;
    let path = download_verified_installer(&release("good.exe"), &dir, &policy, |done, total| {
        assert_eq!(total, body.len() as u64);
        progress = done;
    })
    .unwrap();
    assert_eq!(progress, body.len() as u64);
    assert_eq!(std::fs::read(&path).unwrap(), body);
    assert!(!dir.join("good.exe.part").exists());

    let mut file = std::fs::File::open(&path).unwrap();
    stremio_updater::rehash_open_file(&mut file, body.len() as u64, &sha).unwrap();

    assert!(matches!(
        download_verified_installer(&release("bad.exe"), &dir, &policy, |_, _| {}),
        Err(UpdaterError::HashMismatch)
    ));
    assert!(!dir.join("bad.exe").exists() && !dir.join("bad.exe.part").exists());

    assert!(matches!(
        download_verified_installer(&release("long.exe"), &dir, &policy, |_, _| {}),
        Err(UpdaterError::SizeMismatch { .. })
    ));
    assert!(!dir.join("long.exe").exists() && !dir.join("long.exe.part").exists());

    let mut outside = release("good.exe");
    outside.url = Url::parse("https://evil.example/p/v5.1.0/good.exe").unwrap();
    assert!(matches!(
        download_verified_installer(&outside, &dir, &policy, |_, _| {}),
        Err(UpdaterError::Url(_))
    ));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn signing_key_files_roundtrip() {
    let k = keys();
    let json = serde_json::to_string(&k.release).unwrap();
    let restored: CompositeKeypair = serde_json::from_str(&json).unwrap();
    assert_eq!(restored.keyid(), k.release.keyid());
    let release = sign_json(RELEASE_PAYLOAD_TYPE, &release_payload(), &[&restored]);
    verify_descriptor_bytes(
        &descriptor(&k.default_delegation, &release),
        &ctx(),
        &policy(),
    )
    .unwrap();
}
