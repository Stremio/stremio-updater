use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use clap::Args;
use semver::Version;
use serde::Serialize;
use sha2::{Digest, Sha256};
use stremio_updater::{
    policy::DEFAULT_DOWNLOAD_ORIGIN, verify_descriptor_bytes, CompositeKeypair, CompositePublicKey,
    DsseEnvelope, ReleaseFile, ReleasePayload, SignedBlock, TrustPolicy, VerifyContext,
    PRODUCTION_ROOT_KEYS, RELEASE_PAYLOAD_TYPE,
};

use crate::{
    delegate::decode_delegation,
    keys, osverify, s3,
    util::{self, Channel, Product, ARCHES, DAY},
};

const DELEGATION_WARN_DAYS: i64 = 365;
const DELEGATION_MIN_DAYS: i64 = 180;

#[derive(Args, Clone)]
pub struct CommonArgs {
    #[arg(long, value_enum)]
    pub product: Product,
    #[arg(long)]
    pub tag: String,
    #[arg(long)]
    pub delegation: PathBuf,
    #[arg(long)]
    pub release_key: PathBuf,
    #[arg(long)]
    pub root_pubkeys: Option<PathBuf>,
    #[arg(long = "verified-sha256", value_name = "ARCH=SHA256")]
    pub verified_sha256: Vec<String>,
    #[arg(long)]
    pub out_dir: Option<PathBuf>,
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long)]
    pub skip_cdn_check: bool,
    #[arg(long)]
    pub skip_os_verify: bool,
    #[arg(long)]
    pub allow_short_delegation: bool,
}

#[derive(Args)]
pub struct PublishArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    #[arg(long, value_enum)]
    pub channel: Channel,
}

#[derive(Args)]
pub struct PromoteArgs {
    #[command(flatten)]
    pub common: CommonArgs,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    pub arch: &'static str,
    pub file_name: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Copy)]
pub struct Target<'a> {
    pub product: Product,
    pub tag: &'a str,
    pub version: &'a Version,
    pub channel: Channel,
}

#[derive(Debug)]
pub struct DescriptorFile {
    pub name: String,
    pub signed_arch: &'static str,
    pub json: Vec<u8>,
}

#[derive(Serialize)]
struct LegacyFile<'a> {
    url: String,
    checksum: &'a str,
    os: &'a str,
    date: &'a str,
}

#[derive(Serialize)]
struct Descriptor<'a> {
    version: &'a str,
    tag: &'a str,
    released: &'a str,
    arch: &'a str,
    files: Vec<LegacyFile<'a>>,
    signed: SignedBlock,
}

pub fn run_publish(args: PublishArgs) -> Result<()> {
    run(&args.common, args.channel, false)
}

pub fn run_promote(args: PromoteArgs) -> Result<()> {
    run(&args.common, Channel::Stable, true)
}

pub fn version_from_tag(tag: &str) -> Result<Version> {
    let version = tag
        .strip_prefix('v')
        .and_then(|v| Version::parse(v).ok())
        .filter(|v| v.pre.is_empty() && v.build.is_empty())
        .with_context(|| format!("tag {tag:?} must look like vX.Y.Z"))?;
    Ok(version)
}

pub fn select_artifacts(
    product: Product,
    names: &[String],
) -> Result<BTreeMap<&'static str, String>> {
    let mut selected = BTreeMap::new();
    for arch in ARCHES {
        let suffix = format!("_{arch}.{}", product.extension());
        let matches: Vec<_> = names.iter().filter(|n| n.ends_with(&suffix)).collect();
        match matches.as_slice() {
            [name] => {
                selected.insert(arch, (*name).clone());
            }
            [] => bail!("no *{suffix} artifact found (have {names:?})"),
            _ => bail!("ambiguous *{suffix} artifacts: {matches:?}"),
        }
    }
    Ok(selected)
}

fn parse_verified_hashes(values: &[String]) -> Result<BTreeMap<String, String>> {
    values
        .iter()
        .map(|value| {
            let (arch, sha) = value
                .split_once('=')
                .with_context(|| format!("--verified-sha256 {value:?} must be ARCH=SHA256"))?;
            if !ARCHES.contains(&arch) || sha.len() != 64 {
                bail!("invalid --verified-sha256 {value:?}");
            }
            Ok((arch.to_owned(), sha.to_ascii_lowercase()))
        })
        .collect()
}

pub fn check_delegation_for_publish(
    delegation: &DsseEnvelope,
    release_key: &CompositePublicKey,
    product: Product,
    now: i64,
    allow_short: bool,
) -> Result<()> {
    let payload = decode_delegation(delegation)?;
    if payload.keyid != release_key.keyid() {
        bail!(
            "delegation is for key {}, but the release key is {}",
            payload.keyid,
            release_key.keyid()
        );
    }
    if !payload.products.iter().any(|p| p == product.name()) {
        bail!("delegation does not cover {}", product.name());
    }
    if util::parse_rfc3339(&payload.not_before)? > now {
        bail!("delegation is not valid before {}", payload.not_before);
    }
    let remaining_days = (util::parse_rfc3339(&payload.expires)? - now) / DAY;
    if remaining_days < DELEGATION_MIN_DAYS && !allow_short {
        bail!(
            "delegation expires in {remaining_days} days (< {DELEGATION_MIN_DAYS}); issue a new one or pass --allow-short-delegation"
        );
    }
    if remaining_days < DELEGATION_WARN_DAYS {
        eprintln!(
            "warning: delegation expires in {remaining_days} days ({})",
            payload.expires
        );
    }
    Ok(())
}

pub fn descriptor_name(tag: &str, arch: &str) -> String {
    if arch.is_empty() {
        format!("{tag}.json")
    } else {
        format!("{tag}_{arch}.json")
    }
}

pub fn descriptor_dir(product: Product, channel: Channel) -> String {
    match channel {
        Channel::Rc => format!("{}/{}/[versions]/rc/", s3::BUCKET, product.name()),
        Channel::Stable => format!("{}/{}/[versions]/", s3::BUCKET, product.name()),
    }
}

pub fn build_descriptors(
    target: Target,
    artifacts: &[Artifact],
    delegation: &DsseEnvelope,
    release_key: &CompositeKeypair,
    issued_at: &str,
) -> Result<Vec<DescriptorFile>> {
    let Target {
        product,
        tag,
        channel,
        ..
    } = target;
    let version = target.version.to_string();
    let mut out = Vec::new();
    for artifact in artifacts {
        let path = format!("{}/{tag}/{}", product.name(), artifact.file_name);
        let payload = serde_json::to_vec(&ReleasePayload {
            product: product.name().into(),
            channel: channel.name().into(),
            arch: artifact.arch.into(),
            version: version.clone(),
            issued_at: issued_at.into(),
            file: ReleaseFile {
                path: path.clone(),
                size: artifact.size,
                sha256: artifact.sha256.clone(),
            },
        })?;
        let signed = SignedBlock {
            delegation: delegation.clone(),
            release: DsseEnvelope {
                payload_type: RELEASE_PAYLOAD_TYPE.into(),
                payload: STANDARD.encode(&payload),
                signatures: vec![release_key.sign_dsse(RELEASE_PAYLOAD_TYPE, &payload)?],
            },
        };
        let url = format!("{DEFAULT_DOWNLOAD_ORIGIN}{path}");
        let aliases: &[&str] = if artifact.arch == "x64" {
            &["x64", ""]
        } else {
            &[artifact.arch]
        };
        for alias in aliases {
            let descriptor = Descriptor {
                version: &version,
                tag,
                released: issued_at,
                arch: alias,
                files: vec![LegacyFile {
                    url: url.clone(),
                    checksum: &artifact.sha256,
                    os: product.os(),
                    date: issued_at,
                }],
                signed: signed.clone(),
            };
            let mut json = serde_json::to_vec_pretty(&descriptor)?;
            json.push(b'\n');
            out.push(DescriptorFile {
                name: descriptor_name(tag, alias),
                signed_arch: artifact.arch,
                json,
            });
        }
    }
    Ok(out)
}

pub fn self_verify(
    descriptor: &DescriptorFile,
    target: Target,
    artifact: &Artifact,
    policy: &TrustPolicy,
    now: i64,
) -> Result<()> {
    let version = target.version;
    let ctx = VerifyContext {
        product: target.product.name().into(),
        channel: target.channel.name().into(),
        arch: descriptor.signed_arch.into(),
        current_version: version.clone(),
        allow_same_version: true,
        now_unix: now,
    };
    let verified = verify_descriptor_bytes(&descriptor.json, &ctx, policy)
        .with_context(|| format!("self-verification of {} failed", descriptor.name))?;
    if verified.version != *version
        || verified.size != artifact.size
        || verified.sha256 != artifact.sha256
        || !verified
            .relative_path
            .ends_with(&format!("/{}", artifact.file_name))
    {
        bail!(
            "{} does not describe {}",
            descriptor.name,
            artifact.file_name
        );
    }
    let outer: serde_json::Value = serde_json::from_slice(&descriptor.json)
        .with_context(|| format!("parse outer JSON of {}", descriptor.name))?;
    let expected_outer_arch = if descriptor.name == format!("{}.json", target.tag) {
        ""
    } else {
        descriptor.signed_arch
    };
    let expected_url = format!(
        "{DEFAULT_DOWNLOAD_ORIGIN}{}/{}/{}",
        target.product.name(),
        target.tag,
        artifact.file_name
    );
    if outer["version"].as_str() != Some(&version.to_string())
        || outer["tag"].as_str() != Some(target.tag)
        || outer["arch"].as_str() != Some(expected_outer_arch)
        || outer["files"][0]["url"].as_str() != Some(&expected_url)
        || outer["files"][0]["checksum"].as_str() != Some(&artifact.sha256)
        || outer["files"][0]["os"].as_str() != Some(target.product.os())
    {
        bail!(
            "{} outer legacy fields do not match release",
            descriptor.name
        );
    }
    Ok(())
}

fn trust_policy(root_pubkeys: Option<&Path>) -> Result<TrustPolicy> {
    let root_keys = match root_pubkeys {
        Some(path) => keys::read_root_pubkeys(path)?,
        None => PRODUCTION_ROOT_KEYS.to_vec(),
    };
    if root_keys.is_empty() {
        bail!(
            "no root public keys: PRODUCTION_ROOT_KEYS is empty and --root-pubkeys was not given"
        );
    }
    Ok(TrustPolicy {
        root_keys,
        ..TrustPolicy::production()
    })
}

fn cdn_check(product: Product, tag: &str, artifact: &Artifact) -> Result<()> {
    let url = format!(
        "{DEFAULT_DOWNLOAD_ORIGIN}{}/{tag}/{}",
        product.name(),
        artifact.file_name
    );
    let response = reqwest::blocking::Client::builder()
        .https_only(true)
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(30 * 60))
        .no_gzip()
        .no_brotli()
        .no_zstd()
        .no_deflate()
        .build()?
        .get(&url)
        .send()?
        .error_for_status()?;
    let mut hasher = Sha256::new();
    let size = std::io::copy(&mut response.take(artifact.size + 1), &mut hasher)?;
    let sha256 = hex::encode(hasher.finalize());
    if size != artifact.size || sha256 != artifact.sha256 {
        bail!(
            "{url} serves {size} bytes / {sha256}, expected {} / {}",
            artifact.size,
            artifact.sha256
        );
    }
    eprintln!("cdn ok: {url}");
    Ok(())
}

fn check_rc_matches(
    product: Product,
    tag: &str,
    version: &Version,
    artifacts: &[Artifact],
    policy: &TrustPolicy,
    work: &Path,
    now: i64,
) -> Result<()> {
    for artifact in artifacts {
        let name = descriptor_name(tag, artifact.arch);
        let local = work.join(format!("rc-{name}"));
        s3::download(
            &format!("{}{name}", descriptor_dir(product, Channel::Rc)),
            &local,
        )
        .with_context(|| format!("promote requires the rc descriptor {name}"))?;
        let ctx = VerifyContext {
            product: product.name().into(),
            channel: Channel::Rc.name().into(),
            arch: artifact.arch.into(),
            current_version: version.clone(),
            allow_same_version: true,
            now_unix: now,
        };
        let rc = verify_descriptor_bytes(&std::fs::read(&local)?, &ctx, policy)
            .with_context(|| format!("rc descriptor {name} does not verify"))?;
        if rc.sha256 != artifact.sha256 || rc.size != artifact.size {
            bail!(
                "{} changed since the rc descriptor {name} was signed",
                artifact.file_name
            );
        }
    }
    Ok(())
}

fn run(args: &CommonArgs, channel: Channel, promote: bool) -> Result<()> {
    let product = args.product;
    let tag = args.tag.as_str();
    let version = version_from_tag(tag)?;
    let now = util::now_unix();
    let release_key = keys::read_keypair(&args.release_key)?;
    let delegation: DsseEnvelope = serde_json::from_slice(
        &std::fs::read(&args.delegation)
            .with_context(|| format!("read {}", args.delegation.display()))?,
    )
    .context("parse delegation")?;
    check_delegation_for_publish(
        &delegation,
        &release_key.public_key(),
        product,
        now,
        args.allow_short_delegation,
    )?;
    let policy = trust_policy(args.root_pubkeys.as_deref())?;
    let verified_hashes = parse_verified_hashes(&args.verified_sha256)?;
    if !args.skip_os_verify && !product.is_native_host() {
        bail!(
            "{} installers can only be OS-verified on their own platform; verify them there and pass --skip-os-verify with --verified-sha256",
            product.name()
        );
    }

    let work = tempfile::tempdir()?;
    let artifact_dir = format!("{}/{}/{tag}/", s3::BUCKET, product.name());
    let names: Vec<String> = s3::ls(&artifact_dir)?.into_iter().map(|o| o.name).collect();
    let mut artifacts = Vec::new();
    for (arch, file_name) in select_artifacts(product, &names)? {
        let local = work.path().join(&file_name);
        eprintln!("downloading {artifact_dir}{file_name}");
        s3::download(&format!("{artifact_dir}{file_name}"), &local)?;
        let (size, sha256) = util::hash_file(&local)?;
        if let Some(expected) = verified_hashes.get(arch) {
            if *expected != sha256 {
                bail!("{file_name} has sha256 {sha256}, but {expected} was OS-verified");
            }
        }
        if !args.skip_os_verify {
            let expected_version = version.to_string();
            let summary = osverify::verify_file(
                &local,
                (product == Product::ShellMacos).then_some(expected_version.as_str()),
                Some((size, &sha256)),
            )?;
            eprintln!("{file_name}: {summary}");
        }
        let artifact = Artifact {
            arch,
            file_name,
            size,
            sha256,
        };
        if !args.skip_cdn_check {
            cdn_check(product, tag, &artifact)?;
        }
        artifacts.push(artifact);
    }
    if args.skip_os_verify && verified_hashes.len() != ARCHES.len() {
        eprintln!("warning: publishing without OS verification evidence for every arch");
    }

    if promote {
        check_rc_matches(
            product,
            tag,
            &version,
            &artifacts,
            &policy,
            work.path(),
            now,
        )?;
    }

    let target = Target {
        product,
        tag,
        version: &version,
        channel,
    };
    let issued_at = util::rfc3339(now)?;
    let descriptors = build_descriptors(target, &artifacts, &delegation, &release_key, &issued_at)?;
    for descriptor in &descriptors {
        let artifact = artifacts
            .iter()
            .find(|a| a.arch == descriptor.signed_arch)
            .context("descriptor without artifact")?;
        self_verify(descriptor, target, artifact, &policy, now)?;
    }

    let out_dir = args
        .out_dir
        .clone()
        .unwrap_or_else(|| work.path().join("descriptors"));
    std::fs::create_dir_all(&out_dir)?;
    let destination = descriptor_dir(product, channel);
    for descriptor in &descriptors {
        let local = out_dir.join(&descriptor.name);
        std::fs::write(&local, &descriptor.json)?;
        eprintln!(
            "verified {} -> {destination}{}",
            local.display(),
            descriptor.name
        );
    }
    if args.dry_run {
        for descriptor in &descriptors {
            println!("{}", String::from_utf8_lossy(&descriptor.json));
        }
        eprintln!("dry run: nothing uploaded");
        return Ok(());
    }
    let mut pending = Vec::new();
    for descriptor in &descriptors {
        let uri = format!("{destination}{}", descriptor.name);
        if s3::exists(&uri)? {
            let existing_path = work.path().join(format!("existing-{}", descriptor.name));
            s3::download(&uri, &existing_path)?;
            let existing_file = DescriptorFile {
                name: descriptor.name.clone(),
                signed_arch: descriptor.signed_arch,
                json: std::fs::read(&existing_path)?,
            };
            let artifact = artifacts
                .iter()
                .find(|a| a.arch == descriptor.signed_arch)
                .context("descriptor without artifact")?;
            self_verify(&existing_file, target, artifact, &policy, now)
                .with_context(|| format!("{uri} already exists with conflicting release data"))?;
            eprintln!("already published and verified {uri}");
        } else {
            pending.push((descriptor, uri));
        }
    }
    for (descriptor, uri) in pending {
        s3::upload_public_json_if_absent(&out_dir.join(&descriptor.name), &uri)?;
        eprintln!("uploaded {uri}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use stremio_updater::DescriptorEnvelope;

    use super::*;
    use crate::{delegate::build_delegation, keys::KeygenArgs};

    #[test]
    fn tags_and_artifacts() {
        assert_eq!(version_from_tag("v5.1.2").unwrap(), Version::new(5, 1, 2));
        for bad in ["5.1.2", "v5.1", "v5.1.2-rc.1", "v5.1.2+x", "vX"] {
            assert!(version_from_tag(bad).is_err(), "{bad}");
        }
        let names = vec![
            "Stremio_x64.dmg".to_string(),
            "Stremio_arm64.dmg".to_string(),
            "notes.txt".to_string(),
        ];
        let selected = select_artifacts(Product::ShellMacos, &names).unwrap();
        assert_eq!(selected["x64"], "Stremio_x64.dmg");
        assert_eq!(selected["arm64"], "Stremio_arm64.dmg");
        assert!(select_artifacts(Product::ShellNg, &names).is_err());
        assert!(select_artifacts(Product::ShellMacos, &names[..1]).is_err());
        let dup = [names.clone(), vec!["Other_x64.dmg".into()]].concat();
        assert!(select_artifacts(Product::ShellMacos, &dup).is_err());
        assert_eq!(
            descriptor_dir(Product::ShellNg, Channel::Rc),
            "s3://stremio-artifacts/stremio-shell-ng/[versions]/rc/"
        );
        assert_eq!(
            descriptor_dir(Product::ShellMacos, Channel::Stable),
            "s3://stremio-artifacts/stremio-shell-macos/[versions]/"
        );
    }

    #[test]
    fn keygen_delegate_sign_verify_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        keys::keygen(KeygenArgs {
            out_dir: dir.path().to_path_buf(),
        })
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for name in keys::ROOT_KEY_FILES.iter().chain([&keys::RELEASE_KEY_FILE]) {
                let mode = std::fs::metadata(dir.path().join(name))
                    .unwrap()
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o777, 0o600, "{name}");
            }
        }
        assert!(keys::keygen(KeygenArgs {
            out_dir: dir.path().to_path_buf(),
        })
        .is_err());

        let roots: Vec<_> = keys::ROOT_KEY_FILES
            .iter()
            .map(|name| keys::read_keypair(&dir.path().join(name)).unwrap())
            .collect();
        let release_pub =
            keys::read_public_key(&dir.path().join(keys::RELEASE_PUBKEY_FILE)).unwrap();
        let release = keys::read_keypair(&dir.path().join(keys::RELEASE_KEY_FILE)).unwrap();
        assert_eq!(release.public_key(), release_pub);
        assert_eq!(
            keys::read_public_key(&dir.path().join(keys::RELEASE_KEY_FILE)).unwrap(),
            release_pub
        );

        let now = util::now_unix();
        let delegation =
            build_delegation(&roots, &release_pub, &Product::ALL, 1, now - DAY, 730).unwrap();
        assert_eq!(delegation.signatures.len(), 2);
        check_delegation_for_publish(&delegation, &release_pub, Product::ShellNg, now, false)
            .unwrap();
        assert!(check_delegation_for_publish(
            &delegation,
            &roots[0].public_key(),
            Product::ShellNg,
            now,
            false
        )
        .is_err());
        let short =
            build_delegation(&roots, &release_pub, &[Product::ShellNg], 1, now - DAY, 100).unwrap();
        assert!(
            check_delegation_for_publish(&short, &release_pub, Product::ShellNg, now, false)
                .is_err()
        );
        check_delegation_for_publish(&short, &release_pub, Product::ShellNg, now, true).unwrap();
        assert!(
            check_delegation_for_publish(&short, &release_pub, Product::ShellMacos, now, true)
                .is_err()
        );

        let policy = trust_policy(Some(&dir.path().join(keys::ROOT_PUBKEYS_FILE))).unwrap();
        assert_eq!(trust_policy(None).unwrap().root_keys.len(), 2);
        let version = Version::new(5, 1, 2);
        let artifacts = vec![
            Artifact {
                arch: "arm64",
                file_name: "StremioSetup_arm64.exe".into(),
                size: 10,
                sha256: "b".repeat(64),
            },
            Artifact {
                arch: "x64",
                file_name: "StremioSetup_x64.exe".into(),
                size: 20,
                sha256: "a".repeat(64),
            },
        ];
        let issued_at = util::rfc3339(now).unwrap();
        let target = Target {
            product: Product::ShellNg,
            tag: "v5.1.2",
            version: &version,
            channel: Channel::Rc,
        };
        let descriptors =
            build_descriptors(target, &artifacts, &delegation, &release, &issued_at).unwrap();
        let names: Vec<_> = descriptors.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(
            names,
            ["v5.1.2_arm64.json", "v5.1.2_x64.json", "v5.1.2.json"]
        );

        for descriptor in &descriptors {
            let artifact = artifacts
                .iter()
                .find(|a| a.arch == descriptor.signed_arch)
                .unwrap();
            self_verify(descriptor, target, artifact, &policy, now).unwrap();
            let stable = Target {
                channel: Channel::Stable,
                ..target
            };
            assert!(self_verify(descriptor, stable, artifact, &policy, now).is_err());
            let macos = Target {
                product: Product::ShellMacos,
                ..target
            };
            assert!(self_verify(descriptor, macos, artifact, &policy, now).is_err());

            let legacy: serde_json::Value = serde_json::from_slice(&descriptor.json).unwrap();
            assert_eq!(legacy["version"], "5.1.2");
            assert_eq!(legacy["tag"], "v5.1.2");
            assert_eq!(legacy["files"][0]["checksum"], artifact.sha256);
            assert_eq!(
                legacy["files"][0]["url"],
                format!(
                    "https://dl.strem.io/stremio-shell-ng/v5.1.2/{}",
                    artifact.file_name
                )
            );
            assert_eq!(
                legacy["arch"],
                if descriptor.name == "v5.1.2.json" {
                    ""
                } else {
                    descriptor.signed_arch
                }
            );
            let envelope: DescriptorEnvelope = serde_json::from_slice(&descriptor.json).unwrap();
            assert_eq!(envelope.signed.release.signatures[0].keyid, release.keyid());

            let ctx = VerifyContext {
                product: "stremio-shell-ng".into(),
                channel: "rc".into(),
                arch: descriptor.signed_arch.into(),
                current_version: Version::new(5, 1, 1),
                allow_same_version: false,
                now_unix: now,
            };
            let verified = verify_descriptor_bytes(&descriptor.json, &ctx, &policy).unwrap();
            assert_eq!(
                verified.url.as_str(),
                format!(
                    "https://dl.strem.io/stremio-shell-ng/v5.1.2/{}",
                    artifact.file_name
                )
            );
        }
    }
}
