use std::{collections::HashMap, path::PathBuf, process::ExitCode};

use anyhow::{bail, Result};
use clap::Args;
use semver::Version;
use serde::Serialize;
use stremio_updater::{
    download_verified_installer, fetch_check_response, fetch_descriptor_bytes,
    policy::DEFAULT_CHECK_HOSTS, verify_descriptor_bytes, TrustPolicy, VerifiedRelease,
    VerifyContext, PRODUCTION_ROOT_KEYS,
};
use url::Url;

use crate::{
    keys, osverify,
    util::{self, Channel, Product, ARCHES, DAY},
};

#[derive(Args)]
pub struct VerifyLiveArgs {
    #[arg(long, default_value_t = 180)]
    pub warn_expiry_days: i64,
    #[arg(long)]
    pub skip_download: bool,
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub root_pubkeys: Option<PathBuf>,
}

#[derive(Serialize)]
struct CheckResult {
    host: String,
    product: &'static str,
    channel: &'static str,
    arch: &'static str,
    ok: bool,
    version: Option<String>,
    installer: Option<String>,
    delegation_expires: Option<String>,
    os_verified: Option<String>,
    warnings: Vec<String>,
    error: Option<String>,
}

fn check_endpoint(host: &str, product: Product, channel: Channel, arch: &str) -> Result<Url> {
    let mut url = Url::parse(&format!("https://{host}/updater/check"))?;
    url.query_pairs_mut()
        .append_pair("product", product.name())
        .append_pair("arch", arch);
    if channel == Channel::Rc {
        url.query_pairs_mut().append_pair("rc", "true");
    }
    Ok(url)
}

fn fetch_and_verify(
    host: &str,
    product: Product,
    channel: Channel,
    arch: &str,
    policy: &TrustPolicy,
) -> Result<VerifiedRelease> {
    let endpoint = check_endpoint(host, product, channel, arch)?;
    let response = fetch_check_response(&endpoint, product.name(), policy)?;
    let raw = fetch_descriptor_bytes(&response.version_desc, policy)?;
    let ctx = VerifyContext {
        product: product.name().into(),
        channel: channel.name().into(),
        arch: arch.into(),
        current_version: Version::new(0, 0, 0),
        allow_same_version: false,
        now_unix: util::now_unix(),
    };
    let release = verify_descriptor_bytes(&raw, &ctx, policy)?;
    if Version::parse(&response.version).ok().as_ref() != Some(&release.version) {
        bail!(
            "check endpoint advertises {} but the descriptor signs {}",
            response.version,
            release.version
        );
    }
    Ok(release)
}

fn download_and_verify(release: &VerifiedRelease, policy: &TrustPolicy) -> Result<String> {
    let dir = tempfile::tempdir()?;
    let path = download_verified_installer(release, dir.path(), policy, |_, _| {})?;
    let expected_version = release.version.to_string();
    osverify::verify_file(
        &path,
        path.extension()
            .is_some_and(|e| e == "dmg")
            .then_some(expected_version.as_str()),
        Some((release.size, &release.sha256)),
    )
}

pub fn run(args: VerifyLiveArgs) -> Result<ExitCode> {
    let root_keys = match &args.root_pubkeys {
        Some(path) => keys::read_root_pubkeys(path)?,
        None => PRODUCTION_ROOT_KEYS.to_vec(),
    };
    let policy = TrustPolicy {
        root_keys,
        ..TrustPolicy::production()
    };
    let mut os_results: HashMap<(String, String, String), Result<String, String>> = HashMap::new();
    let mut results = Vec::new();
    for host in DEFAULT_CHECK_HOSTS {
        for product in Product::ALL {
            for channel in Channel::ALL {
                for arch in ARCHES {
                    let mut result = CheckResult {
                        host: host.to_string(),
                        product: product.name(),
                        channel: channel.name(),
                        arch,
                        ok: false,
                        version: None,
                        installer: None,
                        delegation_expires: None,
                        os_verified: None,
                        warnings: Vec::new(),
                        error: None,
                    };
                    match fetch_and_verify(host, product, channel, arch, &policy) {
                        Ok(release) => {
                            result.ok = true;
                            result.version = Some(release.version.to_string());
                            result.installer = Some(release.url.to_string());
                            result.delegation_expires =
                                util::rfc3339(release.delegation_expires).ok();
                            let days_left = (release.delegation_expires - util::now_unix()) / DAY;
                            if days_left < args.warn_expiry_days {
                                result
                                    .warnings
                                    .push(format!("delegation expires in {days_left} days"));
                            }
                            if !args.skip_download && product.is_native_host() {
                                let cache_key = (
                                    release.url.to_string(),
                                    release.version.to_string(),
                                    release.sha256.clone(),
                                );
                                let outcome = os_results.entry(cache_key).or_insert_with(|| {
                                    download_and_verify(&release, &policy)
                                        .map_err(|e| format!("{e:#}"))
                                });
                                match outcome {
                                    Ok(summary) => result.os_verified = Some(summary.clone()),
                                    Err(error) => {
                                        result.ok = false;
                                        result.error = Some(error.clone());
                                    }
                                }
                            }
                        }
                        Err(error) => result.error = Some(format!("{error:#}")),
                    }
                    results.push(result);
                }
            }
        }
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&results)?);
    } else {
        for r in &results {
            let status = if !r.ok {
                "FAIL"
            } else if r.warnings.is_empty() {
                "ok"
            } else {
                "WARN"
            };
            let detail = r
                .error
                .clone()
                .or_else(|| r.version.clone().map(|v| format!("v{v}")))
                .unwrap_or_default();
            println!(
                "{status:4} {} {} {} {}: {detail}{}",
                r.host,
                r.product,
                r.channel,
                r.arch,
                r.warnings
                    .iter()
                    .map(|w| format!(" [{w}]"))
                    .collect::<String>()
            );
        }
    }
    let failed = results.iter().filter(|r| !r.ok).count();
    let warned = results.iter().filter(|r| !r.warnings.is_empty()).count();
    eprintln!(
        "{} checks, {failed} failed, {warned} with warnings",
        results.len()
    );
    Ok(if failed > 0 {
        ExitCode::FAILURE
    } else if warned > 0 {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_match_shell_query_format() {
        assert_eq!(
            check_endpoint("www.strem.io", Product::ShellNg, Channel::Rc, "arm64")
                .unwrap()
                .as_str(),
            "https://www.strem.io/updater/check?product=stremio-shell-ng&arch=arm64&rc=true"
        );
        assert_eq!(
            check_endpoint(
                "www.stremio.com",
                Product::ShellMacos,
                Channel::Stable,
                "x64"
            )
            .unwrap()
            .as_str(),
            "https://www.stremio.com/updater/check?product=stremio-shell-macos&arch=x64"
        );
    }
}
