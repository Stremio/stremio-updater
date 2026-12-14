use std::path::{Path, PathBuf};

use anyhow::Result;
use clap::Args;

use crate::util;

#[derive(Args)]
pub struct VerifyOsArgs {
    #[arg(long)]
    pub file: PathBuf,
    #[arg(long)]
    pub expected_version: Option<String>,
}

pub fn run(args: VerifyOsArgs) -> Result<()> {
    let hash = if args.file.is_file() {
        Some(util::hash_file(&args.file)?)
    } else {
        None
    };
    let summary = verify_file(
        &args.file,
        args.expected_version.as_deref(),
        hash.as_ref().map(|(size, sha256)| (*size, sha256.as_str())),
    )?;
    println!("{}: {summary}", args.file.display());
    if let Some((size, sha256)) = hash {
        println!("size={size}");
        println!("sha256={sha256}");
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn verify_file(
    path: &Path,
    expected_version: Option<&str>,
    expected_hash: Option<(u64, &str)>,
) -> Result<String> {
    use anyhow::bail;
    use stremio_updater::os_verify::macos::{verify_macos_app, verify_macos_dmg};

    if let Some((size, sha256)) = expected_hash {
        let actual = util::hash_file(path)?;
        if actual != (size, sha256.to_owned()) {
            bail!("{} changed before verification", path.display());
        }
    }
    let verification = match path.extension().and_then(|e| e.to_str()) {
        Some("dmg") => verify_macos_dmg(path, expected_version)?,
        Some("app") => verify_macos_app(path, expected_version)?,
        _ => bail!("expected a .dmg or .app on macOS"),
    };
    Ok(format!(
        "valid Developer ID signature, notarized, version {}",
        verification.bundle_version
    ))
}

#[cfg(windows)]
pub fn verify_file(
    path: &Path,
    expected_version: Option<&str>,
    expected_hash: Option<(u64, &str)>,
) -> Result<String> {
    use anyhow::bail;
    use stremio_updater::{
        os_verify::windows::{open_locked_for_verify, verify_windows_pe_handle, RevocationMode},
        rehash_open_file,
    };

    if expected_version.is_some() {
        bail!("--expected-version is only checked for macOS bundles");
    }
    if !path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
    {
        bail!("expected an .exe on Windows");
    }
    let mut file = open_locked_for_verify(path)?;
    if let Some((size, sha256)) = expected_hash {
        rehash_open_file(&mut file, size, sha256)?;
    }
    let verification = verify_windows_pe_handle(&file, path, RevocationMode::BackgroundOnline)?;
    Ok(format!(
        "valid Authenticode signature by O={}, CN={}, C={} (revocation checked: {})",
        verification.organization,
        verification.common_name,
        verification.country,
        verification.revocation_checked
    ))
}

#[cfg(not(any(target_os = "macos", windows)))]
pub fn verify_file(
    _path: &Path,
    _expected_version: Option<&str>,
    _expected_hash: Option<(u64, &str)>,
) -> Result<String> {
    anyhow::bail!("native OS signature verification is only available on macOS and Windows")
}
