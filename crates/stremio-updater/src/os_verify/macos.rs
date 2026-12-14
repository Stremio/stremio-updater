use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};

use core_foundation::url::CFURL;
use security_framework::os::macos::code_signing::{Flags, SecRequirement, SecStaticCode};

use crate::error::UpdaterError;

pub const MACOS_REQUIREMENT: &str = "anchor apple generic and identifier \"com.westbridge.stremio5-mac\" and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"BH62GT22G7\" and notarized";
const HDIUTIL: &str = "/usr/bin/hdiutil";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacOsVerification {
    pub bundle_version: String,
}

fn os_error(context: &str, error: impl std::fmt::Display) -> UpdaterError {
    UpdaterError::OsVerify(format!("{context}: {error}"))
}

pub fn verify_macos_app(
    app_path: &Path,
    expected_version: Option<&str>,
) -> Result<MacOsVerification, UpdaterError> {
    let url = CFURL::from_path(app_path, true)
        .ok_or_else(|| os_error("invalid app path", app_path.display()))?;
    let code = SecStaticCode::from_path(&url, Flags::NONE)
        .map_err(|e| os_error("SecStaticCodeCreateWithPath", e))?;
    let requirement = SecRequirement::from_str(MACOS_REQUIREMENT)
        .map_err(|e| os_error("SecRequirementCreateWithString", e))?;
    code.check_validity(
        Flags::CHECK_ALL_ARCHITECTURES | Flags::CHECK_NESTED_CODE | Flags::STRICT_VALIDATE,
        &requirement,
    )
    .map_err(|e| os_error("SecStaticCodeCheckValidity", e))?;

    let info: plist::Dictionary = plist::from_file(app_path.join("Contents/Info.plist"))
        .map_err(|e| os_error("Info.plist", e))?;
    let bundle_version = info
        .get("CFBundleShortVersionString")
        .and_then(|v| v.as_string())
        .ok_or_else(|| os_error("Info.plist", "missing CFBundleShortVersionString"))?
        .to_owned();
    if let Some(expected) = expected_version {
        if bundle_version != expected {
            return Err(os_error(
                "version mismatch",
                format!("bundle has {bundle_version}, expected {expected}"),
            ));
        }
    }
    Ok(MacOsVerification { bundle_version })
}

struct Mount {
    point: PathBuf,
    mounted: bool,
}

impl Mount {
    fn unmount(mut self) -> Result<(), UpdaterError> {
        self.mounted = false;
        let output = Command::new(HDIUTIL)
            .arg("detach")
            .arg("-force")
            .arg(&self.point)
            .stdin(Stdio::null())
            .output()?;
        if !output.status.success() {
            return Err(os_error(
                "hdiutil detach",
                String::from_utf8_lossy(&output.stderr).trim(),
            ));
        }
        std::fs::remove_dir(&self.point)?;
        Ok(())
    }
}

impl Drop for Mount {
    fn drop(&mut self) {
        if self.mounted {
            let _ = Command::new(HDIUTIL)
                .arg("detach")
                .arg("-force")
                .arg(&self.point)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = std::fs::remove_dir(&self.point);
        }
    }
}

pub fn verify_macos_dmg(
    dmg_path: &Path,
    expected_version: Option<&str>,
) -> Result<MacOsVerification, UpdaterError> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let point =
        std::env::temp_dir().join(format!("stremio-updater-{}-{nanos}", std::process::id()));
    std::fs::create_dir(&point)?;
    let output = Command::new(HDIUTIL)
        .args([
            "attach",
            "-nobrowse",
            "-readonly",
            "-noautoopen",
            "-mountpoint",
        ])
        .arg(&point)
        .arg(dmg_path)
        .stdin(Stdio::null())
        .output()?;
    if !output.status.success() {
        let _ = std::fs::remove_dir(&point);
        return Err(os_error(
            "hdiutil attach",
            String::from_utf8_lossy(&output.stderr).trim(),
        ));
    }
    let mount = Mount {
        point,
        mounted: true,
    };
    let verified = verify_macos_app(&mount.point.join("Stremio.app"), expected_version);
    let unmounted = mount.unmount();
    match (verified, unmounted) {
        (Ok(v), Ok(())) => Ok(v),
        (Err(e), _) => Err(e),
        (Ok(_), Err(e)) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requirement_compiles() {
        SecRequirement::from_str(MACOS_REQUIREMENT).unwrap();
    }

    #[test]
    fn rejects_apple_system_app() {
        assert!(verify_macos_app(Path::new("/System/Applications/Calculator.app"), None).is_err());
    }

    #[test]
    #[ignore]
    fn verify_installed_stremio_app() {
        let verification = verify_macos_app(Path::new("/Applications/Stremio.app"), None).unwrap();
        assert!(!verification.bundle_version.is_empty());
        assert!(verify_macos_app(Path::new("/Applications/Stremio.app"), Some("0.0.0")).is_err());
    }
}
