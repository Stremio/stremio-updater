use std::{
    ffi::{c_void, CStr},
    fs::{File, OpenOptions},
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle},
    path::Path,
    ptr,
};

use windows_sys::{
    core::PCSTR,
    Win32::{
        Foundation::{
            CERT_E_REVOCATION_FAILURE, CRYPT_E_NO_REVOCATION_CHECK, CRYPT_E_REVOCATION_OFFLINE,
            CRYPT_E_REVOKED,
        },
        Security::{
            Cryptography::{
                szOID_COMMON_NAME, szOID_COUNTRY_NAME, szOID_ORGANIZATION_NAME,
                CertGetEnhancedKeyUsage, CertGetNameStringW, CERT_CONTEXT, CERT_NAME_ATTR_TYPE,
                CTL_USAGE,
            },
            WinTrust::{
                WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain,
                WTHelperProvDataFromStateData, WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2,
                WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL,
                WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4, WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
                WTD_REVOKE_NONE, WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE,
                WTD_STATEACTION_VERIFY, WTD_UI_NONE,
            },
        },
        Storage::FileSystem::FILE_SHARE_READ,
    },
};

use crate::error::UpdaterError;

pub const EXPECTED_ORGANIZATION: &str = "Smart Code OOD";
pub const EXPECTED_COMMON_NAME: &str = "Smart Code OOD";
pub const EXPECTED_COUNTRY: &str = "BG";
const CODE_SIGNING_EKU: &str = "1.3.6.1.5.5.7.3.3";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationMode {
    BackgroundOnline,
    InstallCacheOnly,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsVerification {
    pub revocation_checked: bool,
    pub organization: String,
    pub common_name: String,
    pub country: String,
}

fn os_error(message: impl Into<String>) -> UpdaterError {
    UpdaterError::OsVerify(message.into())
}

pub fn open_locked_for_verify(path: &Path) -> Result<File, UpdaterError> {
    Ok(OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)?)
}

pub fn verify_windows_pe_path(
    path: &Path,
    mode: RevocationMode,
) -> Result<WindowsVerification, UpdaterError> {
    let file = open_locked_for_verify(path)?;
    verify_windows_pe_handle(&file, path, mode)
}

struct TrustSession {
    file_info: WINTRUST_FILE_INFO,
    data: WINTRUST_DATA,
    status: i32,
}

impl TrustSession {
    fn run(file: &File, wide_path: &[u16], revocation: u32, flags: u32) -> Box<Self> {
        let mut session = Box::new(TrustSession {
            file_info: WINTRUST_FILE_INFO {
                cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
                pcwszFilePath: wide_path.as_ptr(),
                hFile: file.as_raw_handle(),
                pgKnownSubject: ptr::null_mut(),
            },
            data: WINTRUST_DATA::default(),
            status: 0,
        });
        let file_info = ptr::addr_of_mut!(session.file_info);
        session.data = WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: revocation,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: file_info },
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: flags,
            ..WINTRUST_DATA::default()
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        session.status = unsafe {
            WinVerifyTrust(
                ptr::null_mut(),
                &mut action,
                ptr::addr_of_mut!(session.data).cast::<c_void>(),
            )
        };
        session
    }
}

impl Drop for TrustSession {
    fn drop(&mut self) {
        self.data.dwStateAction = WTD_STATEACTION_CLOSE;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        unsafe {
            WinVerifyTrust(
                ptr::null_mut(),
                &mut action,
                ptr::addr_of_mut!(self.data).cast::<c_void>(),
            );
        }
    }
}

pub fn verify_windows_pe_handle(
    file: &File,
    path: &Path,
    mode: RevocationMode,
) -> Result<WindowsVerification, UpdaterError> {
    let full_path = std::path::absolute(path)?;
    let wide_path: Vec<u16> = full_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let offline_flags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4;

    let (session, revocation_checked) = match mode {
        RevocationMode::BackgroundOnline => {
            let online = TrustSession::run(
                file,
                &wide_path,
                WTD_REVOKE_WHOLECHAIN,
                WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | WTD_DISABLE_MD2_MD4,
            );
            match online.status {
                0 => (online, true),
                CRYPT_E_REVOKED => return Err(os_error("signing certificate is revoked")),
                CERT_E_REVOCATION_FAILURE
                | CRYPT_E_NO_REVOCATION_CHECK
                | CRYPT_E_REVOCATION_OFFLINE => {
                    drop(online);
                    (
                        TrustSession::run(file, &wide_path, WTD_REVOKE_NONE, offline_flags),
                        false,
                    )
                }
                status => return Err(status_error(status)),
            }
        }
        RevocationMode::InstallCacheOnly => (
            TrustSession::run(file, &wide_path, WTD_REVOKE_NONE, offline_flags),
            false,
        ),
    };
    if session.status != 0 {
        return Err(status_error(session.status));
    }

    let cert = unsafe { leaf_certificate(&session) }?;
    let organization = unsafe { subject_attribute(cert, szOID_ORGANIZATION_NAME) };
    let common_name = unsafe { subject_attribute(cert, szOID_COMMON_NAME) };
    let country = unsafe { subject_attribute(cert, szOID_COUNTRY_NAME) };
    for (field, actual, expected) in [
        ("O", &organization, EXPECTED_ORGANIZATION),
        ("CN", &common_name, EXPECTED_COMMON_NAME),
        ("C", &country, EXPECTED_COUNTRY),
    ] {
        if !actual.trim().eq_ignore_ascii_case(expected) {
            return Err(os_error(format!(
                "signer {field} is {actual:?}, expected {expected:?}"
            )));
        }
    }
    if !unsafe { has_code_signing_eku(cert) } {
        return Err(os_error("signer certificate lacks the code signing EKU"));
    }
    Ok(WindowsVerification {
        revocation_checked,
        organization,
        common_name,
        country,
    })
}

fn status_error(status: i32) -> UpdaterError {
    os_error(format!("WinVerifyTrust returned 0x{:08X}", status as u32))
}

unsafe fn leaf_certificate(session: &TrustSession) -> Result<*const CERT_CONTEXT, UpdaterError> {
    let provider = WTHelperProvDataFromStateData(session.data.hWVTStateData);
    if provider.is_null() {
        return Err(os_error("no provider data"));
    }
    let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
    if signer.is_null() {
        return Err(os_error("no signer"));
    }
    let cert = WTHelperGetProvCertFromChain(signer, 0);
    if cert.is_null() || (*cert).pCert.is_null() {
        return Err(os_error("no signer certificate"));
    }
    Ok((*cert).pCert)
}

unsafe fn subject_attribute(cert: *const CERT_CONTEXT, oid: PCSTR) -> String {
    let oid = oid.cast::<c_void>();
    let len = CertGetNameStringW(cert, CERT_NAME_ATTR_TYPE, 0, oid, ptr::null_mut(), 0);
    if len <= 1 {
        return String::new();
    }
    let mut buffer = vec![0u16; len as usize];
    let written = CertGetNameStringW(cert, CERT_NAME_ATTR_TYPE, 0, oid, buffer.as_mut_ptr(), len);
    String::from_utf16_lossy(&buffer[..written.saturating_sub(1) as usize])
}

unsafe fn has_code_signing_eku(cert: *const CERT_CONTEXT) -> bool {
    let mut size = 0u32;
    if CertGetEnhancedKeyUsage(cert, 0, ptr::null_mut(), &mut size) == 0 || size == 0 {
        return false;
    }
    let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
    let usage = buffer.as_mut_ptr().cast::<CTL_USAGE>();
    if CertGetEnhancedKeyUsage(cert, 0, usage, &mut size) == 0 {
        return false;
    }
    let usage = &*usage;
    (0..usage.cUsageIdentifier as usize).any(|i| {
        let oid = *usage.rgpszUsageIdentifier.add(i);
        !oid.is_null() && CStr::from_ptr(oid.cast()).to_bytes() == CODE_SIGNING_EKU.as_bytes()
    })
}
