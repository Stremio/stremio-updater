use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use reqwest::{
    blocking::{Client, Response},
    redirect, StatusCode,
};
use sha2::{Digest, Sha256};
use url::Url;

use crate::{
    error::UpdaterError,
    policy::TrustPolicy,
    types::{UpdateCheckResponse, VerifiedRelease},
    verify::is_under_origin,
};

pub const CHECK_RESPONSE_LIMIT: u64 = 16 * 1024;
pub const DESCRIPTOR_LIMIT: u64 = 128 * 1024;
const MAX_REDIRECTS: usize = 3;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const METADATA_TIMEOUT: Duration = Duration::from_secs(30);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30 * 60);

fn is_test_local(url: &Url) -> bool {
    cfg!(feature = "test-roots")
        && url.scheme() == "http"
        && matches!(url.host_str(), Some("127.0.0.1" | "localhost"))
}

fn is_allowed(url: &Url, hosts: &[String]) -> bool {
    is_test_local(url)
        || (url.scheme() == "https"
            && url
                .host_str()
                .is_some_and(|host| hosts.iter().any(|allowed| allowed == host)))
}

fn client(hosts: Vec<String>, timeout: Duration) -> Result<Client, UpdaterError> {
    let policy = redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() > MAX_REDIRECTS {
            attempt.error("too many redirects")
        } else if is_allowed(attempt.url(), &hosts) {
            attempt.follow()
        } else {
            attempt.error("redirect target is not allowed")
        }
    });
    Ok(Client::builder()
        .https_only(!cfg!(feature = "test-roots"))
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(timeout)
        .redirect(policy)
        .referer(false)
        .no_gzip()
        .no_brotli()
        .no_zstd()
        .no_deflate()
        .build()?)
}

fn origin_hosts(policy: &TrustPolicy) -> Vec<String> {
    policy
        .download_origin
        .host_str()
        .map(|h| vec![h.to_owned()])
        .unwrap_or_default()
}

fn get_ok(client: &Client, url: &Url) -> Result<Response, UpdaterError> {
    let response = client.get(url.clone()).send()?;
    if response.status() != StatusCode::OK {
        return Err(UpdaterError::HttpStatus(response.status().as_u16()));
    }
    Ok(response)
}

fn read_limited(response: Response, limit: u64) -> Result<Vec<u8>, UpdaterError> {
    let mut body = Vec::new();
    response.take(limit + 1).read_to_end(&mut body)?;
    if body.len() as u64 > limit {
        return Err(UpdaterError::TooLarge(limit));
    }
    Ok(body)
}

pub fn fetch_check_response(
    endpoint: &Url,
    product: &str,
    policy: &TrustPolicy,
) -> Result<UpdateCheckResponse, UpdaterError> {
    if !is_allowed(endpoint, &policy.check_hosts) {
        return Err(UpdaterError::Url(format!(
            "{endpoint} is not an allowed check endpoint"
        )));
    }
    let client = client(policy.check_hosts.clone(), METADATA_TIMEOUT)?;
    let body = read_limited(get_ok(&client, endpoint)?, CHECK_RESPONSE_LIMIT)?;
    let response: UpdateCheckResponse =
        serde_json::from_slice(&body).map_err(|e| UpdaterError::Malformed(e.to_string()))?;
    let prefix = format!("{}{}/", policy.download_origin, product);
    if !response.version_desc.as_str().starts_with(&prefix)
        || !is_under_origin(&response.version_desc, &policy.download_origin)
    {
        return Err(UpdaterError::Url(format!(
            "{} is outside {prefix}",
            response.version_desc
        )));
    }
    Ok(response)
}

pub fn fetch_descriptor_bytes(url: &Url, policy: &TrustPolicy) -> Result<Vec<u8>, UpdaterError> {
    if !is_under_origin(url, &policy.download_origin) {
        return Err(UpdaterError::Url(format!(
            "{url} is outside {}",
            policy.download_origin
        )));
    }
    let client = client(origin_hosts(policy), METADATA_TIMEOUT)?;
    read_limited(get_ok(&client, url)?, DESCRIPTOR_LIMIT)
}

struct PartFile {
    path: PathBuf,
    keep: bool,
}

impl Drop for PartFile {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub fn download_verified_installer(
    release: &VerifiedRelease,
    dest_dir: &Path,
    policy: &TrustPolicy,
    mut on_progress: impl FnMut(u64, u64),
) -> Result<PathBuf, UpdaterError> {
    if !is_under_origin(&release.url, &policy.download_origin) {
        return Err(UpdaterError::Url(format!(
            "{} is outside {}",
            release.url, policy.download_origin
        )));
    }
    let file_name = release
        .relative_path
        .rsplit('/')
        .next()
        .filter(|name| !name.is_empty() && *name != "." && *name != "..")
        .ok_or_else(|| UpdaterError::Release("installer path has no file name".into()))?;
    let dest = dest_dir.join(file_name);
    let part_path = dest_dir.join(format!("{file_name}.part"));
    match fs::remove_file(&part_path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part_path)?;
    let mut part = PartFile {
        path: part_path,
        keep: false,
    };

    let client = client(origin_hosts(policy), DOWNLOAD_TIMEOUT)?;
    let response = get_ok(&client, &release.url)?;
    if let Some(length) = response.content_length() {
        if length != release.size {
            return Err(UpdaterError::SizeMismatch {
                expected: release.size,
                actual: length,
            });
        }
    }
    let mut reader = response.take(release.size + 1);
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > release.size {
            return Err(UpdaterError::SizeMismatch {
                expected: release.size,
                actual: total,
            });
        }
        hasher.update(&buffer[..read]);
        file.write_all(&buffer[..read])?;
        on_progress(total, release.size);
    }
    if total != release.size {
        return Err(UpdaterError::SizeMismatch {
            expected: release.size,
            actual: total,
        });
    }
    if hex::encode(hasher.finalize()) != release.sha256 {
        return Err(UpdaterError::HashMismatch);
    }
    file.sync_all()?;
    drop(file);
    fs::rename(&part.path, &dest)?;
    part.keep = true;
    Ok(dest)
}

pub fn rehash_open_file(
    file: &mut File,
    expected_size: u64,
    expected_sha256: &str,
) -> Result<(), UpdaterError> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let copied = std::io::copy(&mut file.take(expected_size + 1), &mut hasher)?;
    if copied != expected_size {
        return Err(UpdaterError::SizeMismatch {
            expected: expected_size,
            actual: copied,
        });
    }
    if hex::encode(hasher.finalize()) != expected_sha256 {
        return Err(UpdaterError::HashMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_allowlist() {
        let hosts = vec!["www.strem.io".to_string()];
        assert!(is_allowed(
            &Url::parse("https://www.strem.io/updater/check").unwrap(),
            &hosts
        ));
        assert!(!is_allowed(
            &Url::parse("http://www.strem.io/updater/check").unwrap(),
            &hosts
        ));
        assert!(!is_allowed(
            &Url::parse("https://www.strem.io.evil.com/").unwrap(),
            &hosts
        ));
        assert_eq!(
            is_allowed(&Url::parse("http://127.0.0.1:1/").unwrap(), &hosts),
            cfg!(feature = "test-roots")
        );
    }

    #[test]
    fn rehash_detects_changes() {
        let dir =
            std::env::temp_dir().join(format!("stremio-updater-rehash-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("file.bin");
        fs::write(&path, b"installer").unwrap();
        let sha = hex::encode(Sha256::digest(b"installer"));
        let mut file = File::open(&path).unwrap();
        rehash_open_file(&mut file, 9, &sha).unwrap();
        rehash_open_file(&mut file, 9, &sha).unwrap();
        assert!(matches!(
            rehash_open_file(&mut file, 8, &sha),
            Err(UpdaterError::SizeMismatch { .. })
        ));
        assert!(matches!(
            rehash_open_file(&mut file, 10, &sha),
            Err(UpdaterError::SizeMismatch { .. })
        ));
        assert!(matches!(
            rehash_open_file(&mut file, 9, &"0".repeat(64)),
            Err(UpdaterError::HashMismatch)
        ));
        fs::remove_dir_all(&dir).unwrap();
    }
}
