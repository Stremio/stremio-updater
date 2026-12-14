use std::{path::Path, process::Command};

use anyhow::{bail, Context, Result};

pub const BUCKET: &str = "s3://stremio-artifacts";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S3Object {
    pub name: String,
    pub size: u64,
}

fn aws(args: &[&str], path: Option<&Path>) -> Result<std::process::Output> {
    let mut command = Command::new("aws");
    command.arg("s3").args(args);
    if let Some(path) = path {
        command.arg(path);
    }
    command.output().context("run aws cli")
}

pub fn parse_listing(listing: &str) -> Vec<S3Object> {
    listing
        .lines()
        .filter_map(|line| {
            let (date, rest) = line.trim_start().split_once(' ')?;
            let (time, rest) = rest.split_once(' ')?;
            if date.len() != 10 || time.len() != 8 {
                return None;
            }
            let (size, name) = rest.trim_start().split_once(' ')?;
            Some(S3Object {
                size: size.parse().ok()?,
                name: name.to_owned(),
            })
        })
        .collect()
}

pub fn ls(prefix: &str) -> Result<Vec<S3Object>> {
    let output = aws(&["ls", "--no-paginate", prefix], None)?;
    if !output.status.success() {
        if output.status.code() == Some(1) && output.stdout.is_empty() {
            return Ok(Vec::new());
        }
        bail!(
            "aws s3 ls {prefix} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(parse_listing(&String::from_utf8_lossy(&output.stdout)))
}

pub fn exists(uri: &str) -> Result<bool> {
    let (dir, name) = uri.rsplit_once('/').context("invalid s3 uri")?;
    Ok(ls(&format!("{dir}/"))?.iter().any(|o| o.name == name))
}

pub fn download(uri: &str, dest: &Path) -> Result<()> {
    let output = aws(&["cp", "--only-show-errors", uri], Some(dest))?;
    if !output.status.success() {
        bail!(
            "aws s3 cp {uri} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

pub fn upload_public_json_if_absent(src: &Path, uri: &str) -> Result<()> {
    let rest = uri
        .strip_prefix("s3://")
        .context("s3 uri must start with s3://")?;
    let (bucket, key) = rest.split_once('/').context("invalid s3 uri")?;
    let output = Command::new("aws")
        .args([
            "s3api",
            "put-object",
            "--bucket",
            bucket,
            "--key",
            key,
            "--acl",
            "public-read",
            "--content-type",
            "application/json",
            "--if-none-match",
            "*",
            "--body",
        ])
        .arg(src)
        .output()
        .context("run aws cli")?;
    if !output.status.success() {
        bail!(
            "aws s3api put-object to {uri} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_aws_listing() {
        let listing = "                           PRE old/\n2024-05-01 10:11:12   12345 Stremio_x64.dmg\n2024-05-01 10:11:13 987654321 Stremio 5_arm64.dmg\n";
        assert_eq!(
            parse_listing(listing),
            vec![
                S3Object {
                    name: "Stremio_x64.dmg".into(),
                    size: 12345
                },
                S3Object {
                    name: "Stremio 5_arm64.dmg".into(),
                    size: 987654321
                },
            ]
        );
    }
}
