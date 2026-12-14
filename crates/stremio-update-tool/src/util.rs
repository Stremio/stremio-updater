use std::{fs::File, io::Read, path::Path};

use anyhow::{Context, Result};
use clap::ValueEnum;
use sha2::{Digest, Sha256};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

pub const DAY: i64 = 86_400;
pub const ARCHES: [&str; 2] = ["x64", "arm64"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Product {
    #[value(name = "stremio-shell-macos")]
    ShellMacos,
    #[value(name = "stremio-shell-ng")]
    ShellNg,
}

impl Product {
    pub const ALL: [Product; 2] = [Product::ShellMacos, Product::ShellNg];

    pub fn name(self) -> &'static str {
        match self {
            Product::ShellMacos => "stremio-shell-macos",
            Product::ShellNg => "stremio-shell-ng",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Product::ShellMacos => "dmg",
            Product::ShellNg => "exe",
        }
    }

    pub fn os(self) -> &'static str {
        match self {
            Product::ShellMacos => "macos",
            Product::ShellNg => "windows",
        }
    }

    pub fn is_native_host(self) -> bool {
        match self {
            Product::ShellMacos => cfg!(target_os = "macos"),
            Product::ShellNg => cfg!(windows),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Channel {
    Rc,
    Stable,
}

impl Channel {
    pub const ALL: [Channel; 2] = [Channel::Stable, Channel::Rc];

    pub fn name(self) -> &'static str {
        match self {
            Channel::Rc => "rc",
            Channel::Stable => "stable",
        }
    }
}

pub fn now_unix() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

pub fn rfc3339(unix: i64) -> Result<String> {
    Ok(OffsetDateTime::from_unix_timestamp(unix)?.format(&Rfc3339)?)
}

pub fn parse_rfc3339(value: &str) -> Result<i64> {
    Ok(OffsetDateTime::parse(value, &Rfc3339)
        .with_context(|| format!("invalid RFC 3339 timestamp {value:?}"))?
        .unix_timestamp())
}

pub fn hash_file(path: &Path) -> Result<(u64, String)> {
    let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        size += read as u64;
        hasher.update(&buffer[..read]);
    }
    Ok((size, hex::encode(hasher.finalize())))
}
