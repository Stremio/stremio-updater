use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use clap::Args;
use serde::{Deserialize, Serialize};
use stremio_updater::{CompositeKeypair, CompositePublicKey};

pub const ROOT_KEY_FILES: [&str; 2] = ["root-1.key.json", "root-2.key.json"];
pub const RELEASE_KEY_FILE: &str = "release-k1.key.json";
pub const RELEASE_PUBKEY_FILE: &str = "release-k1.pub.json";
pub const ROOT_PUBKEYS_FILE: &str = "root-pubkeys.json";

#[derive(Args)]
pub struct KeygenArgs {
    #[arg(long, default_value = ".")]
    pub out_dir: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublicKeyFile {
    pub keyid: String,
    pub ed25519_pk: String,
    pub slh_dsa_pk: String,
}

impl PublicKeyFile {
    pub fn from_key(key: &CompositePublicKey) -> Self {
        Self {
            keyid: key.keyid(),
            ed25519_pk: hex::encode(key.ed25519),
            slh_dsa_pk: hex::encode(key.slh_dsa),
        }
    }

    pub fn to_key(&self) -> Result<CompositePublicKey> {
        let key = CompositePublicKey::from_hex(&self.ed25519_pk, &self.slh_dsa_pk)?;
        if key.keyid() != self.keyid {
            bail!("keyid {} does not match its public keys", self.keyid);
        }
        Ok(key)
    }
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let raw = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_slice(&raw).with_context(|| format!("parse {}", path.display()))
}

pub fn read_keypair(path: &Path) -> Result<CompositeKeypair> {
    read_json(path)
}

pub fn read_public_key(path: &Path) -> Result<CompositePublicKey> {
    read_json::<PublicKeyFile>(path)?.to_key()
}

pub fn read_root_pubkeys(path: &Path) -> Result<Vec<CompositePublicKey>> {
    read_json::<Vec<PublicKeyFile>>(path)?
        .iter()
        .map(PublicKeyFile::to_key)
        .collect()
}

pub fn write_new(path: &Path, contents: &[u8], secret: bool) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = secret;
    let mut file = options
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    file.write_all(contents)?;
    file.sync_all()?;
    Ok(())
}

pub fn root_keys_snippet(keys: &[CompositePublicKey]) -> String {
    let bytes = |b: &[u8; 32]| {
        b.iter()
            .map(|x| format!("0x{x:02x}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut out = String::from("pub const PRODUCTION_ROOT_KEYS: &[CompositePublicKey] = &[\n");
    for key in keys {
        out.push_str(&format!(
            "    CompositePublicKey {{\n        ed25519: [{}],\n        slh_dsa: [{}],\n    }},\n",
            bytes(&key.ed25519),
            bytes(&key.slh_dsa)
        ));
    }
    out.push_str("];\n");
    out
}

pub fn keygen(args: KeygenArgs) -> Result<()> {
    fs::create_dir_all(&args.out_dir)?;
    let mut roots = Vec::new();
    for name in ROOT_KEY_FILES {
        let key = CompositeKeypair::generate()?;
        write_new(
            &args.out_dir.join(name),
            &serde_json::to_vec_pretty(&key)?,
            true,
        )?;
        eprintln!("wrote {name} ({})", key.keyid());
        roots.push(key.public_key());
    }
    let release = CompositeKeypair::generate()?;
    write_new(
        &args.out_dir.join(RELEASE_KEY_FILE),
        &serde_json::to_vec_pretty(&release)?,
        true,
    )?;
    write_new(
        &args.out_dir.join(RELEASE_PUBKEY_FILE),
        &serde_json::to_vec_pretty(&PublicKeyFile::from_key(&release.public_key()))?,
        false,
    )?;
    eprintln!("wrote {RELEASE_KEY_FILE} ({})", release.keyid());
    let pubkeys: Vec<_> = roots.iter().map(PublicKeyFile::from_key).collect();
    write_new(
        &args.out_dir.join(ROOT_PUBKEYS_FILE),
        &serde_json::to_vec_pretty(&pubkeys)?,
        false,
    )?;
    print!("{}", root_keys_snippet(&roots));
    Ok(())
}
