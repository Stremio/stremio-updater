use std::path::PathBuf;

use anyhow::{bail, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use clap::Args;
use stremio_updater::{
    CompositeKeypair, CompositePublicKey, DelegationPayload, DsseEnvelope, DELEGATION_PAYLOAD_TYPE,
};

use crate::{
    keys,
    util::{self, Product, DAY},
};

#[derive(Args)]
pub struct DelegateArgs {
    #[arg(long = "root-key", required = true)]
    pub root_keys: Vec<PathBuf>,
    #[arg(long)]
    pub delegate_key: PathBuf,
    #[arg(long)]
    pub seq: u64,
    #[arg(long, value_enum, value_delimiter = ',', default_values_t = Product::ALL)]
    pub products: Vec<Product>,
    #[arg(long, default_value_t = 730)]
    pub valid_days: u32,
    #[arg(long, default_value = "delegation.dsse.json")]
    pub out: PathBuf,
}

pub fn build_delegation(
    roots: &[CompositeKeypair],
    delegate: &CompositePublicKey,
    products: &[Product],
    seq: u64,
    not_before: i64,
    valid_days: u32,
) -> Result<DsseEnvelope> {
    if roots.is_empty() || products.is_empty() || seq == 0 || valid_days == 0 {
        bail!("a delegation needs root keys, products, seq >= 1 and valid_days >= 1");
    }
    let payload = DelegationPayload {
        keyid: delegate.keyid(),
        ed25519_pk: hex::encode(delegate.ed25519),
        slh_dsa_pk: hex::encode(delegate.slh_dsa),
        products: products.iter().map(|p| p.name().to_owned()).collect(),
        seq,
        not_before: util::rfc3339(not_before)?,
        expires: util::rfc3339(not_before + i64::from(valid_days) * DAY)?,
    };
    let bytes = serde_json::to_vec(&payload)?;
    Ok(DsseEnvelope {
        payload_type: DELEGATION_PAYLOAD_TYPE.into(),
        payload: STANDARD.encode(&bytes),
        signatures: roots
            .iter()
            .map(|root| root.sign_dsse(DELEGATION_PAYLOAD_TYPE, &bytes))
            .collect::<Result<_, _>>()?,
    })
}

pub fn decode_delegation(envelope: &DsseEnvelope) -> Result<DelegationPayload> {
    if envelope.payload_type != DELEGATION_PAYLOAD_TYPE {
        bail!(
            "unexpected delegation payload type {:?}",
            envelope.payload_type
        );
    }
    Ok(serde_json::from_slice(
        &STANDARD.decode(&envelope.payload)?,
    )?)
}

pub fn run(args: DelegateArgs) -> Result<()> {
    let roots = args
        .root_keys
        .iter()
        .map(|path| keys::read_keypair(path))
        .collect::<Result<Vec<_>>>()?;
    let delegate = keys::read_public_key(&args.delegate_key)?;
    let envelope = build_delegation(
        &roots,
        &delegate,
        &args.products,
        args.seq,
        util::now_unix(),
        args.valid_days,
    )?;
    keys::write_new(&args.out, &serde_json::to_vec_pretty(&envelope)?, false)?;
    let payload = decode_delegation(&envelope)?;
    eprintln!(
        "wrote {} delegating {} for {:?}, seq {}, valid until {}",
        args.out.display(),
        payload.keyid,
        payload.products,
        payload.seq,
        payload.expires
    );
    Ok(())
}
