use sha2::{Digest, Sha256};
use slh_dsa::Sha2_128s;

use crate::error::UpdaterError;

pub const ED25519_PK_LEN: usize = 32;
pub const SLH_DSA_PK_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const SLH_DSA_SIG_LEN: usize = 7856;
pub const COMPOSITE_SIG_LEN: usize = ED25519_SIG_LEN + SLH_DSA_SIG_LEN;
const KEYID_DOMAIN: &[u8] = b"stremio-update/hybrid-v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CompositePublicKey {
    pub ed25519: [u8; ED25519_PK_LEN],
    pub slh_dsa: [u8; SLH_DSA_PK_LEN],
}

impl CompositePublicKey {
    pub fn from_hex(ed25519_pk: &str, slh_dsa_pk: &str) -> Result<Self, UpdaterError> {
        Ok(Self {
            ed25519: decode_key_hex(ed25519_pk).ok_or(UpdaterError::InvalidKey("ed25519"))?,
            slh_dsa: decode_key_hex(slh_dsa_pk).ok_or(UpdaterError::InvalidKey("slh-dsa"))?,
        })
    }

    pub fn keyid(&self) -> String {
        keyid(&self.ed25519, &self.slh_dsa)
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), UpdaterError> {
        if signature.len() != COMPOSITE_SIG_LEN {
            return Err(UpdaterError::SignatureLength(signature.len()));
        }
        let (ed25519_sig, slh_dsa_sig) = signature.split_at(ED25519_SIG_LEN);
        verify_ed25519(&self.ed25519, message, ed25519_sig)?;
        verify_slh_dsa(&self.slh_dsa, message, slh_dsa_sig)
    }
}

pub fn keyid(ed25519_pk: &[u8; ED25519_PK_LEN], slh_dsa_pk: &[u8; SLH_DSA_PK_LEN]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(KEYID_DOMAIN);
    hasher.update(ed25519_pk);
    hasher.update(slh_dsa_pk);
    hex::encode(hasher.finalize())
}

pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload_type.len() + payload.len() + 32);
    out.extend_from_slice(b"DSSEv1 ");
    out.extend_from_slice(payload_type.len().to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload_type.as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload.len().to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload);
    out
}

fn decode_key_hex(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 || !is_lower_hex(value) {
        return None;
    }
    hex::decode(value).ok()?.try_into().ok()
}

pub(crate) fn is_lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn verify_ed25519(pk: &[u8; 32], message: &[u8], signature: &[u8]) -> Result<(), UpdaterError> {
    let key = ed25519_dalek::VerifyingKey::from_bytes(pk)
        .map_err(|_| UpdaterError::InvalidKey("ed25519"))?;
    let signature = ed25519_dalek::Signature::from_slice(signature)
        .map_err(|_| UpdaterError::Ed25519Signature)?;
    key.verify_strict(message, &signature)
        .map_err(|_| UpdaterError::Ed25519Signature)
}

fn verify_slh_dsa(pk: &[u8; 32], message: &[u8], signature: &[u8]) -> Result<(), UpdaterError> {
    let key = slh_dsa::VerifyingKey::<Sha2_128s>::try_from(&pk[..])
        .map_err(|_| UpdaterError::InvalidKey("slh-dsa"))?;
    let signature = slh_dsa::Signature::<Sha2_128s>::try_from(signature)
        .map_err(|_| UpdaterError::SlhDsaSignature)?;
    key.try_verify_with_context(message, &[], &signature)
        .map_err(|_| UpdaterError::SlhDsaSignature)
}

#[cfg(feature = "signing")]
pub use signing::CompositeKeypair;

#[cfg(feature = "signing")]
mod signing {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use ed25519_dalek::Signer;
    use getrandom::SysRng;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use slh_dsa::{signature::RandomizedSigner, Sha2_128s};

    use super::{pae, CompositePublicKey, COMPOSITE_SIG_LEN};
    use crate::{error::UpdaterError, types::DsseSignature};

    pub struct CompositeKeypair {
        ed25519: ed25519_dalek::SigningKey,
        slh_dsa: slh_dsa::SigningKey<Sha2_128s>,
    }

    #[derive(Serialize, Deserialize)]
    struct KeyFile {
        keyid: String,
        ed25519_pk: String,
        slh_dsa_pk: String,
        ed25519_sk: String,
        slh_dsa_sk: String,
    }

    impl CompositeKeypair {
        pub fn generate() -> Result<Self, UpdaterError> {
            let mut entropy = [0u8; 80];
            getrandom::fill(&mut entropy)
                .map_err(|e| UpdaterError::KeyGeneration(e.to_string()))?;
            let ed_seed: [u8; 32] = entropy[0..32].try_into().expect("32-byte slice");
            let slh_dsa = slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(
                &entropy[32..48],
                &entropy[48..64],
                &entropy[64..80],
            );
            Ok(Self {
                ed25519: ed25519_dalek::SigningKey::from_bytes(&ed_seed),
                slh_dsa,
            })
        }

        pub fn public_key(&self) -> CompositePublicKey {
            let slh_dsa = self.slh_dsa.as_ref().to_bytes();
            CompositePublicKey {
                ed25519: self.ed25519.verifying_key().to_bytes(),
                slh_dsa: slh_dsa
                    .as_slice()
                    .try_into()
                    .expect("SLH-DSA-SHA2-128s public key is 32 bytes"),
            }
        }

        pub fn keyid(&self) -> String {
            self.public_key().keyid()
        }

        pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, UpdaterError> {
            let slh_dsa = self
                .slh_dsa
                .try_sign_with_rng(&mut SysRng, message)
                .map_err(|_| UpdaterError::SlhDsaSignature)?;
            let mut out = Vec::with_capacity(COMPOSITE_SIG_LEN);
            out.extend_from_slice(&self.ed25519.sign(message).to_bytes());
            out.extend_from_slice(&slh_dsa.to_bytes());
            Ok(out)
        }

        pub fn sign_dsse(
            &self,
            payload_type: &str,
            payload: &[u8],
        ) -> Result<DsseSignature, UpdaterError> {
            Ok(DsseSignature {
                keyid: self.keyid(),
                sig: STANDARD.encode(self.sign(&pae(payload_type, payload))?),
            })
        }

        fn to_key_file(&self) -> KeyFile {
            let public = self.public_key();
            KeyFile {
                keyid: public.keyid(),
                ed25519_pk: hex::encode(public.ed25519),
                slh_dsa_pk: hex::encode(public.slh_dsa),
                ed25519_sk: hex::encode(self.ed25519.to_bytes()),
                slh_dsa_sk: hex::encode(self.slh_dsa.to_bytes()),
            }
        }

        fn from_key_file(file: KeyFile) -> Result<Self, String> {
            let ed25519_sk: [u8; 32] = hex::decode(&file.ed25519_sk)
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or("invalid ed25519_sk")?;
            let slh_dsa_sk = hex::decode(&file.slh_dsa_sk).map_err(|_| "invalid slh_dsa_sk")?;
            let keypair = Self {
                ed25519: ed25519_dalek::SigningKey::from_bytes(&ed25519_sk),
                slh_dsa: slh_dsa::SigningKey::try_from(slh_dsa_sk.as_slice())
                    .map_err(|_| "invalid slh_dsa_sk")?,
            };
            let public = keypair.public_key();
            if hex::encode(public.ed25519) != file.ed25519_pk
                || hex::encode(public.slh_dsa) != file.slh_dsa_pk
                || public.keyid() != file.keyid
            {
                return Err("key file public fields do not match its secret keys".into());
            }
            Ok(keypair)
        }
    }

    impl Serialize for CompositeKeypair {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            self.to_key_file().serialize(serializer)
        }
    }

    impl<'de> Deserialize<'de> for CompositeKeypair {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            Self::from_key_file(KeyFile::deserialize(deserializer)?)
                .map_err(serde::de::Error::custom)
        }
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;
    use slh_dsa::Sha2_128s;

    use super::*;

    const RFC8032_VECTORS: &[(&str, &str, &str, &str)] = &[
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ];

    fn unhex(value: &str) -> Vec<u8> {
        hex::decode(value).unwrap()
    }

    #[test]
    fn rfc8032_ed25519_vectors() {
        for (sk, pk, msg, sig) in RFC8032_VECTORS {
            let pk: [u8; 32] = unhex(pk).try_into().unwrap();
            let signing = ed25519_dalek::SigningKey::from_bytes(&unhex(sk).try_into().unwrap());
            assert_eq!(signing.verifying_key().to_bytes(), pk);
            let expected = unhex(sig);
            use ed25519_dalek::Signer;
            assert_eq!(signing.sign(&unhex(msg)).to_bytes().to_vec(), expected);
            verify_ed25519(&pk, &unhex(msg), &expected).unwrap();
            let mut tampered = expected.clone();
            tampered[0] ^= 1;
            assert!(verify_ed25519(&pk, &unhex(msg), &tampered).is_err());
            assert!(verify_ed25519(&pk, b"other", &expected).is_err());
        }
    }

    #[test]
    fn ed25519_strict_rejects_non_canonical_s() {
        let (_, pk, msg, sig) = RFC8032_VECTORS[0];
        let pk: [u8; 32] = unhex(pk).try_into().unwrap();
        let mut sig = unhex(sig);
        let order: [u8; 32] =
            unhex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
                .try_into()
                .unwrap();
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = sig[32 + i] as u16 + order[i] as u16 + carry;
            sig[32 + i] = sum as u8;
            carry = sum >> 8;
        }
        assert!(verify_ed25519(&pk, &unhex(msg), &sig).is_err());
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Fips205 {
        parameter_set: String,
        key_gen: Vec<KeyGenCase>,
        sig_gen: Vec<SigGenCase>,
        sig_ver: Vec<SigVerCase>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct KeyGenCase {
        sk_seed: String,
        sk_prf: String,
        pk_seed: String,
        sk: String,
        pk: String,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SigGenCase {
        sk: String,
        pk: String,
        message: String,
        context: String,
        additional_randomness: Option<String>,
        signature: String,
        deterministic: bool,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SigVerCase {
        tc_id: u32,
        test_passed: bool,
        pk: String,
        message: String,
        context: String,
        signature: String,
    }

    fn fips205() -> Fips205 {
        let vectors: Fips205 =
            serde_json::from_str(include_str!("../tests/data/fips205-slh-dsa-sha2-128s.json"))
                .unwrap();
        assert_eq!(vectors.parameter_set, "SLH-DSA-SHA2-128s");
        vectors
    }

    #[test]
    fn fips205_keygen_vectors() {
        for case in fips205().key_gen {
            let key = slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(
                &unhex(&case.sk_seed),
                &unhex(&case.sk_prf),
                &unhex(&case.pk_seed),
            );
            assert_eq!(key.to_bytes().to_vec(), unhex(&case.sk));
            assert_eq!(key.as_ref().to_bytes().to_vec(), unhex(&case.pk));
        }
    }

    #[test]
    fn fips205_siggen_vectors() {
        let cases = fips205().sig_gen;
        assert!(cases
            .iter()
            .any(|c| c.deterministic && c.context.is_empty()));
        assert!(cases
            .iter()
            .any(|c| !c.deterministic && c.context.is_empty()));
        for case in cases {
            let key =
                slh_dsa::SigningKey::<Sha2_128s>::try_from(unhex(&case.sk).as_slice()).unwrap();
            let opt_rand = case.additional_randomness.as_deref().map(unhex);
            let signature = key
                .try_sign_with_context(
                    &unhex(&case.message),
                    &unhex(&case.context),
                    opt_rand.as_deref(),
                )
                .unwrap();
            assert_eq!(signature.to_bytes().to_vec(), unhex(&case.signature));
            let pk: [u8; 32] = unhex(&case.pk).try_into().unwrap();
            assert_eq!(
                verify_slh_dsa(&pk, &unhex(&case.message), &unhex(&case.signature)).is_ok(),
                case.context.is_empty()
            );
        }
    }

    #[test]
    fn fips205_sigver_vectors() {
        let cases = fips205().sig_ver;
        assert!(cases.iter().any(|c| c.test_passed));
        assert!(cases.iter().any(|c| !c.test_passed && c.context.is_empty()));
        for case in cases {
            let key =
                slh_dsa::VerifyingKey::<Sha2_128s>::try_from(unhex(&case.pk).as_slice()).unwrap();
            let result =
                slh_dsa::Signature::<Sha2_128s>::try_from(unhex(&case.signature).as_slice())
                    .ok()
                    .map(|sig| {
                        key.try_verify_with_context(
                            &unhex(&case.message),
                            &unhex(&case.context),
                            &sig,
                        )
                    });
            assert_eq!(
                matches!(result, Some(Ok(()))),
                case.test_passed,
                "tcId {}",
                case.tc_id
            );
            if case.context.is_empty() {
                let pk: [u8; 32] = unhex(&case.pk).try_into().unwrap();
                assert_eq!(
                    verify_slh_dsa(&pk, &unhex(&case.message), &unhex(&case.signature)).is_ok(),
                    case.test_passed
                );
            }
        }
    }

    #[test]
    fn composite_rejects_wrong_lengths() {
        let key = CompositePublicKey {
            ed25519: [0; 32],
            slh_dsa: [0; 32],
        };
        for len in [0, COMPOSITE_SIG_LEN - 1, COMPOSITE_SIG_LEN + 1] {
            assert!(matches!(
                key.verify(b"m", &vec![0; len]),
                Err(UpdaterError::SignatureLength(l)) if l == len
            ));
        }
        assert_eq!(COMPOSITE_SIG_LEN, 7920);
    }

    #[test]
    fn pae_matches_dsse_spec() {
        assert_eq!(
            pae("http://example.com/HelloWorld", b"hello world"),
            b"DSSEv1 29 http://example.com/HelloWorld 11 hello world".to_vec()
        );
    }

    #[test]
    fn keyid_is_domain_separated_sha256() {
        let mut hasher = Sha256::new();
        hasher.update(b"stremio-update/hybrid-v1");
        hasher.update([1u8; 32]);
        hasher.update([2u8; 32]);
        assert_eq!(keyid(&[1; 32], &[2; 32]), hex::encode(hasher.finalize()));
        assert_ne!(keyid(&[1; 32], &[2; 32]), keyid(&[2; 32], &[1; 32]));
    }

    #[cfg(feature = "signing")]
    #[test]
    fn composite_roundtrip_and_ed25519_gate() {
        let keypair = CompositeKeypair::generate().unwrap();
        let public = keypair.public_key();
        let signature = keypair.sign(b"payload").unwrap();
        assert_eq!(signature.len(), COMPOSITE_SIG_LEN);
        public.verify(b"payload", &signature).unwrap();
        assert!(public.verify(b"payload!", &signature).is_err());

        let mut bad_ed25519 = signature.clone();
        bad_ed25519[3] ^= 0x80;
        assert!(matches!(
            public.verify(b"payload", &bad_ed25519),
            Err(UpdaterError::Ed25519Signature)
        ));

        let mut bad_slh_dsa = signature.clone();
        bad_slh_dsa[ED25519_SIG_LEN + 100] ^= 0x01;
        assert!(matches!(
            public.verify(b"payload", &bad_slh_dsa),
            Err(UpdaterError::SlhDsaSignature)
        ));

        let json = serde_json::to_string(&keypair).unwrap();
        let restored: CompositeKeypair = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.public_key(), public);
        let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
        value["ed25519_pk"] = serde_json::Value::String(hex::encode([9u8; 32]));
        assert!(serde_json::from_value::<CompositeKeypair>(value).is_err());
    }
}
