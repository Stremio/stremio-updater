use url::Url;

use crate::crypto::CompositePublicKey;

pub const PRODUCTION_ROOT_KEYS: &[CompositePublicKey] = &[
    CompositePublicKey {
        ed25519: [
            0xcb, 0xdf, 0x31, 0xcb, 0xda, 0x47, 0x55, 0x18, 0xc2, 0xfb, 0x33, 0x46, 0xc5, 0x58,
            0xd1, 0x8b, 0x13, 0x19, 0x2e, 0x30, 0x83, 0x8a, 0x4e, 0x37, 0x0d, 0x98, 0xc9, 0x22,
            0xb6, 0x8b, 0xa1, 0x75,
        ],
        slh_dsa: [
            0xcc, 0x60, 0xe6, 0x8b, 0xec, 0xa9, 0x30, 0x13, 0x73, 0xb9, 0xc8, 0x0e, 0xef, 0x4c,
            0x03, 0xcf, 0xa2, 0xf5, 0xaf, 0x04, 0x1b, 0x7e, 0x6e, 0x5d, 0x08, 0x4d, 0xcf, 0xde,
            0x5d, 0xdc, 0x99, 0x1b,
        ],
    },
    CompositePublicKey {
        ed25519: [
            0x77, 0x38, 0xc1, 0x28, 0xce, 0xd9, 0x9b, 0x50, 0x4b, 0x15, 0x5f, 0xb2, 0xb4, 0xe6,
            0x3c, 0x52, 0xe6, 0x89, 0x99, 0x7f, 0xf2, 0x72, 0x6c, 0x3b, 0x7a, 0x2a, 0x8b, 0x32,
            0x25, 0xd9, 0xeb, 0x8a,
        ],
        slh_dsa: [
            0xcb, 0x92, 0x6c, 0x2c, 0x5f, 0xe7, 0xdb, 0xc5, 0xf8, 0xcd, 0x69, 0x2a, 0xfa, 0x31,
            0xb5, 0x05, 0x9c, 0x5d, 0xbb, 0x5b, 0x93, 0xdd, 0xd3, 0x6e, 0x5b, 0x4d, 0x33, 0xac,
            0x0c, 0x11, 0xd1, 0xab,
        ],
    },
];
pub const DEFAULT_CHECK_HOSTS: &[&str] = &["www.strem.io", "www.stremio.com", "www.stremio.net"];
pub const DEFAULT_DOWNLOAD_ORIGIN: &str = "https://dl.strem.io/";

#[derive(Clone, Debug)]
pub struct TrustPolicy {
    pub root_keys: Vec<CompositePublicKey>,
    pub min_delegation_seq: u64,
    pub check_hosts: Vec<String>,
    pub download_origin: Url,
    pub build_time_unix: i64,
}

impl TrustPolicy {
    pub fn production() -> Self {
        Self {
            root_keys: PRODUCTION_ROOT_KEYS.to_vec(),
            min_delegation_seq: 1,
            check_hosts: DEFAULT_CHECK_HOSTS.iter().map(|h| h.to_string()).collect(),
            download_origin: Url::parse(DEFAULT_DOWNLOAD_ORIGIN).expect("valid download origin"),
            build_time_unix: build_time_unix(),
        }
    }
}

impl Default for TrustPolicy {
    fn default() -> Self {
        Self::production()
    }
}

pub fn build_time_unix() -> i64 {
    env!("BUILD_TIME_UNIX")
        .parse()
        .expect("build.rs emits an integer BUILD_TIME_UNIX")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_defaults() {
        let policy = TrustPolicy::production();
        assert_eq!(policy.root_keys.len(), 2);
        assert_eq!(
            policy.root_keys[0].keyid(),
            "ea434726b2a0d703b2e32dec5a6d556eda084b72b5a9a150cae22184632889bf"
        );
        assert_eq!(
            policy.root_keys[1].keyid(),
            "04bc9587b4cb4d3ea68199e39a68a10ccb381c2391f3ba71c050f0c4b20d8da8"
        );
        assert_eq!(policy.min_delegation_seq, 1);
        assert_eq!(policy.check_hosts, DEFAULT_CHECK_HOSTS);
        assert_eq!(policy.download_origin.as_str(), "https://dl.strem.io/");
        if let Ok(epoch) = std::env::var("SOURCE_DATE_EPOCH") {
            assert_eq!(policy.build_time_unix, epoch.parse::<i64>().unwrap());
        } else {
            assert!(policy.build_time_unix > 1_700_000_000);
        }
    }
}
