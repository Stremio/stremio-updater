use url::Url;

use crate::crypto::CompositePublicKey;

pub const PRODUCTION_ROOT_KEYS: &[CompositePublicKey] = &[];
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
        assert!(policy.root_keys.is_empty());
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
