//! Runtime configuration, read from environment variables.

use std::collections::HashMap;
use std::path::PathBuf;

pub const MAX_CRASH_BYTES: usize = 256 * 1024;
pub const MAX_SHARE_BYTES: usize = 25 * 1024 * 1024;
pub const MAX_COMMENT_BYTES: usize = 8 * 1024;
pub const MAX_COMMENTS_PER_SHARE: i64 = 500;
pub const CRASH_RETENTION_DAYS: i64 = 90;
/// Symbol retention (janitor): newest stable releases kept, by semver.
pub const SYMBOL_KEEP_STABLE: usize = 5;
/// Symbol retention (janitor): newest pre-releases (`-beta.N`, `-rc.N`, …) kept, by semver.
pub const SYMBOL_KEEP_PRERELEASE: usize = 2;
/// Distinct crash reports kept per group; the group counter keeps counting beyond it.
pub const MAX_REPORTS_PER_GROUP: i64 = 50;
pub const MIN_TOKEN_LEN: usize = 16;

/// Token-bucket parameters: `burst` requests at once, refilled at `per_hour` per hour.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Limit {
    pub burst: u32,
    pub per_hour: u32,
}

#[derive(Clone, Debug)]
pub struct RateConfig {
    pub crash: Limit,
    pub share_write: Limit,
    pub comment: Limit,
}

impl Default for RateConfig {
    fn default() -> Self {
        Self {
            crash: Limit { burst: 5, per_hour: 30 },
            share_write: Limit {
                burst: 10,
                per_hour: 60,
            },
            comment: Limit {
                burst: 30,
                per_hour: 300,
            },
        }
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub bind: String,
    pub data_dir: PathBuf,
    pub admin_token: Option<String>,
    pub symbols_token: Option<String>,
    pub disk_cap_bytes: u64,
    pub max_symbol_bytes: usize,
    /// Trust `X-Forwarded-For` (rightmost entry) for client IPs; only enable behind a proxy.
    pub trust_proxy: bool,
    pub privacy_contact: String,
    pub janitor_interval_secs: u64,
    pub rate: RateConfig,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let vars: HashMap<String, String> = std::env::vars().collect();
        Self::from_map(&vars)
    }

    pub fn from_map(vars: &HashMap<String, String>) -> Result<Self, String> {
        let get = |k: &str| vars.get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let num = |k: &str, default: u64| -> Result<u64, String> {
            match get(k) {
                None => Ok(default),
                Some(v) => v
                    .parse::<u64>()
                    .map_err(|_| format!("{k} must be a non-negative integer, got {v:?}")),
            }
        };
        let token = |k: &str| -> Result<Option<String>, String> {
            match get(k) {
                Some(t) if t.len() < MIN_TOKEN_LEN => Err(format!("{k} must be at least {MIN_TOKEN_LEN} characters")),
                other => Ok(other),
            }
        };
        let defaults = RateConfig::default();
        let limit = |prefix: &str, d: Limit| -> Result<Limit, String> {
            Ok(Limit {
                burst: num(&format!("RATE_{prefix}_BURST"), d.burst as u64)? as u32,
                per_hour: num(&format!("RATE_{prefix}_PER_HOUR"), d.per_hour as u64)? as u32,
            })
        };
        Ok(Self {
            bind: get("BIND").unwrap_or_else(|| "0.0.0.0:8080".into()),
            data_dir: PathBuf::from(get("DATA_DIR").unwrap_or_else(|| "/data".into())),
            admin_token: token("ADMIN_TOKEN")?,
            symbols_token: token("SYMBOLS_TOKEN")?,
            disk_cap_bytes: num("DISK_CAP_BYTES", 5 * 1024 * 1024 * 1024)?,
            max_symbol_bytes: num("MAX_SYMBOL_BYTES", 256 * 1024 * 1024)? as usize,
            trust_proxy: matches!(get("TRUST_PROXY").as_deref(), Some("1" | "true" | "yes")),
            privacy_contact: get("PRIVACY_CONTACT").unwrap_or_default(),
            janitor_interval_secs: num("JANITOR_INTERVAL_SECS", 3600)?.max(1),
            rate: RateConfig {
                crash: limit("CRASH", defaults.crash)?,
                share_write: limit("SHARE", defaults.share_write)?,
                comment: limit("COMMENT", defaults.comment)?,
            },
        })
    }

    /// Defaults suitable for tests: everything under `dir`, both tokens set, generous limits.
    pub fn for_tests(dir: PathBuf) -> Self {
        Self {
            bind: "127.0.0.1:0".into(),
            data_dir: dir,
            admin_token: Some("admin-token-for-tests".into()),
            symbols_token: Some("symbols-token-for-tests".into()),
            disk_cap_bytes: 5 * 1024 * 1024 * 1024,
            max_symbol_bytes: 64 * 1024 * 1024,
            trust_proxy: true,
            privacy_contact: "privacy@example.test".into(),
            janitor_interval_secs: 3600,
            rate: RateConfig {
                crash: Limit {
                    burst: 1000,
                    per_hour: 1000,
                },
                share_write: Limit {
                    burst: 1000,
                    per_hour: 1000,
                },
                comment: Limit {
                    burst: 1000,
                    per_hour: 1000,
                },
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn defaults_apply() {
        let c = Config::from_map(&map(&[])).unwrap();
        assert_eq!(c.bind, "0.0.0.0:8080");
        assert_eq!(c.disk_cap_bytes, 5 * 1024 * 1024 * 1024);
        assert!(c.admin_token.is_none());
        assert!(!c.trust_proxy);
    }

    #[test]
    fn short_tokens_are_refused() {
        assert!(Config::from_map(&map(&[("ADMIN_TOKEN", "short")])).is_err());
        assert!(Config::from_map(&map(&[("SYMBOLS_TOKEN", "0123456789abcdef")])).is_ok());
    }

    #[test]
    fn overrides_are_parsed() {
        let c = Config::from_map(&map(&[
            ("DISK_CAP_BYTES", "1000"),
            ("TRUST_PROXY", "true"),
            ("RATE_CRASH_BURST", "2"),
            ("RATE_CRASH_PER_HOUR", "7"),
        ]))
        .unwrap();
        assert_eq!(c.disk_cap_bytes, 1000);
        assert!(c.trust_proxy);
        assert_eq!(c.rate.crash, Limit { burst: 2, per_hour: 7 });
        assert!(Config::from_map(&map(&[("DISK_CAP_BYTES", "lots")])).is_err());
    }
}
