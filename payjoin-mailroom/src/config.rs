use std::path::{Path, PathBuf};
use std::time::Duration;

use config::{ConfigError, File};
use serde::Deserialize;
use tokio_listener::ListenerAddress;

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    pub listener: ListenerAddress,
    pub storage_dir: PathBuf,
    pub log_format: LogFormat,
    #[serde(deserialize_with = "deserialize_duration_secs")]
    pub timeout: Duration,
    #[serde(deserialize_with = "deserialize_duration_secs")]
    pub mailbox_ttl: Duration,
    pub v1: Option<V1Config>,
    pub ohttp_relay: OhttpRelayConfig,
    #[cfg(feature = "telemetry")]
    pub telemetry: Option<TelemetryConfig>,
    #[cfg(feature = "acme")]
    pub acme: Option<AcmeConfig>,
    #[cfg(feature = "access-control")]
    pub access_control: Option<AccessControlConfig>,
}

/// Format of the log lines the mailroom writes to stdout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// One human-readable line per event.
    #[default]
    Text,
    /// One JSON object per event, for log collectors.
    Json,
}

/// V1 protocol configuration.
///
/// Present in [`Config`] to enable the V1 fallback path.
/// Contains optional address-screening settings that only apply to V1.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct V1Config {
    #[cfg(feature = "access-control")]
    pub blocked_addresses_path: Option<PathBuf>,
    #[cfg(feature = "access-control")]
    pub blocked_addresses_url: Option<String>,
    #[cfg(feature = "access-control")]
    pub blocked_addresses_refresh_secs: Option<u64>,
}

/// OHTTP relay configuration.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct OhttpRelayConfig {
    /// Gateway purposes, besides BIP77, that the relay forwards to. A gateway
    /// is reached only if its `/.well-known/ohttp-gateway?allowed_purposes`
    /// response lists BIP77 or one of these. Each must be 1 to 255 bytes.
    pub extra_allowed_purposes: Vec<String>,
}

#[cfg(feature = "telemetry")]
#[derive(Debug, Clone, Deserialize)]
pub struct TelemetryConfig {
    pub endpoint: String,
    pub auth_token: String,
    /// Operator-chosen label attached to every exported metric as the
    /// `operator.domain` resource attribute. Using your public domain is
    /// expected: it is the label the Foundation's dashboards group by, and it
    /// is the only attribute besides the service name that leaves the process.
    /// Run one mailroom process per value; two processes sharing a value each
    /// report their own share of the week to the same series.
    pub operator_domain: OperatorDomain,
}

/// A non-blank `operator_domain`. Every exported series is keyed by it, so a
/// blank one would collapse this operator into an unlabelled series shared
/// with anyone else who left it blank; the type makes that unrepresentable.
#[cfg(feature = "telemetry")]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct OperatorDomain(String);

#[cfg(feature = "telemetry")]
impl TryFrom<String> for OperatorDomain {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.trim().is_empty() {
            return Err("telemetry.operator_domain must be set".into());
        }
        Ok(Self(value))
    }
}

#[cfg(feature = "telemetry")]
impl OperatorDomain {
    pub fn as_str(&self) -> &str { &self.0 }
}

#[cfg(feature = "acme")]
#[derive(Debug, Clone, Deserialize)]
pub struct AcmeConfig {
    pub domains: Vec<String>,
    pub contact: Vec<String>,
    #[serde(default)]
    pub directory_url: Option<String>,
}

#[cfg(feature = "access-control")]
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct AccessControlConfig {
    pub geo_db_path: Option<PathBuf>,
    pub blocked_regions: Vec<String>,
    pub blocked_ips: Vec<String>,
}

#[cfg(feature = "acme")]
impl AcmeConfig {
    pub fn into_rustls_config(
        self,
        storage_dir: &Path,
    ) -> tokio_rustls_acme::AcmeConfig<std::io::Error, std::io::Error> {
        let cache_dir = storage_dir.join("acme");
        let config = tokio_rustls_acme::AcmeConfig::new_with_crypto_provider(
            self.domains,
            crate::crypto_provider(),
        )
        .contact(self.contact)
        .cache(tokio_rustls_acme::caches::DirCache::new(cache_dir));
        match self.directory_url {
            Some(url) => config.directory(url),
            None => config.directory_lets_encrypt(true),
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listener: "[::]:8080".parse().expect("valid default listener address"),
            storage_dir: PathBuf::from("./data"),
            log_format: LogFormat::default(),
            timeout: Duration::from_secs(30),
            mailbox_ttl: Duration::from_secs(60 * 60 * 24 * 7), // 1 week
            v1: None,
            ohttp_relay: OhttpRelayConfig::default(),
            #[cfg(feature = "telemetry")]
            telemetry: None,
            #[cfg(feature = "acme")]
            acme: None,
            #[cfg(feature = "access-control")]
            access_control: None,
        }
    }
}

fn deserialize_duration_secs<'de, D>(deserializer: D) -> Result<Duration, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let secs = u64::deserialize(deserializer)?;
    Ok(Duration::from_secs(secs))
}

impl Config {
    pub fn new(
        listener: ListenerAddress,
        storage_dir: PathBuf,
        timeout: Duration,
        v1: Option<V1Config>,
    ) -> Self {
        Self {
            listener,
            storage_dir,
            log_format: LogFormat::default(),
            timeout,
            mailbox_ttl: Duration::from_secs(60 * 60 * 24 * 7), // 1 week
            v1,
            ohttp_relay: OhttpRelayConfig::default(),
            #[cfg(feature = "telemetry")]
            telemetry: None,
            #[cfg(feature = "acme")]
            acme: None,
            #[cfg(feature = "access-control")]
            access_control: None,
        }
    }

    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        config::Config::builder()
            // Add from optional config file
            .add_source(File::from(path).required(false))
            // Add from the environment (with a prefix of PJ)
            // Nested values are separated with a double underscore,
            // e.g. `PJ_ACME__DOMAINS=payjo.in`
            .add_source(
                config::Environment::with_prefix("PJ")
                    .separator("__")
                    .prefix_separator("_")
                    .list_separator(",")
                    .with_list_parse_key("acme.domains")
                    .with_list_parse_key("acme.contact")
                    .with_list_parse_key("access_control.blocked_regions")
                    .with_list_parse_key("access_control.blocked_ips")
                    .with_list_parse_key("ohttp_relay.extra_allowed_purposes")
                    .try_parsing(true),
            )
            .build()?
            .try_deserialize()
    }
}

#[cfg(test)]
mod tests {
    use config::FileFormat;

    use super::*;

    fn parse(toml: &str) -> Config {
        config::Config::builder()
            .add_source(File::from_str(toml, FileFormat::Toml))
            .build()
            .expect("builds")
            .try_deserialize()
            .expect("deserializes")
    }

    #[test]
    fn log_format_defaults_to_text_and_accepts_json() {
        assert_eq!(parse("").log_format, LogFormat::Text);
        assert_eq!(parse("log_format = \"text\"").log_format, LogFormat::Text);
        assert_eq!(parse("log_format = \"json\"").log_format, LogFormat::Json);
    }

    #[test]
    fn extra_allowed_purposes_default_to_none() {
        assert!(parse("").ohttp_relay.extra_allowed_purposes.is_empty());
        let config = parse(
            "[ohttp_relay]\nextra_allowed_purposes = [\"Example v0 5f0a2b6e-6c1d-4f8a-9d3e-2b7c1a0e4d5f\"]",
        );
        assert_eq!(
            config.ohttp_relay.extra_allowed_purposes,
            ["Example v0 5f0a2b6e-6c1d-4f8a-9d3e-2b7c1a0e4d5f"]
        );
    }

    #[cfg(feature = "telemetry")]
    #[test]
    fn operator_domain_rejects_blank() {
        assert!(OperatorDomain::try_from(String::new()).is_err());
        assert!(OperatorDomain::try_from("   ".to_string()).is_err());
        assert_eq!(OperatorDomain::try_from("payjo.in".to_string()).unwrap().as_str(), "payjo.in");
    }
}
