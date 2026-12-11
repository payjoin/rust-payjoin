use std::path::{Path, PathBuf};
use std::time::Duration;

use config::{ConfigError, Environment, File, FileFormat, Source};
use serde::de::Error as _;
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
    #[serde(deserialize_with = "deserialize_optional_nonzero_secs")]
    pub blocked_addresses_refresh_secs: Option<u64>,
}

/// OHTTP relay configuration.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct OhttpRelayConfig {
    /// Gateway purposes, besides BIP77, that the relay forwards to. A gateway
    /// is reached only if its `/.well-known/ohttp-gateway?allowed_purposes`
    /// response lists BIP77 or one of these. Each must be 1 to 255 bytes.
    ///
    /// The relay currently forwards request bodies of up to 64 KiB for every
    /// purpose and answers a larger one with 413. The limit could be made
    /// configurable if a protocol needs larger requests.
    #[serde(deserialize_with = "deserialize_purposes")]
    pub extra_allowed_purposes: Vec<String>,
    /// Gateways the relay always forwards to, without probing their opt-in.
    /// They are never evicted from the relay's gateway cache and never wait
    /// for a probe, so a flood of other gateway names cannot affect them.
    /// Each is an `http` or `https` origin, such as `https://payjo.in`, and
    /// is matched by scheme, host and port.
    #[serde(deserialize_with = "deserialize_gateways")]
    pub pinned_gateways: Vec<crate::ohttp_relay::GatewayUri>,
}

#[cfg(feature = "telemetry")]
#[derive(Debug, Clone, Deserialize)]
pub struct TelemetryConfig {
    /// Base URL of the OTLP/HTTP collector. Metrics go to `{endpoint}/v1/metrics`.
    #[serde(deserialize_with = "deserialize_otlp_endpoint")]
    pub endpoint: String,
    #[serde(deserialize_with = "deserialize_non_blank")]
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
    #[serde(deserialize_with = "deserialize_acme_domains")]
    pub domains: Vec<String>,
    /// Account contact URLs, e.g. `mailto:admin@example.com`. ACME accounts
    /// may have none, so an empty list is allowed.
    #[serde(deserialize_with = "deserialize_non_blank_list")]
    pub contact: Vec<String>,
    #[serde(default)]
    pub directory_url: Option<String>,
}

#[cfg(feature = "access-control")]
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct AccessControlConfig {
    pub geo_db_path: Option<PathBuf>,
    /// ISO 3166-1 alpha-2 country codes, stored uppercase to match GeoIP.
    #[serde(deserialize_with = "deserialize_country_codes")]
    pub blocked_regions: Vec<String>,
    #[serde(deserialize_with = "deserialize_blocked_ips")]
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
    if secs == 0 {
        return Err(D::Error::custom("must be at least 1 second"));
    }
    Ok(Duration::from_secs(secs))
}

#[cfg(feature = "access-control")]
fn deserialize_optional_nonzero_secs<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let secs = Option::<u64>::deserialize(deserializer)?;
    if secs == Some(0) {
        return Err(D::Error::custom("must be at least 1 second"));
    }
    Ok(secs)
}

/// A list given as a TOML array, or as one comma-separated string from an
/// environment variable. An empty string is an empty list.
fn deserialize_string_list<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct StringListVisitor;

    impl<'de> serde::de::Visitor<'de> for StringListVisitor {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a list or a comma-separated string")
        }

        fn visit_str<E: serde::de::Error>(self, joined: &str) -> Result<Vec<String>, E> {
            if joined.is_empty() {
                return Ok(Vec::new());
            }
            Ok(joined.split(',').map(str::to_owned).collect())
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Vec<String>, A::Error> {
            let mut list = Vec::new();
            while let Some(entry) = seq.next_element()? {
                list.push(entry);
            }
            Ok(list)
        }
    }

    deserializer.deserialize_any(StringListVisitor)
}

/// A list of purposes that [`crate::ohttp_relay::AllowedPurposes`] accepts.
fn deserialize_purposes<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let purposes = deserialize_string_list(deserializer)?;
    crate::ohttp_relay::AllowedPurposes::new(&purposes).map_err(D::Error::custom)?;
    Ok(purposes)
}

fn deserialize_gateways<'de, D>(
    deserializer: D,
) -> Result<Vec<crate::ohttp_relay::GatewayUri>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_string_list(deserializer)?
        .iter()
        .map(|entry| {
            let entry = entry.trim();
            entry.parse().map_err(|e| {
                D::Error::custom(format!(
                    "{entry:?} is not a gateway origin such as \"https://payjo.in\": {e}"
                ))
            })
        })
        .collect()
}

/// Like [`deserialize_string_list`], with whitespace trimmed from each entry
/// so that `"CU, IR"` gives `["CU", "IR"]`. For settings whose entries cannot
/// meaningfully start or end with whitespace.
#[cfg(any(feature = "acme", feature = "access-control"))]
fn deserialize_trimmed_list<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let list = deserialize_string_list(deserializer)?;
    Ok(list.into_iter().map(|entry| entry.trim().to_owned()).collect())
}

#[cfg(feature = "acme")]
fn deserialize_non_blank_list<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let list = deserialize_trimmed_list(deserializer)?;
    if list.iter().any(String::is_empty) {
        return Err(D::Error::custom("entries must not be blank"));
    }
    Ok(list)
}

#[cfg(feature = "acme")]
fn deserialize_acme_domains<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let domains = deserialize_non_blank_list(deserializer)?;
    if domains.is_empty() {
        return Err(D::Error::custom("must list at least one domain"));
    }
    Ok(domains)
}

#[cfg(feature = "access-control")]
fn deserialize_blocked_ips<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let entries = deserialize_trimmed_list(deserializer)?;
    if let Some(entry) =
        entries.iter().find(|entry| crate::access_control::parse_blocked_ip(entry).is_none())
    {
        return Err(D::Error::custom(format!("{entry:?} is not an IP address or CIDR range")));
    }
    Ok(entries)
}

#[cfg(feature = "access-control")]
fn deserialize_country_codes<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_trimmed_list(deserializer)?
        .into_iter()
        .map(|code| {
            if code.len() == 2 && code.bytes().all(|b| b.is_ascii_alphabetic()) {
                Ok(code.to_ascii_uppercase())
            } else {
                Err(D::Error::custom(format!(
                    "{code:?} is not a two-letter ISO 3166-1 country code"
                )))
            }
        })
        .collect()
}

#[cfg(feature = "telemetry")]
fn deserialize_non_blank<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    if value.trim().is_empty() {
        return Err(D::Error::custom("must not be blank"));
    }
    Ok(value)
}

/// An endpoint that [`crate::telemetry::metrics_url`] accepts.
#[cfg(feature = "telemetry")]
fn deserialize_otlp_endpoint<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let endpoint = String::deserialize(deserializer)?;
    crate::telemetry::metrics_url(&endpoint).map_err(D::Error::custom)?;
    Ok(endpoint)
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
        Self::load(File::from(path).required(false), env_source())
    }

    fn load<F>(file: File<F, FileFormat>, env: Environment) -> Result<Self, ConfigError>
    where
        File<F, FileFormat>: Source + Send + Sync + 'static,
    {
        // Sources added later override earlier ones, so environment
        // variables take precedence over the file.
        config::Config::builder().add_source(file).add_source(env).build()?.try_deserialize()
    }
}

/// Environment variables with a prefix of PJ. Nested values are separated
/// with a double underscore, e.g. `PJ_ACME__DOMAINS=payjo.in`.
///
/// Values stay strings rather than being guessed as numbers or booleans, so a
/// token such as `007` keeps its leading zeros. Numeric fields parse their
/// string when deserialized, and list fields split it on commas.
fn env_source() -> Environment {
    Environment::with_prefix("PJ").separator("__").prefix_separator("_")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Load `toml` as the config file alongside the given environment
    /// variables, without reading the process environment.
    fn load(toml: &str, env: &[(&str, &str)]) -> Result<Config, ConfigError> {
        let env = env.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        Config::load(File::from_str(toml, FileFormat::Toml), env_source().source(Some(env)))
    }

    fn parse(toml: &str) -> Config { load(toml, &[]).expect("loads") }

    /// Assert that loading failed with an error that names `key`.
    #[track_caller]
    fn assert_rejects<T: std::fmt::Debug>(result: Result<T, ConfigError>, key: &str) {
        let err = result.expect_err(key).to_string();
        assert!(err.contains(&format!("for key `{key}`")), "{err}");
    }

    #[test]
    fn env_overrides_file_which_overrides_default() {
        assert_eq!(parse("").timeout, Duration::from_secs(30));
        assert_eq!(parse("timeout = 10").timeout, Duration::from_secs(10));
        let config = load("timeout = 10", &[("PJ_TIMEOUT", "20")]).expect("loads");
        assert_eq!(config.timeout, Duration::from_secs(20));
    }

    #[test]
    fn env_lists_split_on_commas() {
        let purposes = |value| {
            load("", &[("PJ_OHTTP_RELAY__EXTRA_ALLOWED_PURPOSES", value)])
                .expect("loads")
                .ohttp_relay
                .extra_allowed_purposes
        };
        assert_eq!(purposes("a,b"), ["a", "b"]);
        assert!(purposes("").is_empty());
        // Values that look like booleans or numbers stay strings.
        assert_eq!(purposes("true"), ["true"]);
        assert_eq!(purposes("1"), ["1"]);
        // Purposes are raw bytes, so whitespace is kept.
        assert_eq!(purposes("a, b"), ["a", " b"]);
    }

    #[test]
    fn list_of_the_wrong_type_says_what_is_expected() {
        let err = load("[ohttp_relay]\nextra_allowed_purposes = 5", &[]).expect_err("rejects");
        assert!(
            err.to_string()
                .contains("invalid type: integer `5`, expected a list or a comma-separated string"),
            "{err}"
        );
    }

    #[cfg(feature = "access-control")]
    #[test]
    fn env_lists_trim_whitespace_where_it_cannot_matter() {
        let config = load("", &[("PJ_ACCESS_CONTROL__BLOCKED_IPS", " 192.0.2.1 , 192.0.2.2")])
            .expect("loads");
        assert_eq!(
            config.access_control.expect("access control set").blocked_ips,
            ["192.0.2.1", "192.0.2.2"]
        );
    }

    #[test]
    fn zero_durations_are_rejected() {
        assert_rejects(load("timeout = 0", &[]), "timeout");
        assert_rejects(load("mailbox_ttl = 0", &[]), "mailbox_ttl");
        assert_rejects(load("", &[("PJ_TIMEOUT", "0")]), "timeout");
    }

    #[test]
    fn extra_allowed_purposes_are_1_to_255_bytes() {
        let purposes = |value: &str| load("", &[("PJ_OHTTP_RELAY__EXTRA_ALLOWED_PURPOSES", value)]);
        assert!(purposes(&"a".repeat(255)).is_ok());
        assert_rejects(purposes("a,"), "ohttp_relay.extra_allowed_purposes");
        assert_rejects(purposes(&"a".repeat(256)), "ohttp_relay.extra_allowed_purposes");
    }

    #[test]
    fn readme_pinned_gateways_example_loads() {
        let readme = include_str!("../README.md");
        let value = readme
            .lines()
            .find_map(|line| line.strip_prefix("PJ_OHTTP_RELAY__PINNED_GATEWAYS="))
            .expect("README shows the pinned gateways variable")
            .trim_matches('"');
        let config =
            load("", &[("PJ_OHTTP_RELAY__PINNED_GATEWAYS", value)]).expect("README example loads");
        assert_eq!(config.ohttp_relay.pinned_gateways.len(), value.split(',').count());
    }

    #[test]
    fn pinned_gateways_parse_as_gateway_origins() {
        use crate::ohttp_relay::GatewayUri;

        assert!(parse("").ohttp_relay.pinned_gateways.is_empty());

        let config = parse(
            "[ohttp_relay]\npinned_gateways = [\"https://payjo.in\", \"http://a.example:8080/\"]",
        );
        assert_eq!(
            config.ohttp_relay.pinned_gateways,
            [
                GatewayUri::from_static("https://payjo.in"),
                GatewayUri::from_static("http://a.example:8080")
            ]
        );

        let pinned = |value: &str| load("", &[("PJ_OHTTP_RELAY__PINNED_GATEWAYS", value)]);
        assert_eq!(
            pinned(" https://payjo.in , https://a.example")
                .expect("loads")
                .ohttp_relay
                .pinned_gateways,
            [
                GatewayUri::from_static("https://payjo.in"),
                GatewayUri::from_static("https://a.example")
            ],
            "env entries are split on commas and trimmed"
        );
        for bad in [
            "payjo.in",
            "ftp://payjo.in",
            "https://payjo.in/path",
            "https://user@payjo.in",
            "https://payjo.in,",
        ] {
            assert_rejects(pinned(bad), "ohttp_relay.pinned_gateways");
        }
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

    #[cfg(feature = "telemetry")]
    fn telemetry_toml(endpoint: &str, auth_token: &str) -> String {
        format!(
            "[telemetry]\nendpoint = {endpoint:?}\nauth_token = {auth_token:?}\noperator_domain = \"payjo.in\""
        )
    }

    #[cfg(feature = "telemetry")]
    #[test]
    fn env_strings_are_not_parsed_as_numbers() {
        let config = load(
            &telemetry_toml("https://otlp.example.com", "token"),
            &[("PJ_TELEMETRY__AUTH_TOKEN", "007")],
        )
        .expect("loads");
        assert_eq!(config.telemetry.expect("telemetry set").auth_token, "007");
    }

    #[cfg(feature = "telemetry")]
    #[test]
    fn telemetry_endpoint_must_be_an_http_url() {
        for endpoint in ["https://otlp.example.com", "http://localhost:4318", "https://x.io/otlp/"]
        {
            assert!(load(&telemetry_toml(endpoint, "token"), &[]).is_ok(), "{endpoint}");
        }
        for endpoint in [
            "",
            "otlp.example.com",
            "ftp://otlp.example.com",
            "https://x.io/?a=b",
            "https://x.io#a",
        ] {
            assert_rejects(load(&telemetry_toml(endpoint, "token"), &[]), "telemetry.endpoint");
        }
    }

    #[cfg(feature = "telemetry")]
    #[test]
    fn telemetry_auth_token_rejects_blank() {
        assert_rejects(
            load(&telemetry_toml("https://otlp.example.com", " "), &[]),
            "telemetry.auth_token",
        );
    }

    #[cfg(feature = "acme")]
    #[test]
    fn acme_requires_a_domain() {
        let acme = |domains: &str, contact: &str| {
            load(&format!("[acme]\ndomains = {domains}\ncontact = {contact}"), &[])
        };
        assert!(acme("[\"payjo.in\"]", "[]").is_ok());
        assert_rejects(acme("[]", "[]"), "acme.domains");
        assert_rejects(acme("[\" \"]", "[]"), "acme.domains");
        assert_rejects(acme("[\"payjo.in\"]", "[\"\"]"), "acme.contact");
        let config = load("", &[("PJ_ACME__DOMAINS", "a.io,b.io"), ("PJ_ACME__CONTACT", "")])
            .expect("loads");
        let acme = config.acme.expect("acme set");
        assert_eq!(acme.domains, ["a.io", "b.io"]);
        assert!(acme.contact.is_empty());
    }

    #[cfg(feature = "access-control")]
    #[test]
    fn blocked_ips_must_parse() {
        let ips = |value| {
            load("", &[("PJ_ACCESS_CONTROL__BLOCKED_IPS", value)])
                .map(|c| c.access_control.expect("access control set").blocked_ips)
        };
        assert_eq!(
            ips("192.0.2.0/24,2001:db8::1").expect("loads"),
            ["192.0.2.0/24", "2001:db8::1"]
        );
        for value in ["192.0.2.1,", "192.0.2.1,,192.0.2.2", "192.0.2.400"] {
            let err = ips(value).expect_err(value).to_string();
            assert!(err.contains("access_control.blocked_ips"), "{err}");
        }
    }

    #[cfg(feature = "access-control")]
    #[test]
    fn blocked_regions_are_uppercase_country_codes() {
        let regions = |list: &str| {
            load(&format!("[access_control]\nblocked_regions = {list}"), &[])
                .map(|c| c.access_control.expect("access control set").blocked_regions)
        };
        assert_eq!(regions("[\"gb\", \"US\"]").expect("loads"), ["GB", "US"]);
        assert_rejects(regions("[\"GBR\"]"), "access_control.blocked_regions");
        assert_rejects(regions("[\"G1\"]"), "access_control.blocked_regions");
        let config = load("", &[("PJ_ACCESS_CONTROL__BLOCKED_REGIONS", "cu, IR")]).expect("loads");
        assert_eq!(
            config.access_control.expect("access control set").blocked_regions,
            ["CU", "IR"]
        );
    }

    #[cfg(feature = "access-control")]
    #[test]
    fn blocked_addresses_refresh_rejects_zero() {
        assert_rejects(
            load("[v1]\nblocked_addresses_refresh_secs = 0", &[]),
            "v1.blocked_addresses_refresh_secs",
        );
        let config = load("[v1]\nblocked_addresses_refresh_secs = 60", &[]).expect("loads");
        assert_eq!(config.v1.expect("v1 set").blocked_addresses_refresh_secs, Some(60));
    }
}
