//! Payjoin v2 URI functionality

use std::collections::BTreeMap;
use std::str::FromStr;

use bitcoin::bech32::Hrp;

use crate::core::Url;
use crate::hpke::HpkePublicKey;
use crate::ohttp::OhttpKeys;
use crate::time::{ParseTimeError, Time};
use crate::uri::ShortId;

/// Decode a parameter's value, which must be the one encoding of its bytes: the fewest
/// characters that hold them, with the leftover bits of the last character set to zero.
fn decode_param(param: &str, hrp: &str) -> Option<Vec<u8>> {
    let hrp = Hrp::parse(hrp).expect("parsing a valid HRP constant should never fail");
    let (decoded_hrp, bytes) = crate::bech32::nochecksum::decode(param).ok()?;
    (decoded_hrp == hrp && crate::bech32::nochecksum::is_canonical(param, hrp, &bytes))
        .then_some(bytes)
}

/// Retrieve the receiver's public key from the URL fragment
fn receiver_pubkey(url: &Url) -> Result<HpkePublicKey, ParseReceiverPubkeyParamError> {
    let value = get_param(url, "RK")
        .map_err(ParseReceiverPubkeyParamError::InvalidFragment)?
        .ok_or(ParseReceiverPubkeyParamError::MissingPubkey)?;

    let bytes = decode_param(value, "RK").ok_or(ParseReceiverPubkeyParamError::InvalidFormat)?;

    HpkePublicKey::from_compressed_bytes(&bytes[..])
        .map_err(ParseReceiverPubkeyParamError::InvalidPubkey)
}

/// Set the receiver's public key in the URL fragment
fn set_receiver_pubkey(url: &mut Url, pubkey: &HpkePublicKey) {
    let rk_hrp: Hrp = Hrp::parse("RK").expect("parsing a valid HRP constant should never fail");
    set_param(
        url,
        &crate::bech32::nochecksum::encode(rk_hrp, &pubkey.to_compressed_bytes())
            .expect("encoding compressed pubkey bytes should never fail"),
    )
}

/// Retrieve the ohttp parameter from the URL fragment
fn ohttp(url: &Url) -> Result<OhttpKeys, ParseOhttpKeysParamError> {
    let value = get_param(url, "OH")
        .map_err(ParseOhttpKeysParamError::InvalidFragment)?
        .ok_or(ParseOhttpKeysParamError::MissingOhttpKeys)?;

    let bytes = decode_param(value, "OH").ok_or(ParseOhttpKeysParamError::InvalidFormat)?;

    OhttpKeys::try_from(&bytes[..]).map_err(ParseOhttpKeysParamError::InvalidOhttpKeys)
}

/// Set the ohttp parameter in the URL fragment
fn set_ohttp(url: &mut Url, ohttp: &OhttpKeys) { set_param(url, &ohttp.to_string()) }

/// Retrieve the EX parameter from the URL fragment
fn expiration(url: &Url) -> Result<Time, ParseExpParamError> {
    let value = get_param(url, "EX")
        .map_err(ParseExpParamError::InvalidFragment)?
        .ok_or(ParseExpParamError::MissingExp)?;

    let bytes = decode_param(value, "EX").ok_or(ParseExpParamError::InvalidFormat)?;

    Time::from_bytes(&bytes).map_err(ParseExpParamError::InvalidExp)
}

/// Set the EX parameter in the URL fragment
fn set_expiration(url: &mut Url, exp: &Time) {
    let ex_hrp: Hrp = Hrp::parse("EX").expect("parsing a valid HRP constant should never fail");

    let exp_str = crate::bech32::nochecksum::encode(ex_hrp, &exp.to_bytes())
        .expect("encoding u32 timestamp should never fail");

    set_param(url, &exp_str)
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct PjParam {
    directory: Url,
    id: ShortId,
    pub(crate) expiration: Time,
    ohttp_keys: OhttpKeys,
    receiver_pubkey: HpkePublicKey,
    /// The `PQ1…` fragment parameter as it appeared in the URI, including any data after the
    /// separator. Its presence offers the post-quantum layer. The data is reserved for a later
    /// version to give meaning to and is kept so the URI is written back unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pq: Option<String>,
}

impl PjParam {
    pub(crate) fn new(
        directory: Url,
        id: ShortId,
        expiration: Time,
        ohttp_keys: OhttpKeys,
        receiver_pubkey: HpkePublicKey,
    ) -> Self {
        Self { directory, id, expiration, ohttp_keys, receiver_pubkey, pq: None }
    }

    /// Offer the post-quantum layer, whose keys the receiver key is tweaked to commit to.
    pub(crate) fn with_pq(self) -> Self { Self { pq: Some(PQ_FLAG.to_owned()), ..self } }

    pub(super) fn parse(url: Url) -> Result<Self, PjParseError> {
        let path_segments: Vec<&str> = url.path_segments().map(|c| c.collect()).unwrap_or_default();
        let id = if path_segments.len() == 1 {
            ShortId::from_str(path_segments[0]).map_err(|_| PjParseError::NotV2)?
        } else {
            return Err(PjParseError::NotV2);
        };

        if let Some(fragment) = url.fragment() {
            // A fragment without all three parameters makes this a BIP 78 endpoint, so its other
            // contents are not ours to check.
            if !has_mailbox_keys(fragment) {
                return Err(PjParseError::NotV2);
            }

            if fragment.chars().any(|c| c.is_lowercase()) {
                return Err(PjParseError::LowercaseFragment);
            }

            parse_fragment(fragment).map_err(PjParseError::InvalidFragment)?;
        }

        let rk = receiver_pubkey(&url).map_err(PjParseError::InvalidReceiverPubkey)?;
        let oh = ohttp(&url).map_err(PjParseError::InvalidOhttpKeys)?;
        let ex = expiration(&url).map_err(PjParseError::InvalidExp)?;
        let pq = get_param(&url, "PQ").ok().flatten().map(str::to_owned);

        Ok(Self { pq, ..Self::new(url, id, ex, oh, rk) })
    }

    /// Whether the URI offers the post-quantum layer, which it does whenever it has a `PQ`
    /// parameter. Data after the parameter's separator does not withdraw the offer: reading such
    /// a URI as classical would let a later receiver's offer be silently downgraded.
    pub(crate) fn pq(&self) -> bool { self.pq.is_some() }

    /// The receiver's ephemeral public key. This field is accessible outside of
    /// the crate so that applications can ensure the value hasn't been
    /// previously seen, as it should not be reused across different sessions.
    pub fn receiver_pubkey(&self) -> &HpkePublicKey { &self.receiver_pubkey }

    pub(crate) fn ohttp_keys(&self) -> &OhttpKeys { &self.ohttp_keys }

    pub(crate) fn expiration(&self) -> Time { self.expiration }

    pub(crate) fn endpoint(&self) -> Url {
        let mut endpoint = self.directory.clone().join(&self.id.to_string()).unwrap();
        set_receiver_pubkey(&mut endpoint, &self.receiver_pubkey);
        set_ohttp(&mut endpoint, &self.ohttp_keys);
        set_expiration(&mut endpoint, &self.expiration);
        if let Some(pq) = &self.pq {
            set_param(&mut endpoint, pq);
        }
        endpoint
    }
}

/// The `PQ` fragment parameter: the HRP and separator with an empty value.
const PQ_FLAG: &str = "PQ1";

#[derive(Debug)]
pub(crate) enum ParseFragmentError {
    InvalidChar(char),
    MissingSeparator(String),
    RepeatedKey(String),
}

impl std::error::Error for ParseFragmentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { None }
}

impl std::fmt::Display for ParseFragmentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use ParseFragmentError::*;

        match &self {
            InvalidChar(c) => write!(f, "invalid character: {c}"),
            MissingSeparator(param) => write!(f, "parameter {param:?} has no key and separator"),
            RepeatedKey(key) => write!(f, "parameter {key} appears more than once"),
        }
    }
}

/// The bech32 character set in uppercase.
const BECH32_UPPERCASE_CHARSET: &str = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L";

/// Split a fragment into its parameters, keyed by HRP.
///
/// Every parameter, including one this crate does not implement, must be a key of uppercase
/// letters and digits other than `1`, then the `1` separator, then a value in the uppercase
/// bech32 character set, and no key may appear twice.
fn parse_fragment(fragment: &str) -> Result<BTreeMap<&str, &str>, ParseFragmentError> {
    use ParseFragmentError::*;

    let mut params = BTreeMap::new();
    if fragment.is_empty() {
        return Ok(params);
    }
    // The spec says these MUST be ordered lexicographically.
    // However, this was a late spec change, and only matters
    // for privacy reasons (fingerprinting implementations).
    // To maintain compatibility, we don't care about the order
    // of the parameters.
    for param in fragment.split('-') {
        let (key, value) = match param.split_once('1') {
            Some((key, value)) if !key.is_empty() => (key, value),
            _ => return Err(MissingSeparator(param.to_owned())),
        };
        if let Some(c) = key.chars().find(|c| !c.is_ascii_uppercase() && !c.is_ascii_digit()) {
            return Err(InvalidChar(c));
        }
        if let Some(c) = value.chars().find(|c| !BECH32_UPPERCASE_CHARSET.contains(*c)) {
            return Err(InvalidChar(c));
        }
        if params.insert(key, param).is_some() {
            return Err(RepeatedKey(key.to_owned()));
        }
    }
    Ok(params)
}

/// Whether a fragment has the `EX`, `OH` and `RK` keys of a mailbox endpoint, however
/// malformed it is otherwise.
fn has_mailbox_keys(fragment: &str) -> bool {
    let keys: Vec<&str> =
        fragment.split('-').filter_map(|param| param.split_once('1').map(|(key, _)| key)).collect();
    ["EX", "OH", "RK"].iter().all(|key| keys.contains(key))
}

/// Retrieve the parameter whose key is `key`, including its HRP and separator.
fn get_param<'a>(url: &'a Url, key: &str) -> Result<Option<&'a str>, ParseFragmentError> {
    Ok(parse_fragment(url.fragment().unwrap_or(""))?.get(key).copied())
}

/// Set a URL fragment parameter, inserting it or replacing it depending on
/// whether a parameter with the same bech32 HRP is already present.
///
/// Parameters are sorted lexicographically by prefix.
fn set_param(url: &mut Url, new_param: &str) {
    let fragment = url.fragment().unwrap_or("");

    // In case of an invalid fragment parameter the following will still attempt
    // to retain the existing data
    let mut params = fragment
        .split('-')
        .filter(|param| !param.is_empty())
        .map(|param| {
            let key = param.split('1').next().unwrap_or(param);
            (key, param)
        })
        .collect::<BTreeMap<&str, &str>>();

    // TODO: change param to Option(&str) to allow deletion?
    let key = new_param.split('1').next().unwrap_or(new_param);
    params.insert(key, new_param);

    if params.is_empty() {
        url.set_fragment(None)
    } else {
        // Can we avoid intermediate allocation of Vec, intersperse() exists but not in MSRV
        let fragment = params.values().copied().collect::<Vec<_>>().join("-");
        url.set_fragment(Some(&fragment));
    }
}

#[derive(Debug)]
pub(super) enum PjParseError {
    NotV2,
    LowercaseFragment,
    InvalidFragment(ParseFragmentError),
    InvalidReceiverPubkey(ParseReceiverPubkeyParamError),
    InvalidOhttpKeys(ParseOhttpKeysParamError),
    InvalidExp(ParseExpParamError),
}

impl std::fmt::Display for PjParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self {
            PjParseError::NotV2 => write!(f, "URL is not a valid v2 URL"),
            PjParseError::LowercaseFragment => write!(f, "fragment contains lowercase characters"),
            PjParseError::InvalidFragment(e) => write!(f, "invalid URL fragment: {e}"),
            PjParseError::InvalidReceiverPubkey(e) => write!(f, "invalid receiver pubkey: {e}"),
            PjParseError::InvalidOhttpKeys(e) => write!(f, "invalid ohttp keys: {e}"),
            PjParseError::InvalidExp(e) => write!(f, "invalid exp: {e}"),
        }
    }
}

impl std::error::Error for PjParseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self {
            PjParseError::NotV2 => None,
            PjParseError::LowercaseFragment => None,
            PjParseError::InvalidFragment(e) => Some(e),
            PjParseError::InvalidReceiverPubkey(e) => Some(e),
            PjParseError::InvalidOhttpKeys(e) => Some(e),
            PjParseError::InvalidExp(e) => Some(e),
        }
    }
}

#[derive(Debug)]
pub(super) enum ParseOhttpKeysParamError {
    MissingOhttpKeys,
    InvalidFormat,
    InvalidOhttpKeys(crate::ohttp::OhttpKeysError),
    InvalidFragment(ParseFragmentError),
}

impl std::fmt::Display for ParseOhttpKeysParamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use ParseOhttpKeysParamError::*;

        match &self {
            MissingOhttpKeys => write!(f, "ohttp keys are missing"),
            InvalidOhttpKeys(o) => write!(f, "invalid ohttp keys: {o}"),
            InvalidFragment(e) => write!(f, "invalid URL fragment: {e}"),
            InvalidFormat => write!(f, "invalid format"),
        }
    }
}

impl std::error::Error for ParseOhttpKeysParamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        use ParseOhttpKeysParamError::*;
        match &self {
            MissingOhttpKeys => None,
            InvalidFormat => None,
            InvalidOhttpKeys(e) => Some(e),
            InvalidFragment(e) => Some(e),
        }
    }
}

#[derive(Debug)]
pub(super) enum ParseExpParamError {
    MissingExp,
    InvalidFormat,
    InvalidExp(ParseTimeError),
    InvalidFragment(ParseFragmentError),
}

impl std::fmt::Display for ParseExpParamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use ParseExpParamError::*;

        match &self {
            MissingExp => write!(f, "exp is missing"),
            InvalidFormat => write!(f, "invalid format"),
            InvalidExp(i) =>
                write!(f, "exp param does not contain a bitcoin consensus encoded u32: {i}"),
            InvalidFragment(e) => write!(f, "invalid URL fragment: {e}"),
        }
    }
}

impl std::error::Error for ParseExpParamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        use ParseExpParamError::*;
        match &self {
            MissingExp => None,
            InvalidFormat => None,
            InvalidExp(e) => Some(e),
            InvalidFragment(e) => Some(e),
        }
    }
}

#[derive(Debug)]
pub(super) enum ParseReceiverPubkeyParamError {
    MissingPubkey,
    InvalidFormat,
    InvalidPubkey(crate::hpke::HpkeError),
    InvalidFragment(ParseFragmentError),
}

impl std::fmt::Display for ParseReceiverPubkeyParamError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        use ParseReceiverPubkeyParamError::*;

        match &self {
            MissingPubkey => write!(f, "receiver public key is missing"),
            InvalidFormat => write!(f, "invalid format"),
            InvalidPubkey(e) =>
                write!(f, "receiver public key does not represent a valid pubkey: {e}"),
            InvalidFragment(e) => write!(f, "invalid URL fragment: {e}"),
        }
    }
}

impl std::error::Error for ParseReceiverPubkeyParamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        use ParseReceiverPubkeyParamError::*;

        match &self {
            MissingPubkey => None,
            InvalidFormat => None,
            InvalidPubkey(error) => Some(error),
            InvalidFragment(error) => Some(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use payjoin_test_utils::{BoxError, EXAMPLE_URL};

    use super::*;
    use crate::Uri;

    #[test]
    fn test_ohttp_get_set() {
        let mut url = Url::from_str(EXAMPLE_URL).expect("Could not parse Url");

        let serialized = "OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC";
        let ohttp_keys = OhttpKeys::from_str(serialized).unwrap();
        set_ohttp(&mut url, &ohttp_keys);

        assert_eq!(url.fragment(), Some(serialized));
        assert_eq!(
            ohttp(&url).expect("Ohttp keys have been set but are missing on get"),
            ohttp_keys
        );
    }

    #[test]
    fn test_errors_when_parsing_ohttp() {
        let missing_ohttp_url = Url::from_str(EXAMPLE_URL).expect("Could not parse Url");
        assert!(matches!(
            ohttp(&missing_ohttp_url),
            Err(ParseOhttpKeysParamError::MissingOhttpKeys)
        ));

        let invalid_ohttp_url =
            Url::parse("https://example.com?pj=https://test-payjoin-url#OH1invalid_bech_32")
                .unwrap();
        assert!(matches!(
            ohttp(&invalid_ohttp_url),
            Err(ParseOhttpKeysParamError::InvalidFragment(_))
        ));

        // A last character with nonzero leftover bits
        let non_canonical_ohttp_url =
            Url::parse("https://example.com?pj=https://test-payjoin-url#OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQE")
                .unwrap();
        assert!(matches!(
            ohttp(&non_canonical_ohttp_url),
            Err(ParseOhttpKeysParamError::InvalidFormat)
        ));

        let too_long_ohttp_url =
            Url::parse("https://example.com?pj=https://test-payjoin-url#OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQCC")
                .unwrap();
        assert!(matches!(
            ohttp(&too_long_ohttp_url),
            Err(ParseOhttpKeysParamError::InvalidOhttpKeys(
                crate::ohttp::OhttpKeysError::IncorrectLength(_)
            ))
        ));

        let too_short_ohttp_url =
            Url::parse("https://example.com?pj=https://test-payjoin-url#OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMG")
                .unwrap();
        assert!(matches!(
            ohttp(&too_short_ohttp_url),
            Err(ParseOhttpKeysParamError::InvalidOhttpKeys(
                crate::ohttp::OhttpKeysError::IncorrectLength(_)
            ))
        ));
    }

    #[test]
    fn test_exp_get_set() {
        let mut url = Url::parse(EXAMPLE_URL).expect("Could not parse Url");

        let exp_time = Time::try_from(
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1720547781),
        )
        .expect("invalid timestamp");

        set_expiration(&mut url, &exp_time);
        assert_eq!(url.fragment(), Some("EX1C4UC6ES"));

        assert_eq!(
            expiration(&url).expect("Expiration has been set but is missing on get"),
            exp_time
        );
    }

    #[test]
    fn test_errors_when_parsing_exp() {
        let missing_exp_url = Url::from_str(EXAMPLE_URL).expect("Could not parse Url");
        assert!(matches!(expiration(&missing_exp_url), Err(ParseExpParamError::MissingExp)));

        let invalid_fragment_exp_url =
            Url::parse("http://example.com?pj=https://test-payjoin-url#EX1invalid_bech_32")
                .unwrap();
        assert!(matches!(
            expiration(&invalid_fragment_exp_url),
            Err(ParseExpParamError::InvalidFragment(_))
        ));

        // I, O and B are not in the bech32 character set
        let invalid_bech32_exp_url =
            Url::parse("http://example.com?pj=https://test-payjoin-url#EX1INVALIDBECH32").unwrap();
        assert!(matches!(
            expiration(&invalid_bech32_exp_url),
            Err(ParseExpParamError::InvalidFragment(ParseFragmentError::InvalidChar('I')))
        ));

        // The first `1` ends the key, so the second one is in the value
        let invalid_hrp_exp_url =
            Url::parse("http://example.com?pj=https://test-payjoin-url#EX1010").unwrap();
        assert!(matches!(
            expiration(&invalid_hrp_exp_url),
            Err(ParseExpParamError::InvalidFragment(ParseFragmentError::InvalidChar('1')))
        ));

        // A last character with nonzero leftover bits
        let non_canonical_exp_url =
            Url::parse("http://example.com?pj=https://test-payjoin-url#EX1C4UC6E3").unwrap();
        assert!(matches!(
            expiration(&non_canonical_exp_url),
            Err(ParseExpParamError::InvalidFormat)
        ));

        // Not enough data to decode into a u32
        let invalid_timestamp_exp_url =
            Url::parse("http://example.com?pj=https://test-payjoin-url#EX1QQQQQ").unwrap();
        assert!(matches!(
            expiration(&invalid_timestamp_exp_url),
            Err(ParseExpParamError::InvalidExp(_))
        ));
    }

    #[test]
    fn test_errors_when_parsing_receiver_pubkey() {
        let missing_receiver_pubkey_url = Url::from_str(EXAMPLE_URL).expect("Could not parse Url");
        assert!(matches!(
            receiver_pubkey(&missing_receiver_pubkey_url),
            Err(ParseReceiverPubkeyParamError::MissingPubkey)
        ));

        let invalid_fragment_receiver_pubkey_url =
            Url::parse("http://example.com?pj=https://test-payjoin-url#RK1invalid_bech_32")
                .unwrap();
        assert!(matches!(
            receiver_pubkey(&invalid_fragment_receiver_pubkey_url),
            Err(ParseReceiverPubkeyParamError::InvalidFragment(_))
        ));

        // I, O and B are not in the bech32 character set
        let invalid_bech32_receiver_pubkey_url =
            Url::parse("http://example.com?pj=https://test-payjoin-url#RK1INVALIDBECH32").unwrap();
        assert!(matches!(
            receiver_pubkey(&invalid_bech32_receiver_pubkey_url),
            Err(ParseReceiverPubkeyParamError::InvalidFragment(ParseFragmentError::InvalidChar(
                'I'
            )))
        ));

        // The first `1` ends the key, so the second one is in the value
        let invalid_hrp_receiver_pubkey_url =
            Url::parse("http://example.com?pj=https://test-payjoin-url#RK1010").unwrap();
        assert!(matches!(
            receiver_pubkey(&invalid_hrp_receiver_pubkey_url),
            Err(ParseReceiverPubkeyParamError::InvalidFragment(ParseFragmentError::InvalidChar(
                '1'
            )))
        ));

        // A character more than the key needs
        let non_canonical_receiver_pubkey_url = Url::parse(
            "http://example.com?pj=https://test-payjoin-url#RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EVQ",
        )
        .unwrap();
        assert!(matches!(
            receiver_pubkey(&non_canonical_receiver_pubkey_url),
            Err(ParseReceiverPubkeyParamError::InvalidFormat)
        ));

        // Not enough data to decode into a public key
        let invalid_receiver_pubkey_url =
            Url::parse("http://example.com?pj=https://test-payjoin-url#RK1QQQQQ").unwrap();
        assert!(matches!(
            receiver_pubkey(&invalid_receiver_pubkey_url),
            Err(ParseReceiverPubkeyParamError::InvalidPubkey(_))
        ));
    }

    #[test]
    fn test_valid_v2_url_fragment_on_bip21() {
        let uri = "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?amount=0.01\
                   &pjos=0&pj=HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ\
                   %23EX1C4UC6ES-OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC-RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV";
        let pjuri = Uri::try_from(uri).unwrap().assume_checked().check_pj_supported().unwrap();
        assert!(
            ohttp(&Url::parse(&pjuri.extras().endpoint()).expect("Could not parse url")).is_ok()
        );
        assert_eq!(format!("{pjuri}"), uri);

        let reordered = "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?amount=0.01\
                   &pj=HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ\
                   %23EX1C4UC6ES-OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC-RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV\
                   &pjos=0";
        let pjuri =
            Uri::try_from(reordered).unwrap().assume_checked().check_pj_supported().unwrap();
        assert!(
            ohttp(&Url::parse(&pjuri.extras().endpoint()).expect("Could not parse url")).is_ok()
        );
        assert_eq!(format!("{pjuri}"), reordered);
    }

    #[test]
    fn test_v2_failed_url_fragment() -> Result<(), BoxError> {
        // Lowercase keys are not the `EX`, `OH` and `RK` keys, so this is a BIP 78 endpoint
        let url = Url::parse("HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ\
                   #ex1c4uc6es-oh1qypm5jxyns754y4r45qwe336qfx6zr8dqgvqculvztv20tfveydmfqc-rk1q0djs3vvdxwqqtlq8022qgxsx7ml9phz6edsf6akewqg758jps2ev")
        .unwrap();
        assert!(matches!(PjParam::parse(url), Err(PjParseError::NotV2)));

        let uri = "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?amount=0.01\
                   &pjos=0&pj=HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ\
                   %23EX1C4UC6ES-OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC-RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2Ev";
        let err = Uri::try_from(uri).expect_err("trailing lowercase fragment should fail to parse");
        assert!(matches!(
            err.payjoin_params(),
            Some(crate::uri::PjParseError(crate::uri::InternalPjParseError::V2(
                PjParseError::LowercaseFragment
            )))
        ));
        Ok(())
    }

    #[test]
    fn test_plus_is_not_a_delimiter() {
        let url = Url::parse(
            "HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ\
             #EX1C4UC6ES+OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC+RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV",
        )
        .unwrap();
        assert!(matches!(PjParam::parse(url), Err(PjParseError::NotV2)));

        // A mailbox endpoint's fragment is rejected for one
        let url = Url::parse(
            "HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ\
             #EX1C4UC6ES-OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC-RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV+ZZ1Q",
        )
        .unwrap();
        assert!(matches!(
            PjParam::parse(url),
            Err(PjParseError::InvalidFragment(ParseFragmentError::InvalidChar('+')))
        ));
    }

    #[test]
    fn test_fragment_lexicographical_order() {
        let url_with_fragment = "HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ\
                   #OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC-EX1C4UC6ES";
        let mut endpoint = Url::parse(url_with_fragment).unwrap();
        assert!(ohttp(&endpoint).is_ok());
        assert!(expiration(&endpoint).is_ok());

        assert_eq!(
            endpoint.fragment(),
            Some("OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC-EX1C4UC6ES")
        );
        assert!(ohttp(&endpoint).is_ok());
        assert!(expiration(&endpoint).is_ok());

        assert_eq!(
            endpoint.fragment(),
            Some("OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC-EX1C4UC6ES")
        );

        // Upon setting any value, the order should be normalized to lexicographical
        let exp = expiration(&endpoint).unwrap();
        set_expiration(&mut endpoint, &exp);
        assert_eq!(
            endpoint.fragment(),
            Some("EX1C4UC6ES-OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC")
        );
    }

    #[test]
    fn test_fragment_characters() {
        let valid = "EX1C4UC6ES-OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC-RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV";
        let parse = |fragment: &str| {
            PjParam::parse(
                Url::parse(&format!("HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ#{fragment}")).unwrap(),
            )
        };

        // A parameter this crate does not implement is ignored if it is well formed
        assert!(parse(&format!("A2Z1QPZRY-{valid}")).is_ok());

        // B, I and O are not in the bech32 character set
        for value in ["B", "I", "O"] {
            assert!(matches!(
                parse(&format!("ZZ1{value}-{valid}")),
                Err(PjParseError::InvalidFragment(ParseFragmentError::InvalidChar(_)))
            ));
        }
        // The first `1` ends the key, so another one is in the value
        assert!(matches!(
            parse(&format!("ZZ1Q1Q-{valid}")),
            Err(PjParseError::InvalidFragment(ParseFragmentError::InvalidChar('1')))
        ));
        for param in ["ZZ", "1Q", ""] {
            assert!(matches!(
                parse(&format!("{param}-{valid}")),
                Err(PjParseError::InvalidFragment(ParseFragmentError::MissingSeparator(_)))
            ));
        }
    }

    /// The fragment rules apply to a mailbox endpoint's fragment. Without the `EX`, `OH` and `RK`
    /// keys the URL is a BIP 78 endpoint, whatever else its fragment holds.
    #[test]
    fn test_non_mailbox_fragment_is_not_checked() {
        for fragment in [
            "ZZ1B-ZZ1B",
            "section",
            "EX1C4UC6ES-OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC-ex1",
        ] {
            let url = Url::parse(&format!("HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ#{fragment}")).unwrap();
            assert!(matches!(PjParam::parse(url), Err(PjParseError::NotV2)), "{fragment}");
        }
    }

    #[test]
    fn test_fragment_repeated_key() {
        let url = Url::parse("HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ\
                   #EX1C4UC6ES-EX1C4UC6ES-OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC-RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV")
        .unwrap();
        assert!(matches!(
            PjParam::parse(url),
            Err(PjParseError::InvalidFragment(ParseFragmentError::RepeatedKey(key))) if key == "EX"
        ));

        // A repeated key this crate does not implement is rejected too
        let url = Url::parse("HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ\
                   #EX1C4UC6ES-OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC-RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV-ZZ1-ZZ1Q")
        .unwrap();
        assert!(matches!(
            PjParam::parse(url),
            Err(PjParseError::InvalidFragment(ParseFragmentError::RepeatedKey(key))) if key == "ZZ"
        ));
    }

    #[test]
    fn test_non_canonical_short_id_is_not_v2() {
        let fragment = "EX1C4UC6ES-OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC-RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV";
        let parse = |id: &str| {
            PjParam::parse(Url::parse(&format!("HTTPS://EXAMPLE.COM/{id}#{fragment}")).unwrap())
        };
        assert!(parse("TXJCGKTKXLUUZ").is_ok());
        // The same bytes with the last bit set, or with a character more
        for id in ["TXJCGKTKXLUUR", "TXJCGKTKXLUUZQ"] {
            assert!(matches!(parse(id), Err(PjParseError::NotV2)), "{id}");
        }
    }

    /// Test that all three parameters (RK1, OH1, EX1) are required in the fragment
    #[test]
    fn test_fragment_parameter_validation() {
        // Missing RK1 parameter only
        let url_missing_rk1 = Url::parse("https://example.com/TXJCGKTKXLUUZ#OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC-EX1C4UC6ES").unwrap();
        assert!(matches!(PjParam::parse(url_missing_rk1), Err(PjParseError::NotV2)));

        // Missing OH1 parameter only
        let url_missing_oh1 = Url::parse("https://example.com/TXJCGKTKXLUUZ#RK1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC-EX1C4UC6ES").unwrap();
        assert!(matches!(PjParam::parse(url_missing_oh1), Err(PjParseError::NotV2)));

        // Missing EX1 parameter only
        let url_missing_ex1 = Url::parse("https://example.com/TXJCGKTKXLUUZ#RK1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC-OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC").unwrap();
        assert!(matches!(PjParam::parse(url_missing_ex1), Err(PjParseError::NotV2)));

        // Missing multiple parameters (only EX1 present) - tests first part of OR condition
        let url_only_ex1 = Url::parse("https://example.com/TXJCGKTKXLUUZ#EX1C4UC6ES").unwrap();
        assert!(matches!(PjParam::parse(url_only_ex1), Err(PjParseError::NotV2)));

        // Missing multiple parameters (only OH1 present) - tests middle part of OR condition
        let url_only_oh1 = Url::parse("https://example.com/TXJCGKTKXLUUZ#OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC").unwrap();
        assert!(matches!(PjParam::parse(url_only_oh1), Err(PjParseError::NotV2)));

        // Missing multiple parameters (only RK1 present) - tests last part of OR condition
        let url_only_rk1 = Url::parse("https://example.com/TXJCGKTKXLUUZ#RK1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC").unwrap();
        assert!(matches!(PjParam::parse(url_only_rk1), Err(PjParseError::NotV2)));
    }

    #[test]
    fn test_pq_param_round_trip() {
        let fragment = "EX1C4UC6ES-OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC-PQ1-RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV";
        let url = Url::parse(&format!("HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ#{fragment}")).unwrap();
        let pj_param = PjParam::parse(url).expect("a URI offering PQ should parse");
        assert!(pj_param.pq());
        assert_eq!(pj_param.endpoint().fragment(), Some(fragment));

        let uri = "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?amount=0.01\
                   &pjos=0&pj=HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ\
                   %23EX1C4UC6ES-OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC-PQ1-RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV";
        let pjuri = Uri::try_from(uri).unwrap().assume_checked().check_pj_supported().unwrap();
        assert_eq!(
            pjuri.extras().pj_param().to_string(),
            format!("HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ#{fragment}")
        );
    }

    #[test]
    fn test_pq_param_absent() {
        let fragment = "EX1C4UC6ES-OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC-RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV";
        let url = Url::parse(&format!("HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ#{fragment}")).unwrap();
        let pj_param = PjParam::parse(url).expect("a URI without PQ should parse");
        assert!(!pj_param.pq());
        assert_eq!(pj_param.endpoint().fragment(), Some(fragment));
    }

    #[test]
    fn test_with_pq() {
        let url = Url::parse("HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ\
                   #EX1C4UC6ES-OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC-RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV")
        .unwrap();
        let pj_param = PjParam::parse(url).expect("a URI without PQ should parse").with_pq();
        assert!(pj_param.pq());
        assert_eq!(
            pj_param.endpoint().fragment(),
            Some("EX1C4UC6ES-OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC-PQ1-RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV")
        );
    }

    #[test]
    fn test_pq_param_with_data() {
        let fragment = "EX1C4UC6ES-OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC-PQ1QQQQ-RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV";
        let url = Url::parse(&format!("HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ#{fragment}")).unwrap();
        let pj_param = PjParam::parse(url).expect("a URI offering PQ with data should parse");
        assert!(pj_param.pq());
        assert_eq!(pj_param.endpoint().fragment(), Some(fragment));

        let uri = "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?amount=0.01\
                   &pjos=0&pj=HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ\
                   %23EX1C4UC6ES-OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC-PQ1QQQQ-RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV";
        let pjuri = Uri::try_from(uri).unwrap().assume_checked().check_pj_supported().unwrap();
        assert_eq!(
            pjuri.extras().pj_param().to_string(),
            format!("HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ#{fragment}")
        );
    }
}
