#![cfg_attr(not(test), no_main)]

use std::str::FromStr;

use libfuzzer_sys::fuzz_target;
use payjoin_mailroom::ohttp_relay::GatewayUri;

fn do_test(raw: &str) {
    #[cfg(fuzzing)]
    do_test_path_parser(raw);

    // The public constructor sits one layer below the path parser and has no
    // leading-slash contract, so fuzz it with the raw bytes.
    let _ = GatewayUri::from_str(raw);
}

/// The OHTTP relay derives the target gateway from the client-controlled
/// request path. `serve_ohttp_relay` reads `req.uri().path()`, so for the
/// POST and websocket routes that reach this parser the path is always
/// origin-form: valid UTF-8, rooted at a leading `/`. Every such path must be
/// answered without panicking.
///
/// The parser is private to `payjoin-mailroom` and only exposed under
/// `cfg(fuzzing)`, so this half of the target exists only in fuzz builds.
#[cfg(fuzzing)]
fn do_test_path_parser(raw: &str) {
    use payjoin_mailroom::ohttp_relay::fuzz_parse_gateway_uri_from_path;

    // Normalize to exactly one leading slash, the shape `req.uri().path()`
    // produces. A path with no leading slash never reaches this parser, so
    // feeding one would only test an input the service cannot construct.
    let path = format!("/{}", raw.strip_prefix('/').unwrap_or(raw));

    // The default is used only for the empty and "/" paths, and http vs https
    // cannot change whether the parser panics, so one fixed default suffices.
    let default = GatewayUri::from_static("https://payjo.in");
    if let Some(gateway) = fuzz_parse_gateway_uri_from_path(&path, &default) {
        // A gateway the parser accepted must survive being rendered back to a
        // URI and reparsed, since the relay forwards to exactly that URI.
        let uri = gateway.to_uri();
        let reparsed = GatewayUri::try_from(uri).expect("an accepted gateway URI must reparse");
        assert_eq!(reparsed, gateway, "gateway URI did not round-trip through its own Uri");
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = std::str::from_utf8(data) else { return };
    do_test(raw);
});

#[cfg(test)]
mod tests {
    #[test]
    fn short_and_boundary_paths_do_not_panic() {
        // Paths shorter than the "http://" and "https://" prefixes the parser
        // slices against, and a multi-byte char straddling those byte offsets.
        for path in ["", "/", "/a", "/ab", "/abcdefg", "/abcdef\u{20ac}", "ab", "\u{20ac}"] {
            super::do_test(path);
        }
    }

    #[cfg(fuzzing)]
    #[test]
    fn valid_gateway_paths_round_trip() {
        for path in ["/http://payjo.in", "/https://example.com:8443", "/payjo.in"] {
            super::do_test(path);
        }
    }
}
