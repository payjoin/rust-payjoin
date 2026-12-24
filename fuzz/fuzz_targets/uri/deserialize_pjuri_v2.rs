#![cfg_attr(not(test), no_main)]

use libfuzzer_sys::{fuzz_mutator, fuzz_target, fuzzer_mutate};
use payjoin::bitcoin::address::{Address, NetworkUnchecked};
use payjoin::send::v2::PqKeyFetch;
use payjoin::{PjParam, PjUri, Uri};

const SCHEME: &str = "bitcoin:";

/// One canonical address per script type, so the mutator keeps every type
/// the target inspects in rotation.
const ADDRESSES: [&str; 4] = [
    "12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX",
    "3EktnHQD7RiAE6uzMj2ZifT9YgRrkSgzQX",
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
];

/// Valid v2 pj parameters with all three required fragment fields (EX1,
/// OH1, RK1): classic, offering the post-quantum layer with a bare PQ1, and
/// with data after PQ1, which is reserved and must be kept. Without a
/// bootstrapped default the fuzzer cannot construct a checksummed bitcoin
/// address or a valid bech32-encoded HPKE pubkey, so it would never reach
/// the v2-specific parsing paths.
const DEFAULT_QUERIES: [&str; 3] = [
    "amount=1&pjos=0\
    &pj=HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ\
    %23EX1C4UC6ES\
    -OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC\
    -RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV",
    "amount=1&pjos=0\
    &pj=HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ\
    %23EX1C4UC6ES\
    -OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC\
    -PQ1\
    -RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV",
    "amount=1&pjos=0\
    &pj=HTTPS://EXAMPLE.COM/TXJCGKTKXLUUZ\
    %23EX1C4UC6ES\
    -OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC\
    -PQ1QQQQ\
    -RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV",
];

/// Share of mutations left to libFuzzer untouched. Everything the mutator
/// emits parses as a BIP 21 URI, so without a raw share the parser's reject
/// paths, and non-UTF-8 input, stop being covered at all.
const RAW_MUTATION_IN: u32 = 4;

/// Split `bitcoin:<address>?<query>`, substituting a canonical address
/// whenever the input does not carry one that parses.
///
/// A bitcoin address is checksummed, so libFuzzer cannot construct one:
/// unlike a character-set check, which it learns from the comparisons it
/// traces, a checksum gives it no way to turn the constant it needs into
/// input bytes. Without help every input is rejected before the payjoin
/// parameters are ever read. Substituting an address here bootstraps the
/// target from an empty corpus, and re-emitting an intact one keeps
/// mutations from falling straight back out of the parser.
fn split_uri(input: &str, seed: u32) -> (&str, &str) {
    let rest = input.strip_prefix(SCHEME).unwrap_or_default();
    let (address, query) = match rest.find('?') {
        Some(i) => (&rest[..i], &rest[i + 1..]),
        None => (rest, DEFAULT_QUERIES[seed as usize % DEFAULT_QUERIES.len()]),
    };
    if address.parse::<Address<NetworkUnchecked>>().is_ok() {
        (address, query)
    } else {
        (ADDRESSES[seed as usize % ADDRESSES.len()], query)
    }
}

// Spend the mutation budget on the query, where the payjoin parameters
// live, rather than on the address.
fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    if seed.is_multiple_of(RAW_MUTATION_IN) {
        return fuzzer_mutate(data, size, max_size);
    }
    let input = std::str::from_utf8(&data[..size]).unwrap_or_default();
    let (address, query) = split_uri(input, seed);
    let prefix = format!("{SCHEME}{address}?");
    let mut buf = query.as_bytes().to_vec();
    let query_max = max_size.saturating_sub(prefix.len());
    if query_max == 0 {
        return fuzzer_mutate(data, size, max_size);
    }
    let query_len = buf.len().min(query_max);
    buf.resize(query_max, 0);
    let query_len = fuzzer_mutate(&mut buf, query_len, query_max);
    data[..prefix.len()].copy_from_slice(prefix.as_bytes());
    data[prefix.len()..prefix.len() + query_len].copy_from_slice(&buf[..query_len]);
    prefix.len() + query_len
});

fn do_test(data: &[u8]) {
    if let Ok(uri_str) = std::str::from_utf8(data) {
        let pj_uri = match Uri::try_from(uri_str.to_string()) {
            Ok(uri) => uri.assume_checked(),
            Err(_) => return,
        };
        let _ = pj_uri.address().is_spend_standard();
        let _ = pj_uri.label();
        let _ = pj_uri.message();
        let Ok(pj_uri) = pj_uri.check_pj_supported() else { return };
        check_pj_param(pj_uri.extras().pj_param());
        check_printed(&pj_uri);
    }
}

/// Whether a pj parameter offers the post-quantum layer, as the sender sees it.
fn offers_pq(pj_param: &PjParam) -> bool {
    match pj_param {
        PjParam::V2(v2) => PqKeyFetch::new(v2).is_some(),
        _ => false,
    }
}

/// The endpoint written for a pj parameter must read back as the same endpoint, of the same
/// version, still offering the post-quantum layer if the parameter did. A rewrite that loses
/// the offer would let the URI be paid as classic BIP 77.
fn check_pj_param(pj_param: &PjParam) {
    let endpoint = pj_param.endpoint();
    let reread = PjParam::parse(endpoint.as_str())
        .unwrap_or_else(|e| panic!("the written endpoint {endpoint} does not parse: {e}"));
    assert_eq!(reread.endpoint(), endpoint, "the written endpoint is not a fixed point");
    assert_eq!(
        std::mem::discriminant(&reread),
        std::mem::discriminant(pj_param),
        "{endpoint} reads back as another version"
    );
    assert_eq!(offers_pq(&reread), offers_pq(pj_param), "{endpoint} changed its PQ offer");
}

/// A printed payjoin URI must read back with the same pj and pjos parameters.
fn check_printed(pj_uri: &PjUri) {
    let printed = pj_uri.to_string();
    let reread = Uri::try_from(printed.clone())
        .unwrap_or_else(|e| panic!("the printed URI {printed} does not parse: {e}"))
        .assume_checked()
        .check_pj_supported()
        .unwrap_or_else(|_| panic!("the printed URI {printed} no longer requests payjoin"));
    let (before, after) = (pj_uri.extras(), reread.extras());
    assert_eq!(after.endpoint(), before.endpoint(), "{printed} changed its endpoint");
    assert_eq!(
        after.output_substitution(),
        before.output_substitution(),
        "{printed} changed its pjos"
    );
    assert_eq!(
        offers_pq(after.pj_param()),
        offers_pq(before.pj_param()),
        "{printed} changed its PQ offer"
    );
}

fuzz_target!(|data| {
    do_test(data);
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_crash() {
        let data = b"\x00";
        super::do_test(&data[..]);
    }

    fn pj_uri(query: &str) -> PjUri {
        Uri::try_from(format!("{SCHEME}{}?{query}", ADDRESSES[0]))
            .expect("a URI")
            .assume_checked()
            .check_pj_supported()
            .expect("a payjoin URI")
    }

    /// The defaults reach the v2 paths, the PQ ones offer the layer, and every default passes
    /// the checks, so the mutator starts from inputs that exercise them.
    #[test]
    fn defaults_offer_what_they_say() {
        let offers: Vec<bool> =
            DEFAULT_QUERIES.iter().map(|q| offers_pq(pj_uri(q).extras().pj_param())).collect();
        assert_eq!(offers, [false, true, true]);
        for query in DEFAULT_QUERIES {
            do_test(format!("{SCHEME}{}?{query}", ADDRESSES[0]).as_bytes());
        }
    }

    /// Data after PQ1 is kept when the endpoint is written back.
    #[test]
    fn pq_data_is_written_back() {
        let endpoint = pj_uri(DEFAULT_QUERIES[2]).extras().endpoint();
        assert!(endpoint.contains("-PQ1QQQQ-"), "{endpoint}");
    }
}
