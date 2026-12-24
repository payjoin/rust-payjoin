# Payjoin Changelog

## 1.4.0

This release adds BIP 77's optional post-quantum layer to the v2 receiver
and sender, parses URIs under BIP 321, and fixes a set of receiver bugs
that could lose funds, panic, or weaken privacy. The `io` feature now
falls back to aws-lc-rs, which prefers a hybrid post-quantum TLS key
exchange, when no rustls `CryptoProvider` is installed.

Selected Improvements:

### Action Required

- `io` no longer enables reqwest's ring provider. Applications whose own
  reqwest or rustls clients relied on it should install a provider at
  startup, e.g. `rustls::crypto::aws_lc_rs::default_provider().install_default()`
  (#2107)
- The URI parser rejects some URIs that 1.3.0 accepted. BIP 321 matches
  parameter keys in any case and forbids a repeated `amount`, `label`,
  `message` or `pop`, where BIP 21 treated keys as case sensitive. So
  `bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?label=invoice&LABEL=metadata`,
  which parsed in 1.3.0, now fails with a duplicate `LABEL` parameter
  error. Applications that parse URIs from other software should expect
  such errors. Stricter URI Parsing below describes the changes (#1975)

### API Additions

- Add BIP 77's post-quantum layer to the `v2` receiver, for callers
  that ask for it. `ReceiverBuilder::with_post_quantum` gives the
  session a fresh receiver key, tweaked to commit to a fresh
  ML-KEM-768 key, and returns a `PqReceiverBuilder`, which stores the
  receiver's key message at the directory and then gives back the
  session's initial state transition in a `PqKeyPostStep`. The amount,
  expiration and maximum fee rate are set on the `ReceiverBuilder`
  before `with_post_quantum`. A session that offers the
  layer still accepts and answers classic BIP 77 messages, and refuses
  a plaintext BIP 78 Original PSBT and closes (#2117, #2160)
- Add BIP 77's post-quantum layer to the `v2` sender, for callers that
  ask for it. `send::v2::PqKeyFetch` fetches the keys of a receiver
  whose URI offers the layer, before a session exists: it fetches the
  receiver's key message and checks it against the URI, with the
  outcome in a `PqKeyFetchStep`. It returns an error when the
  directory's answer won't change on another request. An empty key
  mailbox is such an error, since a receiver shares its URI only once
  the directory has stored the key message. An error ends the attempt,
  and the sender must not then pay the URI as classic BIP 77, since
  the directory can cause any of these errors and paying classic would
  let it strip the layer. Only `PqKeyFetchStep::UnsupportedSuite`, which
  says the receiver chose a suite this crate does not implement,
  permits paying the URI as classic. `SenderBuilder::with_pq_keys`
  takes the `PqKeys` of a `PqKeyFetchStep::Ready`. In the session it
  builds, the Message A that carries the Original PSBT holds, inside
  its secp256k1 HPKE encryption to the receiver key, an HPKE encryption
  to the receiver's ML-KEM-768 key of the binary PSBT, the sender's
  parameters and the sender's reply key. The receiver's replies are secp256k1
  HPKE encryptions keyed with a secret exported from that inner layer,
  so they stay confidential while either secp256k1 or ML-KEM-768 holds,
  and the session fails on a classic reply. A sender that never fetches
  the keys pays a URI that offers the layer as classic BIP 77, as 1.3.0
  did (#2118, #2152)
- A session that uses the post-quantum layer sends its requests over
  the same OHTTP as a classic one, so its requests and responses are
  8192 bytes each. Inside them, the receiver's key message and
  Messages A and B, classic and post-quantum alike, are padded to 7680
  bytes, so a directory can no longer tell classic and post-quantum
  sessions between upgraded clients apart by the size of their
  messages. Classic messages were 7168 bytes in payjoin 1.3.0, which
  does not check their length, so it opens the larger ones, and this
  version still opens the 7168 byte messages that 1.3.0 sends. A
  post-quantum Message A carries the Original PSBT in BIP 174 binary
  form, where a classic one carries it in base64.
  Classic sessions keep their format. Session logs saved by
  payjoin 1.3.0 still replay (#2118, #2121, #2160, #2173)
- Add `OhttpKeysError::UnsupportedKem`. `OhttpKeys::decode` returns it
  for a key configuration whose KEM is not DHKEM(secp256k1,
  HKDF-SHA256), such as an ML-KEM-768 configuration, where it
  returned `OhttpKeysError::Decode` (#2113)
- Add `io::Error::is_directory_response_error`. It returns `true` when the
  payjoin directory answered a request for its OHTTP keys, but with an
  error status, a body that is too large, or keys that do not decode. For
  an `https` directory the OHTTP relay only tunnels TLS to the directory,
  so an application can blame the directory rather than the relay (#2110)
- Add `is_ohttp_decapsulation_failure` to `send::v2::DecapsulationError`,
  `send::ResponseError`, `send::ValidationError` and
  `receive::ProtocolError`. It returns `true`
  when the directory's response failed OHTTP decapsulation or was not the
  size of an encapsulated response. The OHTTP relay may have produced such
  a response, so an application can try another OHTTP relay right away
  (#2110)

### Dependencies

- Upgrade `bitcoin_uri` from 0.1 to 0.2, which parses BIP 321 URIs. The `Uri`
  and `PjUri` API is unchanged (#1975)
- Upgrade `bitcoin-hpke` from 0.20.0 to 0.20.1 and `bitcoin-ohttp` from
  0.7.0 to 0.20.0, their published crates.io releases (#2133)
- `io` now uses aws-lc-rs instead of ring when no rustls `CryptoProvider`
  is installed. Its client prefers the hybrid post-quantum
  X25519MLKEM768 key exchange. Building it needs a C compiler and, on
  some targets, CMake (#2107)
- The `rustls` dependency, which `io` and `_manual-tls` enable, enables
  rustls's `aws-lc-rs` and `prefer-post-quantum` features in place of
  `ring` (#2107)
- `io` now depends on `webpki-roots` 1.0 directly, enables the `rustls`
  dependency itself, and enables reqwest's
  `rustls-tls-webpki-roots-no-provider` feature in place of `rustls-tls`
  (#2107, #2149)
- `v2` now depends on `chacha20-poly1305` 0.2 and enables
  `bitcoin-hpke`'s `mlkem` feature, which BIP 77's post-quantum layer
  uses (#2115)

### Stricter URI Parsing

- Some URIs that parsed before are now rejected under BIP 321's rules. Code
  that relied on them parsing could see this as a breaking change (#1975):
  - A repeated `amount`, `label`, `message` or `pop` is an error, including
    the same key in another case (`amount=1&AMOUNT=1`). For a repeated
    `amount`, `label` or `message` the last value used to win, `pop` was
    not read at all, and a key in another case was ignored.
  - `pj` or `pjos` repeated in another case (`pj=...&PJ=...`) is an error, as
    repeating them in lowercase already was.
  - A single `amount`, `pj` or `pjos` in another case is now read, so an
    invalid value (`AMOUNT=invalid`, `PJOS=2`, or a `PJ` endpoint that does not
    parse) is an error, as is `PJOS` without a `pj`. Such a key used to be
    ignored.
  - An unknown `req-` parameter whose prefix is in another case (`REQ-foo=1`)
    is an error, as one with a lowercase prefix already was. It used to be
    ignored.
  - An address parameter (`bc`, `tb` or `bcrt`) whose value is not a segwit
    address of the network its key names, such as `bc=tb1...`, is an error.
    These parameters used to be ignored.
- `PjUri::set_amount` now leaves out a `label` or `message` that is not valid
  UTF-8, where it used to keep the raw value (#1975)

### Bug Fixes

- Fix `Receiver<WantsInputs>::contribute_inputs` crediting a second
  contribution to fees instead of the change output, so splitting the
  receiver's inputs across calls lost funds to the miner and could
  reject a smaller later batch as below the minimum (#2047)
- Reject a drain script that a sender output carries. It let the change
  index resolve to that sender output, crediting the receiver's change to
  the sender and then panicking in `apply_fee_range` (#2047)
- Keep inputs contributed through `contribute_inputs` unsigned in the
  proposal. A `scriptSig` or witness left on the `TxIn` could make the
  proposal fail to parse or stop matching the persisted session (#2047)
- `Receiver<WantsFeeRange>::apply_fee_range` returns an error instead of
  overflowing when heavy receiver inputs at a high fee rate push the fee
  past the range of an amount. Each input weight and fee rate could be
  valid on its own while their product panicked in debug builds or
  wrapped to a tiny fee in release builds (#2126)
- Reporting a fee above the receiver's maximum fee rate no longer
  overflows while computing the proposed rate for a fee that large (#2126)
- `Receiver<WantsOutputs>::replace_receiver_outputs` rejects a
  replacement output identical to the output the sender designated for
  its fee contribution. The sender's contribution could otherwise be
  taken from the receiver's copy instead of the sender's output (#2126)
- `WantsInputs::try_preserving_privacy` compares candidates against the
  receiver output's value after the contribution. It used the value
  before, so when the receiver output was the smaller one it could pick
  a candidate that does not avoid UIH2 (#2126)
- `WantsInputs::contribute_inputs` draws each insertion index from the
  inputs present so far. It drew from the inputs before the call, so
  when contributing several inputs the later ones could only land among
  the first positions, skewing the input order (#2126)
- The sender rejects a proposal in which an input contributed by the
  receiver carries UTXO information that contradicts the outpoint it
  spends: a `non_witness_utxo` whose txid differs from the outpoint, or a
  `witness_utxo` that differs from the output of the `non_witness_utxo`.
  An input that carries only a `witness_utxo` is accepted as before (#2109)
- The sender computes the fees of the Original PSBT and of the proposal
  from the same previous outputs its weight checks read, with checked
  arithmetic, so the absolute fee, the fee contribution and the fee rate
  checks agree on every spent value (#2109)
- The sender rejects a proposal in which an input contributed by the
  receiver is not finalized. A final script field that is present but empty
  no longer counts as finalized (#2063)
- A directory response that fails OHTTP decapsulation is now a transient
  error instead of a fatal one. The OHTTP relay can return such a response
  in place of the directory's, so a relay could close a sender session or
  move a receiver session to its fallback. A response that decapsulates
  but is not valid binary HTTP is still fatal (#2110)
- `io::fetch_ohttp_keys` no longer follows a redirect from an `https`
  directory to an `http` URL, where the OHTTP relay could change the
  response (#2110)
- Stop `io::Error` from repeating a wrapped error's message in its source
  chain. `Display` now describes the failure and `source()` carries the
  underlying cause, so a chain-aware printer such as anyhow's `{:#}`
  reports the cause once instead of twice (#2098)
- Accept URIs that mark the payjoin parameters as required with `req-pj` or
  `req-pjos`. BIP 321 lets a URI require any parameter the payer must
  understand, and payjoin understands both, but they were rejected as unknown
  required parameters. Any other unknown `req-` parameter is still rejected
  (#1975)
- Match URI keys case-insensitively, as BIP 321 requires. Upper-case keys used
  to be ignored, so a URI with `PJ=` did not request payjoin and one with
  `AMOUNT=` parsed without an amount. Both are read now (#1975)
- A `PjUri` parsed from a string prints that string unchanged. It used to be
  rebuilt from the parameters payjoin reads, which dropped any other parameter
  such as `lightning` or `sp`. `PjUri::set_amount` still rebuilds the URI and
  drops them (#1975)
- A v2 `pj` endpoint keeps BIP 77's `PQ` fragment parameter, as it appeared
  in the URI, when it is parsed, written back out, and saved with a session.
  It used to be dropped whenever payjoin rebuilt the endpoint, so the rebuilt
  endpoint no longer offered the post-quantum layer (#2111)
- Fix `Url::parse` parsing some IP hosts incorrectly by replacing the
  hand-rolled parser with `core::net::Ipv4Addr` and `Ipv6Addr` (#2127)

### Documentation

- Point the crate docs at the v2 entry points, move the integration
  examples into them, add `Uri` and `PjUri` parsing examples, dedupe the
  OHTTP privacy warning, link the v2 sender typestates to `Sender`, and
  name the typestate each v2 sender step yields (#1956, #1961, #1962,
  #1964, #2076)

## 1.3.0

This release changes how a receiver learns which transaction resolved its
session. Instead of polling for a predicted txid, the wallet passes each
transaction it receives to `classify_tx`, which says whether it is the
Payjoin proposal, the fallback, or neither, and then closes the session with
`close` once that transaction has enough confirmations. The old polling
methods are deprecated rather than removed.

Selected Improvements:

### Deprecations

- Deprecate `Receiver<Monitor>::check_for_transaction`. It closes the
  session on first sight of a predicted txid, never sees a spend that is
  neither the proposal nor the fallback, and closes a session with
  non-SegWit sender inputs without checking. Use `classify_tx` and `close`
  instead. For a session with a legacy or P2SH-wrapped receiver input it
  now probes a txid that includes that input's script_sig, where it used
  to probe one that never appears on chain (#1971)
- Deprecate `Receiver::proposal_txid_is_stable`. It checks only the
  sender's inputs, so a legacy or P2SH-wrapped receiver input can change
  the txid even when it returns true. Use `classify_tx` instead (#1971)
- Deprecate `Receiver<MaybeInputsOwned>::extract_tx_to_schedule_broadcast`.
  Schedule the fallback broadcast by cancelling the session when the payjoin
  fails: `cancel` yields a `Receiver<PendingFallback>` whose `fallback_tx`
  is the transaction to broadcast (#1994)

### API Additions

- Add `classify_tx` to every `receive::v2::Receiver` state that holds a
  fallback transaction and is advancing the Payjoin protocol, from
  `MaybeInputsOwned` through `Monitor`. For a transaction spending the
  sender's original inputs it returns a `Resolution`, whose `resolved_by` is a
  `ResolvedBy` saying whether that transaction is the Payjoin proposal, the
  fallback, or neither. `ReceiveSession::classify_tx` does the same for a
  session in any state. Wallets should pass every transaction they receive to
  `classify_tx` on each open session. It recognizes the proposal even after a
  non-SegWit sender's signature changes its txid, and never reports `Payjoin`
  before `PayjoinProposal` (#1971)
- Add `close` to the same states and to `ReceiveSession`. It takes a
  `Resolution` and ends the session once the wallet decides the transaction
  has enough confirmations, without broadcasting the fallback. Only
  `classify_tx` makes a `Resolution`, and `close` rejects one classified from
  another session. `ReceiveSession::close` also rejects a session state
  that cannot be closed via resolution. `close` classifies the transaction
  again against the session's current state, and records
  `PayjoinProposalSent` from `Monitor`, and from `PayjoinProposal` when the
  Payjoin resolved it, and `Aborted` otherwise (#1971, #2043)

### Bug Fixes

- Close a leak in the `HasFallbackTx` seal. Generic code bounded on the trait
  could call the sealed `fallback_tx` method, which was never part of the
  documented API; such code no longer compiles. Read the fallback transaction
  from `Receiver<PendingFallback>::fallback_tx` after `cancel`, or from
  `SessionHistory::fallback_tx` (#1994)

### Bug Fixes

- Reject proposals whose outputs exceed their inputs. A receiver that raises
  the total output value through `replace_receiver_outputs` without
  contributing inputs covering the increase could otherwise produce a
  proposal with a lower absolute fee than the original transaction, which
  the sender would reject (#1939)

## 1.2.0

This release adds a non-blocking interface to the receiver state machine.
Every step that previously required a synchronous validation closure is
now split in two: a method that extracts the data to be checked, and a
method that submits the results and advances the typestate. Wallets whose
signing, broadcast checks, or ownership lookups are asynchronous, or that
live in a separate process from the code driving the session, can now
drive both the v1 and v2 receiver flows without blocking. The existing
callback methods remain as convenience wrappers, so this release is
backward compatible.

Selected Improvements:

### API Additions

- Split every callback-based receiver transition into an extract/apply
  pair, available on both the v1 and v2 receiver flows:
  `extract_tx_to_check_broadcast_suitability` and
  `apply_broadcast_suitability`, `inputs_owned_checklist` and
  `apply_inputs_owned_checklist`, `inputs_seen_checklist` and
  `apply_inputs_seen_checklist`, `outputs_owned_checklist` and
  `apply_outputs_owned_checklist`, and `psbt_to_sign` and
  `finalize_signed_proposal` (#1446)
- Add `ChecklistItem`, `MarkedChecklistItem`, and the sealed
  `ChecklistKind` trait with the `InputOwnership`, `InputSeenBefore`, and
  `OutputOwnership` kinds, plus a `mark_checklist` helper for integrators
  that prefer a closure. A submitted checklist must match the inputs or
  outputs of the receiver's own original PSBT (#1446)

### Bug Fixes

- Reject proposals that drop or reorder the sender's original inputs
  before classifying any input as sender or receiver contributed. Input
  classification treated any proposed input whose outpoint did not match
  an original one as receiver-contributed, so a receiver that altered a
  sender outpoint was validated as though the receiver had contributed
  it. Dropped and reordered inputs are now both rejected up front with
  `MissingOrShuffledInputs` (#1836)

## 1.1.0

This release hardens how both sides of a payjoin validate what the
counterparty sends. Fee rates, fee arithmetic, PSBT amounts, endpoint URLs,
and directory responses are now checked before they can overflow, panic, or
redirect a request. It deprecates the v2 `SenderBuilder::new` constructor,
which panics on a BIP 78 only endpoint, and raises the minimum rust-bitcoin
version.

Selected Improvements:

### Deprecations

- `send::v2::SenderBuilder::new` is deprecated because it panics when the
  URI's `pj` endpoint is BIP 78 only. Use `SenderBuilder::from_parts` with
  the v2 `PjParam` from the parsed URI, and handle v1 endpoints explicitly
  (#1884)

### Dependencies

- Raise the minimum `bitcoin` version from 0.32.9 to 0.32.102 and
  `bitcoin-units` from 0.1.3 to 0.1.101. Cargo already resolved 1.0.0 to
  these versions, so most dependents see no change (#1879)
- Raise `bitcoin-hpke` from 0.13.0 to 0.20.0 and `bitcoin-ohttp` from 0.6.0 to
  0.7.0. Neither crate appears in payjoin's public API, so dependents need no
  change (#1817)
- The crate now uses Rust edition 2024. The MSRV stays at 1.85 (#1874)

### Features

- Add an optional `arbitrary` feature with an `Arbitrary` implementation for
  `Url`, for use in fuzzing (#1662)
- `PersistedError` and the v1 receiver `RequestError` implement `PartialEq`
  (#1873)

### Bug Fixes

- Reject userinfo in endpoint URLs with the new
  `ParseError::UserinfoNotSupported`, and reject malformed ports instead of
  storing them in the path. `http://x.onion:1@evil.com/pj` previously passed
  the v1 onion check and sent the Original PSBT to `evil.com` in cleartext
  (#1896)
- Reject Original PSBT output and input UTXO values above `MAX_MONEY`, and use
  checked addition when the receiver contributes inputs, so a crafted PSBT
  can no longer panic the receiver. The sender runs the same check on its own
  Original PSBT. `substitute_receiver_script` now reads the receiver output
  value from the payjoin PSBT (#1897)
- Harden fee handling on both sides. The receiver rejects NaN, negative, and
  above-ceiling `minfeerate` values, ignores a sender fee contribution larger
  than the output meant to pay it, and returns `FeeTooHigh` instead of
  panicking when its fee exceeds its change output. Both sender and receiver
  now check fee rate arithmetic for overflow and underflow (#1845, #1889)
- Cap the size of OHTTP key responses from the directory and return the new
  `io::Error::OhttpKeysBodyTooLarge` when a response exceeds it (#1846)
- The receiver rejects mailbox responses too short to decrypt instead of
  panicking (#1843)

## 1.0.0

The first stable release of the payjoin library supports both synchronous
BIP 78 payjoins and asynchronous BIP 77 payjoins. The BIP 77 sender and
receiver APIs use typestate-driven session workflows, event-log persistence,
and explicit monitoring, cancellation, and fallback paths so interrupted
sessions can be safely resumed.

This release stabilizes the public API and persisted session format developed
through the 0.24, 0.25, and 1.0 release candidates.

## 1.0.0-rc.8

This release tightens the sender's validation of the sighash types declared on
its own inputs.

Selected Improvements:

### Bug Fixes

- Require sender inputs to declare a sighash type that commits to all inputs
  and outputs. Only ECDSA `SIGHASH_ALL`, taproot
  `SIGHASHDEFAULT`/`SIGHASH_ALL`, and an unset type are accepted, both when
  building the sender context and when validating the receiver's proposal
  (#1790, #1793)

## 1.0.0-rc.7

This release changes how the receiver's ownership guard identifies a coin, so
`check_inputs_not_owned` now takes a closure over `&OutPoint` rather than
`&Script`. This is a breaking change for receiver implementations. It also
hardens Original PSBT validation, unifies the BIP 77 mailbox derivation, and
expands the receiver interface documentation.

Selected Improvements:

### API Changes

- **Breaking:** `check_inputs_not_owned` takes
  `&mut impl FnMut(&OutPoint) -> Result<bool, ImplementationError>` in place of
  a closure over `&Script`. The closure must answer for every outpoint the
  wallet can sign
- `ShortId` implements `From<&HpkePublicKey>`, giving sender and receiver a
  single BIP 77 mailbox derivation instead of two copies of the same hash
  (#1763)

### Bug Fixes

- Harden Original PSBT input validation and the proposal finalization checks

### Documentation

- Revise and expand the receiver interface documentation across the v1 and v2
  state machines (#1710)

## 1.0.0-rc.6

This release insulates the `bitcoin_uri` crate from payjoin's public API so
that a breaking release of `bitcoin_uri` no longer forces a breaking release of
payjoin. `Uri` and `PjUri` are now owned newtypes read through accessor methods
instead of public fields, parsing returns payjoin's own `UriParseError`, and the
`UriExt` trait is replaced by inherent methods. It also seals the persisted
`SessionOutcome` ahead of the 1.0 database-compatibility freeze and exposes
proposal transaction ID stability on receiver states.

Selected Improvements:

### API Changes

- Insulate `bitcoin_uri` from the public API: `Uri` and `PjUri` become owned
  newtypes with accessor methods (`address()`, `amount()`, `set_amount()`,
  `label()`, `message()`, `extras()`), parsing returns the payjoin-owned
  `UriParseError`, and the `UriExt` trait is removed in favor of inherent
  `check_pj_supported`, `assume_checked`, and `require_network` methods (#1756)
- `SessionOutcome` drops the unused witness payload on a `Success` outcome and
  instead encapsulates a `bitcoin::Txid` instead. Also fully seal the enum by
  fully handling remaining cases with a new `Unrecognized(Txid)` arm ahead of
  the 1.0 database-compatibility freeze. (#1747)
- Expose `proposal_txid_is_stable()` on the receiver states that hold the
  fallback transaction, mirrored in payjoin-ffi (#1718)

### Bug Fixes

- Fix the proposal transaction ID stability check for nested SegWit inputs
  (#1718)

## 1.0.0-rc.5

This release renames `PersistedError::error_state` to `fatal_state`, makes
`Monitor::check_for_transaction` consume `self`, and adds
`ReplayError::expiry_fallback_tx` for recovering the fallback transaction from
an expired session.

Selected Improvements:

### API Changes

- Rename `PersistedError::error_state()` to `fatal_state()` (#1728)
- `Monitor::check_for_transaction()` now consumes `self` (#1729)
- `ReplayError::expiry_fallback_tx()` returns the fallback transaction from an
  expired session's event log, if available (#1700)

### Dependencies

- Update deps to patch cargo audit vulnerabilities (#1735)

## 1.0.0-rc.4

This release locks down the public API ahead of the 1.0 freeze. It insulates the bitcoin-ohttp and bitcoin-hpke types from the public interface, marks public enums non_exhaustive and persistence transition types must_use, exposes transient versus fatal classification on PersistedError, corrects the create_error_request return type, renames the Receiver<Monitor> check methods, and removes utxos_to_be_locked. It also hardens the receiver against panic paths and fixes bugs in output substitution change handling, session replay, and coin selection.

Selected Improvements:

### API Stabilization

- Insulate `bitcoin-ohttp` and `bitcoin-hpke` from the public API (#1702)
- Apply 1.0 freeze-required API fixes: `#[non_exhaustive]` enums, `ShortIdError`, `OutputSubstitution` export, and `#[must_use]` transition types (#1703)
- Expose transient versus fatal classification on `PersistedError` and return current state in transient errors (#1724)
- Correct `create_error_request` return type (#1715)
- Rename `Receiver<Monitor>` check methods (`check_for_broadcast` to `check_for_transaction`) (#1661, #1684)
- Remove `utxos_to_be_locked` (#1719)
- Add `InputPair::outpoint()` accessor (#1654)

### Bug Fixes and Hardening

- Prevent receiver panic paths (#1704)
- Fix output substitution change misdirect (#1685)
- Fix session replay reporting closed sessions as expired (#1672)
- Fix `try_preserving_privacy` returning `Empty` when candidates exist (#1629)
- Assert bech32 encoding is uppercase (#1666)

### Dependencies

- Update to bitcoind async client 0.14 (#1646)
- Downgrade transitive dependencies to match minimal direct dependencies (#1640)

### Testing and Documentation

- Add tests to catch mutants (#1622)
- Add spec-related consts for readability in tests (#1699)
- Employ new `fallback_tx` method (#1625)
- Fix `check_payment` docstring (#1626)
- Fix commented test assert (#1624)
- Attach `--no-run` to feature-gated test runs to ensure compilation (#1621)

## 1.0.0-rc.3

This release introduces sender and receiver cancel() APIs, fallback typestates for both sender and receiver, merges Cancel/Failure error variants and carves out dedicated errors (CoinSelectionError, DecapsulationError, dedicated create-request error), promotes InMemoryTestPersister to InMemoryPersister while removing NoopSessionPersister, replaces the url crate dependency with an internal Url type, adds is_expired and ErrorCode/WellKnownError::code to the error hierarchy, and removes sender sigs from receiver psbt_to_sign.

Selected Improvements:

### Error Stabilization

- Stabilize 1.0 errors by carving out errors used in state machine control flow & keeping the rest opaque (#1602)
- Merge `Cancel` and `Failure` variants in sender and receiver (#1607)
- Rename `EncapsulationError` to `DecapsulationError` (#1601)
- Rename `SelectionError` to `CoinSelectionError`

### Fallback and Cancel APIs

- Receiver fallback typestate (#1558)
- Sender Pending Fallback state (#1557)
- Send `cancel()` (#1496)
- Receive `cancel()` (#1470)
- Remove sender sigs from receiver `psbt_to_sign` (#1560)

### Persistence

- Ship `InMemoryPersister`, replacing `NoopSessionPersister` (#1528)
- Enforce single-owner contract on `InMemoryPersister` (#1534)
- Document persistence backwards/forwards compatibility consideration (#1465)

### Dependency and API Refinements

- Use internal Url struct to replace the url crate dependency (#1377)
- Disable `reqwest` dep when `_manual-tls` is enabled (#1484)
- Use official bitcoind-async-client release (#1441)
- Update use of deprecated `from_sat_per_vb_unchecked` (#1502)
- Test utils feature unification (#1599)
- Not --all-features test suite (#1038)

### Testing and Documentation

- Add tests for `OriginalPayload` and `PsbtContext` (#1583)
- Light refactor to v2 receiver for readability (#1585)
- Fix unused results in session unit tests (#1512)
- Document BIP77 v1 fallback behavior in `create_post_request` (#1593)
- Remove redundant language from `finalize_proposal` rustdocs (#1567)

## 0.25.0

Introduce monitoring typestates, replyable error handling, async
persistence, WASM target support, and other updates for more robust
session lifecycle management.

Selected Improvements:

### Updates to Typestates and Session Event Log Replay

- Receiver Monitor Typestate (#1061)
- Sender closed variant (#1129)
- Rename sender session events (#1125, #1116)
- Remove `PollingForProposal` from session event (#1128)
- Return closed session state during replays (#1136)
- Introduce `SessionEvent::Closed` (#1078)
- Name multi-field SessionEvent variants (#1051)
- Enforce `handle_fatal_reject` type safety (#1058)
- Remove uninitialized session state (#1014)
- Enforce that `SessionHistory` is created internally (#1062)
- Reduce visibility of common recv abstractions (#1109)
- Abstract V2 Sender over SenderContext and remove public Url (#1141)

### Improve Error Handling

- Handle fatal errors in receiver state machine (#1060)
- Update sender `process_res` to parse and process error response (#1114)
- HPKE encrypt error response (#1115)
- Use `HasReplyableErrorTransition` in reply error typestate (#1130)
- Use reply key for replyable errors to v2 senders (#981)
- Improve `receive` error hierarchy (#1031)
- Separate session replay & protocol operation (#1036)

### Async Persistence and WASM Support

- Introduce `AsyncSessionPersister` and `replay_event_log_async` (#1235, #1266)
- Use `web-time` for WASM targets (#1190)

### API and Dependency Refinements

- Depend on `url/serde` with no default features (#1126)
- Use String type instead of Url on Request Struct (#1122)
- Remove use of payjoin::Url and url::Url in public methods (#1057)
- Make `payjoin::uri` module public (#1048)
- Replace `psbt_with_fee_contributions` with pub fn (#1120)
- Refactor sender to validate PjParam by version (#901)
- Remove `ReceivedProposalPsbt` in favor of session outcome (#1171)
- Remove sequence param from InputPair constructors
- Take cert_der by reference in fetch_ohttp_keys_with_cert
- Bump MSRV to 1.85.0 (#957)

### Bug Fixes

- Fix identify_receiver_outputs (#1168)
- Use full_relay_url in sender GET request (#1166)
- Deduplicate PSBT inputs in `contribute_inputs` (#1254)
- Return error on duplicate input contribution (#1257)
- Derive P2TR input weight from witness data (#1200)
- Skip `check_payment` in `Receiver<Monitor>` for non-segwit senders (#1218)
- Add safe catch-all for secp256k1::Error conversion in HpkeError (#1298)
- Fix `avoid_uih` method comment (#1411)

### Miscellaneous Cleanups

- Use tracing crate instead of log (#1020)
- Remove redundant fields from `WantsInputs`, `WantsOutputs`, and `WantsFeeRange` events (#1106, #1102, #1092)
- Remove mailbox from receiver session context (#1112)
- Remove extraneous clones and redundant Vec clones in HPKE encrypt functions (#1089, #982, #845)
- Use `expiration` instead of `expiry` (#1087)
- Clarify request construction methods for sender and receiver (#814)
- Take references in crate-internal HPKE API

## 0.24.0

Introduce the Session Event Log for Session Replay

Selected Improvements:

### Introduce granular event-based session log for replay

- Alter receiver session as_ref assert and persist::Value import for ReceiverToken (#658)
- Add SessionPersister trait (#716)
- Sender generic over typestate (#728)
- Make Receiver generic over its typestate (#719)
- Receiver Session Events (#760)
- Export `InMemoryTestPersister` under `_test-utils` (#761)
- Capture hpke reply key in session event (#762)
- Sender Session Events (#777)
- Replace Persister with SessionPersister for v2 Sender (#789)
- Persistence follow ups (#638)
- Expose fallback tx off receiver session history (#799)
- Sender session history fallback (#805)
- 0.24 name audit (#803, #810)

### Better ergonomics

- Introduce constructors for SegWit input pairs (#712)
- Introduce constructors for legacy input pairs (#753)

### Organize for readability

- Update README title and add logo & badges (#665)
- Move persist sub module to root module (#656)
- Remove rust docs reference to non-existent method (#655)
- Introduce Payjoin version enum (#668)
- Use IntoUrl for ohttp_relay argument (#692)
- Dedupe ImplementationError (#669)
- Clean up re-exports (#746)

### Various Operational improvements

- Randomly pad OHTTP requests (#715)
- Limit response sizes for v1 (#586)

## 0.23.0

- Make features additive [#430](https://github.com/payjoin/rust-payjoin/pull/430) [#466](https://github.com/payjoin/rust-payjoin/pull/466) [#501](https://github.com/payjoin/rust-payjoin/pull/501) [#518](https://github.com/payjoin/rust-payjoin/pull/518)
- Make receiver errors replyable to the sender [#474](https://github.com/payjoin/rust-payjoin/pull/474) [#506](https://github.com/payjoin/rust-payjoin/pull/506) [#526](https://github.com/payjoin/rust-payjoin/pull/526) [#606](https://github.com/payjoin/rust-payjoin/pull/606)
- Separate error modules [#482](https://github.com/payjoin/rust-payjoin/pull/482)
- Introduce "directory" feature module [#502](https://github.com/payjoin/rust-payjoin/pull/502)
- Expose test helpers via payjoin-test-utils crate [#484](https://github.com/payjoin/rust-payjoin/pull/484)
- Accommodate updated BIP78 spec [#505](https://github.com/payjoin/rust-payjoin/pull/505)
- Fallback to first candidate if avoid_uih fails [#533](https://github.com/payjoin/rust-payjoin/pull/533)
- Use IntoUrl trait instead of Url in function signatures [#520](https://github.com/payjoin/rust-payjoin/pull/520)
- Don't accept invalid certs even in tests [#550](https://github.com/payjoin/rust-payjoin/pull/550)
- Introduce experimental multiparty sender behind the "\_multiparty" feature flag [#434](https://github.com/payjoin/rust-payjoin/pull/434)
- Add support for RFC 9540 ohttp-keys fetching and decentralized BIP 77 directory opt-in [#549](https://github.com/payjoin/rust-payjoin/pull/549) [#570](https://github.com/payjoin/rust-payjoin/pull/570) [#587](https://github.com/payjoin/rust-payjoin/pull/587)
- Fix the `pjos` BIP21 parameter to match the BIP78 spec [#546](https://github.com/payjoin/rust-payjoin/pull/546)
- Introduce mutation testing [#573](https://github.com/payjoin/rust-payjoin/pull/573)
- Add first-class persistence abstraction [#552](https://github.com/payjoin/rust-payjoin/pull/552)
- Add many more tests, reaching [82%](https://coveralls.io/builds/73029930) coverage - up from 60% when coverage reports were introduced.

## 0.22.0

- Propagate Uri Fragment parameter errors to the caller
- Have `Sender` to persist reply key so resumption listens where a previous sender left off

## 0.21.0

- Upgrade rustls v0.22.4
- Depend on [bitcoin-ohttp](https://docs.rs/bitcoin-ohttp/latest/bitcoin_ohttp/)
- Allow receiver to contribute multiple inputs and outputs
- Remove `contribute_witness_inputs` and `contribute_non_witness_inputs` in favor of a single consolidated `contribute_inputs` function
- Make `InputPair` public to facilitate working with inputs in coin selection and input contributions
- Enable receiver fee contributions in `apply_fee`, which now requires a max_feerate parameter
- Fix weight estimations for nested segwit inputs
- Fix mixed input scripts receiver check in Payjoin V1 to only error if the receiver would _introduce_ mixed types
- Allow mixed input scripts in Payjoin V2
- Implement client end-to-end encryption using HPKE using [bitcoin-hpke](https://docs.rs/bitcoin-hpke/latest/bitcoin_hpke/)
- Make session initialization implicit
- Make payloads uniform by removing sender auth key
- Shorten subdirectory IDs to 64 pseudorandom bits [#386](https://github.com/payjoin/rust-payjoin/pull/386)
- Clarify send and receive module documentation [#407](https://github.com/payjoin/rust-payjoin/pull/407)
- Pad ohttp messages to consistent 8192 bytes [#395](https://github.com/payjoin/rust-payjoin/pull/395)
- encode subdirectory IDs in bech32 and other QR optimizations [#417](https://github.com/payjoin/rust-payjoin/pull/417)
- Upgrade to bitcoin v0.32.5
- Work around '#' escaping bug in bip21 crate [#373](https://github.com/payjoin/rust-payjoin/pull/373)
- Hide `_danger-local-https` feature behind `_` prefix so it doesn't show up in docs [#423](https://github.com/payjoin/rust-payjoin/pull/423)

## 0.20.0

- remove `contribute_non_witness_input` because it was unused
- Fix output checks
- Make backwards-compatible v2 to v1 sends possible
- Bump bitcoin to v0.32.2

## 0.19.0

This release attempts to stabilize the Payjoin V2 Bitcoin URI format. That includes placing v2-specific parameters in the URI's pj parameter's fragment and including the `exp` expiration parameter.

- Error if send or receive session expires with `exp` parameter [#299](https://github.com/payjoin/rust-payjoin/pull/299)
- Encode `&ohttp=` and `&exp=` parameters in the `&pj=` URL as a fragment instead of as URI params [#298](https://github.com/payjoin/rust-payjoin/pull/298)
- Allow receivers to make payjoins out of sweep transactions [#259](https://github.com/payjoin/rust-payjoin/pull/259)
- Fix: Correctly set v=2 query parameter for v2 senders [#320](https://github.com/payjoin/rust-payjoin/pull/320)

### Contributors:

@DanGould, @spacebear21, @BitcoinZavior

## 0.18.0

- Handle OHTTP encapsulated response status ([#284](https://github.com/payjoin/rust-payjoin/pull/284))
- Upgrade `receive::v2` Typestate machine to resume multiple payjoins simultaneously ([#283](https://github.com/payjoin/rust-payjoin/pull/283))
  - `Enroller` became `SessionInitializer`
  - `Enrolled` became `ActiveSession`
    - `fallback_target()` became `pj_url()`
    - `pj_url_builder()` was introduced
  - `ContextV2` became `SessionContext`
    - Include a bitcoin address in `SessionContext`
  - Document it all ([#308](https://github.com/payjoin/rust-payjoin/pull/308))
- `send::ResponseError` variants fields got explicit names ([#304](https://github.com/payjoin/rust-payjoin/pull/304))
- Refactor output substitution with new fallible `try_substitute_outputs` ([#277](https://github.com/payjoin/rust-payjoin/pull/277))

### Contributors:

@DanGould, @grizznaut, @jbesraa, @thebrandonlucas

## 0.17.0

- Prepare Payjoin PSBT with no output keypaths ([#270](https://github.com/payjoin/rust-payjoin/pull/270))
- Restore sender UTXOs before Payjoin Signing ([#280](https://github.com/payjoin/rust-payjoin/pull/280))
- Deserialize url::Url with url/serde feature instead of custom deserializer ([#286](https://github.com/payjoin/rust-payjoin/pull/286))

## 0.16.0

- `io` feature introduced to fetch `OhttpKeys`. This feature will include optional networking supplied by reqwest.
- `V1_REQ_CONTENT_TYPE`, `V2_REQ_CONTENT_TYPE` request headers included
- `bitcoind/rand` transitive dependency from `secp256k/rand` used for randomness instead of `rand`
- Sender input signatures removed before processing payjoin PSBT in the receiver
- `ProvisionalProposal::is_output_substitution_disabled` is exposed
- `Request` types are consolidated into a single type
- Remove `Enrolled::pubkey()`
- `send::Error::V2` replaced with specific HPKE and OhttpEncapsulation error variants
- HPKE out of bounds errors fixed
- Disable output substitution from V1 sender as V2 receiver

## 0.15.0

### API

- Introduce OhttpKeys type (#194)
- Ser/de Enrolled with serde
- Expose only public receive::Error (#201)
- Name payjoin-directory and OHTTP relay according to BIP 77 (#203)

### Fixes

- Encode ohttp_keys in Uri without padding (#214)

## 0.14.0

### API

- Handle `supported` versions in `ResponseError`
- Make `RequestContext`, `RequestBuilder` `Clone`
- Expose v2 mod internally to `pub(crate)` only
- Use typesafe KeyConfig for ohttp d/encapsulation
- Use spec OHTTP media types
- Build PjUri with PjUriBuilder (#185)
- Parse and pass urls as `Url` instead of `String`

### Fixes

- Remove broken doctests from send and receive mods (#179)

## 0.13.0

### API

- Parse json errors from the receiver into `WellKnown` or other `ResponseErrors`

### Fixes

- Fixed problem where outdated OHTTP Config issue was unclear (#153)
- Support Taproot PSBT field clearing and validation (#157)
- Build `v2` docs

## 0.12.0

- Introduce `v2` feature with oblivious, asynchronous, serverless payjoin
- Return `RequestContext` from which either v1 or v2 `(Request, Context)` tuples may be extracted
- Derive `Debug, Clone` from `send::Request`, `receive::UncheckedProposal`, `optional_parameters::Params`
- Don't derive `Debug, Clone` from `uri::{Payjoin, PayjoinParams}`
- Derive `Serialize, Deserialize` for `RequestContext` and `Enrolled` in `v2` to enable persistent state for asynchronous requests
- `UncheckedProposal::check_can_broadcast` became `::check_broadcast_suitability` allowing receiver to specify minimum acceptable feerate

## 0.11.0

- Introduce `send` `RequestBuilder` flow

## 0.10.0

- Export `base64` with feature by @jbesraa in #102
- Improve `receive` api with `ProvisionalProposal`by @jbesraa in #90
- Document `create_pj_request` by @jbesraa in #87
- Add BIP 78 recommended fee `Configuration` by @DanGould in #86

## 0.9.0

Bumping `bitcoin` and other crates was a breaking api change. This is a 0.8.1 semver re-release.

- Bump `bitcoin-0.30.0`
- Bump `bip21-0.3.1`
- Swap `base64-0.13.0` for `bitcoin`'s `base64` feature export
- Support MSRV 1.57.0

## 0.8.2

- Support MSRV 1.57.0

## 0.8.1 (yanked)

- Bump `bitcoin-0.30.0`
- Bump `bip21-0.3.1`
- Swap `base64-0.13.0` for `bitcoin`'s `base64` feature export

## 0.8.0

- Test receiver compatibility with BlueWallet
- Rename `sender`, `receiver` features `send`, `receive`
- Rename `PayJoin` `Payjoin`
- introduce `receive::Error` for fallible checklist items [#59](https://github.com/payjoin/rust-payjoin/pull/59)
- Display receiver errors, RequestErrors with JSON (https://github.com/payjoin/rust-payjoin/pull/49)

## 0.7.0

- Upgrade receiver to beta quality
- Improve receiver SDK interface
- Smoke test receiver with BTCPayServer, Wasabi, and Samourai
- Add receiver inputs at random index
- Improve and expand log calls
- Apply additional fee contribution without estimating psbt size

## 0.6.0

- Complete sender PSBT validation. Sender is now beta-quality.
- New `receiver` alpha feature to request and receive payjoin
- Support receiver output substitution
- Follow receiver checklist with library typestate
- Coin selection to defeat unnecessary input heuristic
- Reference bitcoind payjoin receiver added to `payjoin-client`
- CLI help added in `payjoin-client`

## 0.5.1-alpha

- Format code with `cargo fmt` rustfmt rules from rust-bitcoin [#15](https://github.com/chaincase-app/payjoin/pull/15)
- Lint code with `cargo clippy` [#15](https://github.com/chaincase-app/payjoin/pull/15)
- Pass through sender error data [#14](https://github.com/chaincase-app/payjoin/pull/14)

## 0.5.0-alpha

- Update to bitcoin 0.29.2

## 0.4.0-alpha

Update to bitcoin 0.28.2
