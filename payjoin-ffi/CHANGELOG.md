## [0.27.0]

- Wraps payjoin 1.4.0
- `Uri.parse` follows BIP 321: keys match case-insensitively, `req-pj` and
  `req-pjos` are accepted, and a URI with any other unknown `req-` parameter
  is rejected. Some URIs that parsed before, such as one with a repeated
  `amount`, are now rejected; see the payjoin changelog for the full list.
- `PjUri.as_string` returns the URI it was parsed from unchanged, keeping
  parameters payjoin does not read, such as `lightning` or `sp`.
  `PjUri.set_amount_sats` still rebuilds the URI and drops them.
- Remove `MaybeInputsOwned.extract_tx_to_schedule_broadcast`, deprecated in
  0.26.0. When the payjoin fails, cancel the session and broadcast the
  `fallback_tx` of the resulting `ReceiverPendingFallback` instead.

### Bug Fixes

- A directory response that fails OHTTP decapsulation is now classified as
  a transient error instead of a fatal one. The OHTTP relay can return such
  a response in place of the directory's, so a relay could close a sender
  session or move a receiver session to its fallback.

### Features

- Add `is_ohttp_decapsulation_failure` to the sender's `DecapsulationError`
  and `ValidationError` and the receiver's `ProtocolError`. It returns
  `true` when the directory's response failed OHTTP decapsulation or was
  not the size of an encapsulated response. The OHTTP relay may have
  produced such a response, so an application can try another OHTTP relay
  right away.
- Receivers and senders can use BIP 77's post-quantum layer when they ask
  for it. `ReceiverBuilder.with_post_quantum` draws a fresh receiver key
  for the session and returns a `PqReceiverBuilder`, which stores the
  receiver's key message at the directory, then gives back the session's
  `InitialReceiveTransition` in a `PqKeyPostStep`. The amount, expiration
  and maximum fee rate are set on the `ReceiverBuilder` before
  `with_post_quantum`.
- `PjUri.pq_key_fetch` returns a `PqKeyFetch` when the URI offers the
  post-quantum layer. It fetches the receiver's keys and reports the
  outcome in a `PqKeyFetchStep`. It raises an error, which ends the
  attempt, when the directory's answer won't change on another request.
  An empty key mailbox is such an error. After an error, don't pay the
  URI as classic BIP 77, since the directory can cause any of these
  errors. Only `PqKeyFetchStep.UnsupportedSuite` allows that.
  `SenderBuilder.with_pq_keys` takes the resulting `PqKeys`. A sender
  that never fetches the keys pays the URI as classic BIP 77.

## [0.26.0]

- Wraps payjoin 1.3.0
- Add `classify_tx` to every receiver state that holds a fallback transaction
  and is advancing the Payjoin protocol, from `MaybeInputsOwned` through
  `Monitor`. Pass every consensus-encoded transaction the wallet receives to
  `classify_tx` on each open session, or to `classify_receiver_tx` with a
  session in any state. It returns a `Resolution` whose `resolved_by` is a
  `ResolvedBy` of `Payjoin`, `Fallback` or `Unrecognized`, or none for a
  transaction that spends none of the sender's original inputs, and never
  reports `Payjoin` before `PayjoinProposal`.
- Add `close_session` to the same states, and `close_receiver_session` for a
  session in any state. Each takes a `Resolution` and returns a
  `CloseTransition` that ends the session once the wallet decides the
  transaction has enough confirmations. Saving it fails with a transient
  error, without persisting, if the resolution was classified from another
  session, or, for `close_receiver_session`, if the session state cannot be
  closed via resolution. Closing classifies the transaction again against
  the session's current state.
- Remove `Monitor.check_for_transaction`, with its `TransactionFinder`
  callback and `MonitorTransition`. It closed the session on first sight of
  a predicted txid and never saw a spend that is neither the proposal nor
  the fallback. Use `classify_tx` and `close_session` instead.
- Remove `proposal_txid_is_stable` from every receiver state. It checked
  only the sender's inputs, so a legacy or P2SH-wrapped receiver input could
  change the txid even when it returned true. Use `classify_tx` instead.
- To migrate from `Monitor.check_for_transaction`:
  - `close_session` on a `Monitor` records `PayjoinProposalSent` whichever
    transaction resolved the session, where `check_for_transaction` recorded
    `Success(txid)` or `FallbackBroadcasted`. Store `resolved_by` and the
    txid yourself if the app needs them.
  - `classify_tx` also classifies unconfirmed transactions. Call
    `close_session` only once the transaction reaches the wallet's
    confirmation depth.
  - Non-SegWit senders no longer need special handling.
  - A `Resolution` can't be persisted, so classify the transaction again
    after a restart.
  - `classify_tx` raises `TransactionParseError` for bytes that don't decode
    as a transaction.
- Deprecate `MaybeInputsOwned.extract_tx_to_schedule_broadcast`. Cancel the
  session when the payjoin fails and broadcast the `fallback_tx` of the
  resulting `ReceiverPendingFallback` instead.
- Replace `InputPairError::InvalidTransaction(String)` with
  `InputPairError::TransactionDecode(TransactionParseError)`, the same error
  `classify_tx` returns for bytes that do not decode. Bindings that match on
  the old variant need to match the new one and read the nested
  `TransactionParseError`.
- Dart: the package now ships the release's prebuilt native libraries,
  and the build hook uses them instead of compiling Rust, so apps no
  longer need a Rust toolchain or network access at build time. Set
  `build: source` under `hooks: user_defines: payjoin:` in your app's
  `pubspec.yaml` to keep compiling it.
- Python: require Python 3.11+ and replace httpx with httpx2. Callers catching
  HTTP errors from `fetch_ohttp_keys` should use `httpx2.HTTPError` instead of
  `httpx.HTTPError`.
- Python: the Linux wheel's library now needs at most glibc 2.17, and
  the wheel is tagged `manylinux_2_17`. The macOS wheel now supports
  macOS 10.15 and later, down from 13.
- The GitHub release now attaches every native library as
  `payjoin_ffi-<version>-<target>.<ext>`, listed in `SHA256SUMS` and
  attested. `VERIFYING.md` explains how to check one or rebuild it.

## [0.25.1]

- Wraps payjoin 1.2.0
- Dart: the native library no longer records the paths it was built
  from, so two builds of one release from different directories produce
  the same bytes. The build hook sets `CARGO_ENCODED_RUSTFLAGS`, so
  `rustflags` from your Cargo config no longer apply to the payjoin
  native build.
- Dart: the package ships the `native/Cargo.lock` it was released with
  and the build hook builds it with `--locked`, so every build compiles
  the dependency versions CI tested.
- corepc-node dep replaced with bitcoind re-exported through payjoin-test-utils

## [0.25.0]

- Publish the Python, JavaScript, C#, and Dart packages from one signed
  `payjoin-ffi` tag at this common version. Each package jumps from its
  own sequence (Python and JavaScript 0.3.0, C# 0.2.0, Dart
  0.3.0+payjoin-1.2.0); the version jump itself changes no API.
- Add typed `InputPair` constructors so bindings can contribute inputs
  without building the `TxIn` and PSBT input by hand: `new_p2wpkh`,
  `new_p2tr_keyspend` and `new_p2tr_scriptpath_spend`, `new_p2wsh` for
  witness script spends such as multisig, and `new_p2pkh`, which takes
  the consensus encoded funding transaction. The key path and P2WPKH
  constructors supply the expected input weight; the script spends
  still take it from the caller.
- Add `InputPairError::InvalidTransaction` for a funding transaction
  that does not decode. Bindings that match exhaustively on
  `InputPairError` need to handle the new variant.
- Wraps payjoin 1.2.0, unchanged.

## [0.24.0]

### Session Persister

- Update to payjoin-0.24.0
- Replace PersisterTrait with SessionPersister Trait [#750](https://github.com/payjoin/rust-payjoin/pull/750) [#789](https://github.com/payjoin/rust-payjoin/pull/789)
- 0.24 name audit [#803](https://github.com/payjoin/rust-payjoin/pull/803), [#810](https://github.com/payjoin/rust-payjoin/pull/810)
- Sender Session Events [#777](https://github.com/payjoin/rust-payjoin/pull/777)
- Receiver Session Events [#760](https://github.com/payjoin/rust-payjoin/pull/760)
- Replace Persister with SessionPersister for v2 Sender [#789](https://github.com/payjoin/rust-payjoin/pull/789)
- Expose fallback tx off receiver session history [#799](https://github.com/payjoin/rust-payjoin/pull/799)
- Sender session history fallback [#805](https://github.com/payjoin/rust-payjoin/pull/805)
- Remove storage error wrapper [#781](https://github.com/payjoin/rust-payjoin/pull/781)
- Move extract_fallback_tx to MaybeInputsOwned [#801](https://github.com/payjoin/rust-payjoin/pull/801)

### Misc.

- Fix setup.py BIP number typo in description [#709](https://github.com/payjoin/rust-payjoin/pull/709)
- Remove unused Python callback classes [#725](https://github.com/payjoin/rust-payjoin/pull/725)
- README fixes [#732](https://github.com/payjoin/rust-payjoin/pull/732)
- Update links to reference BIP-77 document [#733](https://github.com/payjoin/rust-payjoin/pull/733)
- Remove unused imports in python int. tests [#779](https://github.com/payjoin/rust-payjoin/pull/779)
- Propagate error on loading Receiver [#720](https://github.com/payjoin/rust-payjoin/pull/720)
- Upgrade setuptools [#704](https://github.com/payjoin/rust-payjoin/pull/704)

## [0.23.0]

- Update to payjoin-0.23.0
- Expose many error variants
  ([#58](https://github.com/LtbLightning/payjoin-ffi/pull/58))
  ([#71](https://github.com/LtbLightning/payjoin-ffi/pull/71))
- Bind payjoin-test-utils ([#82](https://github.com/LtbLightning/payjoin-ffi/pull/82))
- Depend on bitcoin-ffi @ 6b1d1315dff8696b5ffeb3e5669f308ade227749
- Rename to payjoin-ffi from payjoin_ffi to match bitcoin-ffi

## [0.22.1]

- Expose label and message params on Uri. ([#44](https://github.com/LtbLightning/payjoin-ffi/pull/44))

## [0.22.0]

- Update `payjoin` to `0.22.0`. (Serialize reply_key with Sender [#41](https://github.com/LtbLightning/payjoin-ffi/pull/41))

## [0.21.2]

- Add `pj_endpoint` method to `PjUri` types. ([#40](https://github.com/LtbLightning/payjoin-ffi/pull/40))

## [0.21.1]

- Add `to_json` and `from_json` methods to `Sender` and `Receiver` UniFFI types. ([#39](https://github.com/LtbLightning/payjoin-ffi/pull/39))

## [0.21.0]

This release updates the bindings libraries to `payjoin` version `0.21.0`.

#### APIs changed

- Major overhaul to attempt a stable BIP 77 protocol implementation.
- v1 support is now only available through the V2 backwards-compatible APIs.
- see [payjoin-0.21.0 changelog](https://github.com/payjoin/rust-payjoin/blob/master/payjoin/CHANGELOG.md#0210) for more details.
- Separate `payjoin_ffi` and `payjoin_ffi::uni` UniFFI types into two layers.

## [0.20.0]

#### APIs added

- Make backwards-compatible `v2` to `v1` sends possible.

#### APIs changed

- Removed `contribute_non_witness_input` from `v1` & `v2`.
- Allow receivers to make `payjoins` out of sweep transactions ([#259](https://github.com/payjoin/rust-payjoin/pull/259)).
- Encode &ohttp= and &exp= parameters in the &pj= URL as a fragment instead of as URI params ([#298](https://github.com/payjoin/rust-payjoin/pull/298))

## [0.18.0]

This release updates the bindings libraries to `payjoin` version `0.18.0`.

#### APIs changed

- Upgrade `receive/v2` type state machine to resume multiple `payjoins` simultaneously ([#283](https://github.com/payjoin/rust-payjoin/pull/283))
- Refactor output substitution with new fallible `try_substitute_outputs` ([#277](https://github.com/payjoin/rust-payjoin/pull/277))
- Replaced `Enroller` with `SessionInitializer`.
- Replaced `Enrolled` with `ActiveSession`.
- Replaced `fallback_target()` with `pj_url`.

#### APIs added

- Exposed `PjUriBuilder` and `PjUri`.
- Exposed `pjUrl_builder()` in `ActiveSession`.
- Exposed `check_pj_supported()` in `PjUri`.
- Exposed `fetch_ohttp_keys()` to fetch the `ohttp` keys from the specified `payjoin` directory.

## [0.13.0]

### Features & Modules

#### Send module

- ##### V1
  - `RequestBuilder` exposes `from_psbt_and_uri`, `build_with_additional_fee`, `build_recommended`, `build_non_incentivizing`, `always_disable_output_substitution`.
  - `RequestContext` exposes `extract_contextV1` & `extract_contextV2`.
  - `ContextV1` exposes `process_response`.
- ##### V2
  - `ContextV2` exposes `process_response`.

#### Receive module

- ##### V1
  - `UncheckedProposal` exposes `from_request`, `extract_tx_to_schedule_broadcast`, `check_broadcast_suitability`, `build_non_incentivizing`,
    `assume_interactive_receiver` &`always_disable_output_substitution`.
  - `MaybeInputsOwned` exposes `check_inputs_not_owned`.
  - `MaybeMixedInputScripts` exposes `check_no_mixed_input_scripts`.
  - `MaybeInputsSeen` exposes `check_no_inputs_seen_before`.
  - `OutputsUnknown` exposes `identify_receiver_outputs`.
  - `ProvisionalProposal` exposes `substitute_output_address`, `contribute_non_witness_input`, `contribute_witness_input`, `try_preserving_privacy` &
    `finalize_proposal`.
  - `PayjoinProposal` exposes `is_output_substitution_disabled`, `owned_vouts`, `psbt` & `utxos_to_be_locked`.
- ##### V2
  - `Enroller` exposes `from_directory_config`, `process_response` & `extract_request`.
  - `Enrolled` exposes `extract_request`, `process_response` & `fall_back_target`.
  - `V2UncheckedProposal` exposes `extract_tx_to_schedule_broadcast`, `check_broadcast_suitability` & `assume_interactive_receiver`.
  - `V2MaybeInputsOwned` exposes `check_inputs_not_owned`.
  - `V2MaybeMixedInputScripts` exposes `check_no_mixed_input_scripts`.
  - `V2MaybeInputsSeen` exposes `check_no_inputs_seen_before`.
  - `V2OutputsUnknown` exposes `identify_receiver_outputs`.
  - `V2ProvisionalProposal` exposes `substitute_output_address`, `contribute_non_witness_input`, `contribute_witness_input`, `try_preserving_privacy` &
    `finalize_proposal`.
  - `V2PayjoinProposal` exposes `deserialize_res`, `extract_v1_req`, `extract_v2_req`, `is_output_substitution_disabled`, `owned_vouts`, `psbt` &
    `utxos_to_be_locked`.
