## [0.27.0]

- Wraps payjoin-ffi 0.27.0; see its [changelog](https://github.com/payjoin/rust-payjoin/blob/payjoin-ffi-0.27.0/payjoin-ffi/CHANGELOG.md).

## [0.26.0]

- Wraps payjoin-ffi 0.26.0; see its [changelog](https://github.com/payjoin/rust-payjoin/blob/payjoin-ffi-0.26.0/payjoin-ffi/CHANGELOG.md).

## [0.25.1]

- Wraps payjoin-ffi 0.25.1; see its [changelog](https://github.com/payjoin/rust-payjoin/blob/payjoin-ffi-0.25.1/payjoin-ffi/CHANGELOG.md).

## [0.25.0]

- Version aligned with payjoin-ffi 0.25.0. Releases now share one tag
  and the [payjoin-ffi changelog](../CHANGELOG.md), which lists the
  `InputPair` constructors added since 0.3.0; the version jump
  itself changes no API.

## [0.3.0]

- Bindings for payjoin-1.2.0, which adds the non-blocking receive
  interface and its related methods alongside the existing
  callback-based ones
- Add FFI bindings for the non-blocking receive interface, including
  session event replay, in favor of synchronous callbacks
- Paying a BIP 78-only (v1) receiver from a v2 `SenderBuilder` now
  returns an `UnsupportedPjVersion` error instead of panicking across
  the FFI boundary
- **Breaking:** builder errors are renamed to match the payjoin crate:
  `SenderBuilderError` to `BuildSenderError` and
  `ReceiverBuilderError` to `BuildReceiverError`
- Replace the `url` crate with payjoin's native Url type, validating
  URLs as a precondition to URI validation
- Update anyio to 4.15.1

## [0.2.0]

- Bindings for payjoin-1.0.0, the first stable payjoin release
- The package now carries its own version, independent of the
  payjoin-ffi crate version: 0.2.0 succeeds 0.1.0.dev0, the only version
  previously published to PyPI. Earlier entries in this changelog used
  the crate version
- See the [payjoin-ffi changelog](../CHANGELOG.md) for the shared API
  changes since 0.20.0

## [0.20.0]

#### APIs added

- Make backwards-compatible `v2` to `v1` sends possible.

#### APIs changed

- Removed `contribute_non_witness_input` from `v1` & `v2`.
- Allow receivers to make `payjoins` out of sweep transactions ([#259](https://github.com/payjoin/rust-payjoin/pull/259)).
- Encode &ohttp= and &exp= parameters in the &pj= URL as a fragment instead of as URI params ([#298](https://github.com/payjoin/rust-payjoin/pull/298))

## [0.18.0]

This release updates the python library to `payjoin` version `0.18.0`.

### Features & Modules

#### Send module

- ##### V1
  - `RequestBuilder` exposes `from_psbt_and_uri`, `build_with_additional_fee`, `build_recommended`, `build_non_incentivizing`,
    `always_disable_output_substitution`.
  - `RequestContext` exposes `extract_contextV1` & `extract_contextV2`.
  - `ContextV1` exposes `process_response`.
- ##### V2
  - `ContextV2` exposes `process_response`.

#### Receive module

- ##### V1
  - `UncheckedProposal` exposes `from_request`, `extract_tx_to_schedule_broadcast`, `check_broadcast_suitability`, `build_non_incentivizing`,
    `assume_interactive_receiver` & `always_disable_output_substitution`.
  - `MaybeInputsOwned` exposes `check_inputs_not_owned`.
  - `MaybeMixedInputScripts` exposes `check_no_mixed_input_scripts`.
  - `MaybeInputsSeen` exposes `check_no_inputs_seen_before`.
  - `OutputsUnknown` exposes `identify_receiver_outputs`.
  - `ProvisionalProposal` exposes `try_substitute_receiver_output`, `contribute_non_witness_input`, `contribute_witness_input`, `try_preserving_privacy` &
    `finalize_proposal`.
  - `PayjoinProposal` exposes `is_output_substitution_disabled`, `owned_vouts`, `psbt` & `utxos_to_be_locked`.
- ##### V2
  - `SessionInitializer` exposes `from_directory_config`, `process_res` & `extract_request`.
  - `ActiveSession` exposes `extract_request`, `process_res`, `pj_uri_builder` & `pj_url`.
  - `V2UncheckedProposal` exposes `extract_tx_to_schedule_broadcast`, `check_broadcast_suitability` & `assume_interactive_receiver`.
  - `V2MaybeInputsOwned` exposes `check_inputs_not_owned`.
  - `V2MaybeMixedInputScripts` exposes `check_no_mixed_input_scripts`.
  - `V2MaybeInputsSeen` exposes `check_no_inputs_seen_before`.
  - `V2OutputsUnknown` exposes `identify_receiver_outputs`.
  - `V2ProvisionalProposal` exposes `try_substitute_receiver_output`, `contribute_non_witness_input`, `contribute_witness_input`, `try_preserving_privacy` &
    `finalize_proposal`.
  - `V2PayjoinProposal` exposes `process_res`, `extract_v1_req`, `extract_v2_req`, `is_output_substitution_disabled`, `owned_vouts`, `psbt` &
    `utxos_to_be_locked`.

#### io module

- Exposed `fetch_ohttp_keys()` to fetch the `ohttp` keys from the specified `payjoin` directory.
