//! Receive Payjoin
//!
//! This module contains types and methods used to implement receiving via Payjoin.
//!
//! For most use cases, we recommended enabling the `v2` feature, as it is
//! backwards compatible and provides the most convenient experience for users and implementers.
//! To use version 2, refer to `receive::v2` module documentation.
//!
//! If you specifically need to use
//! version 1, refer to the `receive::v1` module documentation after enabling the `v1` feature.

use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::str::FromStr;

use bitcoin::transaction::InputWeightPrediction;
use bitcoin::{
    psbt, AddressType, FeeRate, OutPoint, Psbt, Script, ScriptBuf, Transaction, TxIn, TxOut, Weight,
};
pub(crate) use error::InternalPayloadError;
pub use error::{
    CoinSelectionError, Error, InputContributionError, JsonReply, OutputSubstitutionError,
    PayloadError, ProtocolError,
};
use optional_parameters::Params;
use serde::{Deserialize, Serialize};

pub use crate::psbt::PsbtInputError;
use crate::psbt::{
    InputWeightError, InternalInputPair, InternalPsbtInputError, PrevTxOutError, PsbtExt,
    NON_WITNESS_INPUT_WEIGHT,
};
use crate::{ImplementationError, Version};

/// Input weight for a P2TR key-spend with default sighash (64-byte signature) and no annex.
const DEFAULT_SIGHASH_KEY_SPEND_INPUT_WEIGHT: Weight = Weight::from_wu(
    InputWeightPrediction::P2TR_KEY_DEFAULT_SIGHASH.weight().to_wu()
        + NON_WITNESS_INPUT_WEIGHT.to_wu(),
);

pub(crate) mod common;
mod error;
pub(crate) mod optional_parameters;

#[cfg(feature = "v1")]
#[cfg_attr(docsrs, doc(cfg(feature = "v1")))]
pub mod v1;

#[cfg(feature = "v2")]
#[cfg_attr(docsrs, doc(cfg(feature = "v2")))]
pub mod v2;

/// A pair of ([`TxIn`], [`psbt::Input`]) with some built-in validation.
///
/// Use with [`InputPair::new`] to contribute receiver inputs.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct InputPair {
    pub(crate) txin: TxIn,
    pub(crate) psbtin: psbt::Input,
    pub(crate) expected_weight: Weight,
}

impl InputPair {
    /// Creates a new InputPair while validating that the passed [`TxIn`] and [`psbt::Input`]
    /// refer to the same and the correct UTXO.
    pub fn new(
        txin: TxIn,
        psbtin: psbt::Input,
        expected_weight: Option<Weight>,
    ) -> Result<Self, PsbtInputError> {
        let raw = InternalInputPair { txin: &txin, psbtin: &psbtin };
        raw.validate_utxo()?;

        let expected_weight = match (raw.expected_input_weight(), expected_weight) {
            (Ok(_), Some(_)) => {
                return Err(InternalPsbtInputError::ProvidedUnnecessaryWeight.into());
            }
            (Ok(weight), None) => weight,
            (Err(InputWeightError::NotSupported), Some(expected_weight)) => expected_weight,
            (Err(e), _) => return Err(InternalPsbtInputError::from(e).into()),
        };

        let input_pair = Self { expected_weight, txin, psbtin };
        Ok(input_pair)
    }

    /// Helper function for creating legacy input pairs
    fn new_legacy_input_pair(
        non_witness_utxo: Transaction,
        outpoint: OutPoint,
        redeem_script: Option<ScriptBuf>,
    ) -> Result<Self, PsbtInputError> {
        let txin = TxIn {
            previous_output: OutPoint { txid: outpoint.txid, vout: outpoint.vout },
            ..Default::default()
        };

        let psbtin = psbt::Input {
            non_witness_utxo: Some(non_witness_utxo),
            redeem_script,
            ..psbt::Input::default()
        };

        Self::new(txin, psbtin, None)
    }

    fn get_txout_for_outpoint(
        utxo: &Transaction,
        outpoint: OutPoint,
    ) -> Result<&TxOut, PsbtInputError> {
        if let Some(txout) = utxo.output.get(usize::try_from(outpoint.vout).map_err(|_| {
            InternalPsbtInputError::PrevTxOut(PrevTxOutError::IndexOutOfBounds {
                index: outpoint.vout,
                output_count: utxo.output.len(),
            })
        })?) {
            Ok(txout)
        } else {
            Err(InternalPsbtInputError::PrevTxOut(PrevTxOutError::IndexOutOfBounds {
                index: outpoint.vout,
                output_count: utxo.output.len(),
            })
            .into())
        }
    }

    /// Constructs a new [`InputPair`] for spending a legacy P2PKH output.
    pub fn new_p2pkh(
        non_witness_utxo: Transaction,
        outpoint: OutPoint,
    ) -> Result<Self, PsbtInputError> {
        let txout = Self::get_txout_for_outpoint(&non_witness_utxo, outpoint)?;
        if !txout.script_pubkey.is_p2pkh() {
            return Err(InternalPsbtInputError::InvalidScriptPubKey(AddressType::P2pkh).into());
        }
        Self::new_legacy_input_pair(non_witness_utxo, outpoint, None)
    }

    /// Constructs a new [`InputPair`] for spending a legacy P2SH output.
    pub fn new_p2sh(
        non_witness_utxo: Transaction,
        outpoint: OutPoint,
        redeem_script: ScriptBuf,
    ) -> Result<Self, PsbtInputError> {
        let txout = Self::get_txout_for_outpoint(&non_witness_utxo, outpoint)?;
        if !txout.script_pubkey.is_p2sh() {
            return Err(InternalPsbtInputError::InvalidScriptPubKey(AddressType::P2sh).into());
        }
        Self::new_legacy_input_pair(non_witness_utxo, outpoint, Some(redeem_script))
    }

    /// Helper function for creating SegWit input pairs
    fn new_segwit_input_pair(
        txout: TxOut,
        outpoint: OutPoint,
        expected_weight: Option<Weight>,
    ) -> Result<Self, PsbtInputError> {
        let txin = TxIn {
            previous_output: OutPoint { txid: outpoint.txid, vout: outpoint.vout },
            ..Default::default()
        };

        let psbtin = psbt::Input {
            witness_utxo: Some(TxOut { value: txout.value, script_pubkey: txout.script_pubkey }),
            ..psbt::Input::default()
        };

        Self::new(txin, psbtin, expected_weight)
    }

    /// Constructs a new [`InputPair`] for spending a native SegWit P2WPKH output.
    pub fn new_p2wpkh(txout: TxOut, outpoint: OutPoint) -> Result<Self, PsbtInputError> {
        if !txout.script_pubkey.is_p2wpkh() {
            return Err(InternalPsbtInputError::InvalidScriptPubKey(AddressType::P2wpkh).into());
        }

        Self::new_segwit_input_pair(txout, outpoint, None)
    }

    /// Constructs a new [`InputPair`] for spending a native SegWit P2WSH output.
    pub fn new_p2wsh(
        txout: TxOut,
        outpoint: OutPoint,
        expected_weight: Weight,
    ) -> Result<Self, PsbtInputError> {
        if !txout.script_pubkey.is_p2wsh() {
            return Err(InternalPsbtInputError::InvalidScriptPubKey(AddressType::P2wsh).into());
        }

        Self::new_segwit_input_pair(txout, outpoint, Some(expected_weight))
    }

    /// Constructs a new [`InputPair`] for spending a native SegWit P2TR output
    /// via the key spend path using the default taproot sighash (64-byte
    /// signature) and no annex.
    pub fn new_p2tr_keyspend(txout: TxOut, outpoint: OutPoint) -> Result<Self, PsbtInputError> {
        if !txout.script_pubkey.is_p2tr() {
            return Err(InternalPsbtInputError::InvalidScriptPubKey(AddressType::P2tr).into());
        }

        Self::new_segwit_input_pair(txout, outpoint, Some(DEFAULT_SIGHASH_KEY_SPEND_INPUT_WEIGHT))
    }

    /// Constructs a new [`InputPair`] for spending a native SegWit P2TR output via the script path.
    /// Callers must provide the expected input satisfiability weight. Ensure `expected_weight`
    /// accurately reflects your script-path spend. Incorrect weight may cause fee calculation errors.
    /// Use [`new_p2tr_keyspend`](Self::new_p2tr_keyspend) for key-path spends.
    pub fn new_p2tr_scriptpath_spend(
        txout: TxOut,
        outpoint: OutPoint,
        expected_weight: Weight,
    ) -> Result<Self, PsbtInputError> {
        if !txout.script_pubkey.is_p2tr() {
            return Err(InternalPsbtInputError::InvalidScriptPubKey(AddressType::P2tr).into());
        }

        Self::new_segwit_input_pair(txout, outpoint, Some(expected_weight))
    }

    /// Returns the outpoint spent by this input pair.
    pub fn outpoint(&self) -> OutPoint { self.txin.previous_output }

    pub(crate) fn previous_txout(&self) -> TxOut {
        InternalInputPair::from(self)
            .previous_txout()
            .expect("UTXO information should have been validated in InputPair::new")
            .clone()
    }
}

impl<'a> From<&'a InputPair> for InternalInputPair<'a> {
    fn from(pair: &'a InputPair) -> Self { Self { psbtin: &pair.psbtin, txin: &pair.txin } }
}

mod sealed {
    pub trait ChecklistKind {}
    impl ChecklistKind for super::InputOwnership {}
    impl ChecklistKind for super::InputSeenBefore {}
    impl ChecklistKind for super::OutputOwnership {}
}

/// Trait that associates a checklist kind with its value type.
///
/// This trait is sealed and cannot be implemented outside of this crate.
pub trait ChecklistKind: sealed::ChecklistKind {
    type Value: Clone + PartialEq + std::fmt::Debug;
}

/// Checklist kind for checking that the original PSBT inputs are not owned by the receiver.
#[derive(Debug)]
pub struct InputOwnership;

impl ChecklistKind for InputOwnership {
    type Value = OutPoint;
}

/// Checklist kind for checking that the original PSBT inputs have not been seen before.
#[derive(Debug)]
pub struct InputSeenBefore;

impl ChecklistKind for InputSeenBefore {
    type Value = OutPoint;
}

/// Checklist kind for checking that the original PSBT outputs are owned by the receiver.
#[derive(Debug)]
pub struct OutputOwnership;

impl ChecklistKind for OutputOwnership {
    type Value = ScriptBuf;
}

/// Holds a checklist value that requires some form of boolean check.
///
/// Items are yielded in the order of the corresponding inputs or outputs of the
/// original PSBT, and must be submitted back in that same order.
#[derive(Debug)]
pub struct ChecklistItem<K: ChecklistKind> {
    value: K::Value,
    _kind: PhantomData<K>,
}

// Manual impls keep the kind marker out of the bounds; a derive would demand `K: Clone`.
impl<K: ChecklistKind> Clone for ChecklistItem<K> {
    fn clone(&self) -> Self { ChecklistItem { value: self.value.clone(), _kind: PhantomData } }
}

impl<K: ChecklistKind> ChecklistItem<K> {
    fn new(value: K::Value) -> Self { ChecklistItem { value, _kind: PhantomData } }

    pub fn value(&self) -> &K::Value { &self.value }

    /// Returns a [`MarkedChecklistItem`] that has been marked with the result of the boolean
    /// check.
    pub fn mark(self, result: bool) -> MarkedChecklistItem<K> {
        MarkedChecklistItem { item: self, result }
    }
}

/// Holds the result of a [`ChecklistItem`]. Can only be constructed with [`ChecklistItem::mark`].
#[derive(Debug)]
pub struct MarkedChecklistItem<K: ChecklistKind> {
    item: ChecklistItem<K>,
    result: bool,
}

impl<K: ChecklistKind> Clone for MarkedChecklistItem<K> {
    fn clone(&self) -> Self { MarkedChecklistItem { item: self.item.clone(), result: self.result } }
}

impl<K: ChecklistKind> MarkedChecklistItem<K> {
    pub fn result(&self) -> bool { self.result }
    pub fn value(&self) -> &K::Value { self.item.value() }
}

/// Helper function to run validation callback over a list of [`ChecklistItem`]s
pub fn mark_checklist<K, I, F>(
    checklist: I,
    check: &mut F,
) -> Result<impl Iterator<Item = MarkedChecklistItem<K>> + use<K, I, F>, ImplementationError>
where
    K: ChecklistKind,
    I: IntoIterator<Item = ChecklistItem<K>>,
    F: FnMut(&K::Value) -> Result<bool, ImplementationError>,
{
    let mut marked_checklist: Vec<MarkedChecklistItem<K>> = vec![];
    for item in checklist {
        let result = check(item.value())?;
        marked_checklist.push(item.mark(result));
    }
    Ok(marked_checklist.into_iter())
}

/// Validate that the [`MarkedChecklistItem`]s are a complete, in-order marking of `expected`,
/// the values the receiver derived from its own original PSBT.
///
/// Checking against the receiver's own PSBT rejects a checklist that was marked for a
/// different receiver, and lets an original PSBT with no inputs or no outputs validate as
/// an empty list rather than a special case.
fn validate_checklist<K: ChecklistKind>(
    marked_checklist: impl IntoIterator<Item = MarkedChecklistItem<K>>,
    expected: impl IntoIterator<Item = K::Value>,
) -> Result<Vec<MarkedChecklistItem<K>>, ImplementationError> {
    let items: Vec<MarkedChecklistItem<K>> = marked_checklist.into_iter().collect();
    let expected: Vec<K::Value> = expected.into_iter().collect();

    if items.len() != expected.len() {
        return Err(ImplementationError::from(
            "Validation error: checklist length does not match expected length",
        ));
    }
    for (index, (item, value)) in items.iter().zip(&expected).enumerate() {
        if item.value() != value {
            let msg = format!("Validation error: unexpected checklist item at index {index}");
            return Err(ImplementationError::from(msg.as_str()));
        }
    }
    Ok(items)
}

/// Validate the payload of a Payjoin request for PSBT and Params sanity
pub(crate) fn parse_payload(
    base64: &str,
    query: &str,
    supported_versions: &'static [Version],
) -> Result<(Psbt, Params), PayloadError> {
    let unchecked_psbt = Psbt::from_str(base64).map_err(InternalPayloadError::ParsePsbt)?;
    check_payload(unchecked_psbt, query, supported_versions)
}

/// Validate a parsed Original PSBT and the sender's query string
pub(crate) fn check_payload(
    unchecked_psbt: Psbt,
    query: &str,
    supported_versions: &'static [Version],
) -> Result<(Psbt, Params), PayloadError> {
    let psbt = unchecked_psbt.validate().map_err(InternalPayloadError::InconsistentPsbt)?;
    psbt.validate_input_utxos().map_err(InternalPayloadError::InvalidInputUtxo)?;
    tracing::trace!("Received original psbt: {psbt:?}");

    let params = Params::from_query_str(query, supported_versions)
        .map_err(InternalPayloadError::SenderParams)?;
    tracing::trace!("Received request with params: {params:?}");

    Ok((psbt, params))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PsbtContext {
    original_psbt: Psbt,
    payjoin_psbt: Psbt,
}

/// Whether a PSBT input carries any signature material.
fn psbt_input_is_signed(input: &bitcoin::psbt::Input) -> bool {
    input.final_script_sig.is_some()
        || input.final_script_witness.is_some()
        || !input.partial_sigs.is_empty()
        || input.tap_key_sig.is_some()
        || !input.tap_script_sigs.is_empty()
}

impl PsbtContext {
    /// Prepare the PSBT by creating a new PSBT and copying only the fields allowed by the [spec](https://github.com/bitcoin/bips/blob/master/bip-0078.mediawiki#senders-payjoin-proposal-checklist)
    fn prepare_psbt(&self, processed_psbt: Psbt) -> Psbt {
        tracing::trace!("Original PSBT from callback: {processed_psbt:#?}");

        // Create a new PSBT and copy only the allowed fields
        let mut filtered_psbt = Psbt {
            unsigned_tx: processed_psbt.unsigned_tx,
            version: processed_psbt.version,
            xpub: BTreeMap::new(),
            proprietary: BTreeMap::new(),
            unknown: BTreeMap::new(),
            inputs: vec![],
            outputs: vec![],
        };

        for input in &processed_psbt.inputs {
            filtered_psbt.inputs.push(bitcoin::psbt::Input {
                witness_utxo: input.witness_utxo.clone(),
                non_witness_utxo: input.non_witness_utxo.clone(),
                final_script_sig: input.final_script_sig.clone(),
                final_script_witness: input.final_script_witness.clone(),
                ..Default::default()
            });
        }

        for _ in &processed_psbt.outputs {
            filtered_psbt.outputs.push(bitcoin::psbt::Output::default());
        }

        tracing::trace!("Filtered PSBT: {filtered_psbt:#?}");

        filtered_psbt
    }

    /// Return the indexes of the sender inputs.
    fn sender_input_indexes(&self) -> Vec<usize> {
        // iterate proposal as mutable WITH the outpoint (previous_output) available too
        let mut original_inputs = self.original_psbt.input_pairs().peekable();
        let mut sender_input_indexes = vec![];
        for (i, input) in self.payjoin_psbt.input_pairs().enumerate() {
            if let Some(original) = original_inputs.peek() {
                tracing::trace!(
                    "match previous_output: {} == {}",
                    input.txin.previous_output,
                    original.txin.previous_output
                );
                if input.txin.previous_output == original.txin.previous_output {
                    sender_input_indexes.push(i);
                    original_inputs.next();
                }
            }
        }
        sender_input_indexes
    }

    /// Returns payjoin proposal PSBT to be signed
    ///
    /// Removes all sender signatures which are received with the original PSBT
    /// as these signatures are now invalid
    fn psbt_to_sign(&self) -> Psbt {
        let mut psbt = self.payjoin_psbt.clone();
        // Remove now-invalid sender signatures before applying the receiver signatures
        for i in self.sender_input_indexes() {
            tracing::trace!("Clearing sender input {i}");
            psbt.inputs[i].final_script_sig = None;
            psbt.inputs[i].final_script_witness = None;
            psbt.inputs[i].partial_sigs.clear();
            psbt.inputs[i].tap_key_sig = None;
            psbt.inputs[i].tap_script_sigs.clear();
        }

        psbt
    }

    /// Finalizes the signed payjoin proposal PSBT which the sender will find acceptable before
    /// they sign the transaction and broadcast it to the network.
    ///
    /// Returns a final payjoin proposal PSBT after verifying the signed PSBT matches the payjoin
    /// proposal PSBT and sanitizing it.
    fn finalize_signed_proposal(&self, signed_psbt: Psbt) -> Result<Psbt, ImplementationError> {
        let expected_ntxid = self.payjoin_psbt.unsigned_tx.compute_ntxid();
        let actual_ntxid = signed_psbt.unsigned_tx.compute_ntxid();
        if expected_ntxid != actual_ntxid {
            return Err(ImplementationError::from(
                format!("ntxid mismatch: expected {expected_ntxid}, got {actual_ntxid}").as_str(),
            ));
        }
        // The wallet may only sign the receiver's own contributed inputs; every input
        // from the sender's original PSBT must come back unsigned.
        for i in self.sender_input_indexes() {
            if let Some(input) = signed_psbt.inputs.get(i) {
                if psbt_input_is_signed(input) {
                    return Err(ImplementationError::from(
                        format!("unexpected signature on input {i} from the original PSBT")
                            .as_str(),
                    ));
                }
            }
        }
        let payjoin_proposal = self.prepare_psbt(signed_psbt);
        Ok(payjoin_proposal)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OriginalPayload {
    psbt: Psbt,
    params: Params,
    /// Present when the payload arrived in a post-quantum Message A, whose replies must be
    /// post-quantum too.
    #[cfg(feature = "v2")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pq_reply_key: Option<crate::pq::ReplySecret>,
}

impl OriginalPayload {
    pub(crate) fn new(psbt: Psbt, params: Params) -> Self {
        Self {
            psbt,
            params,
            #[cfg(feature = "v2")]
            pq_reply_key: None,
        }
    }

    // Calculates the fee rate of the original proposal PSBT.
    fn psbt_fee_rate(&self) -> Result<FeeRate, InternalPayloadError> {
        let original_psbt_fee = self.psbt.fee().map_err(|e| {
            InternalPayloadError::ParsePsbt(bitcoin::psbt::PsbtParseError::PsbtEncoding(e))
        })?;
        original_psbt_fee
            .div_by_weight_floor(self.psbt.clone().extract_tx_unchecked_fee_rate().weight())
            .ok_or(InternalPayloadError::FeeCalculationOverflow)
    }

    pub fn check_broadcast_suitability(
        &self,
        min_fee_rate: Option<FeeRate>,
        can_broadcast: impl Fn(&bitcoin::Transaction) -> Result<bool, ImplementationError>,
    ) -> Result<(), Error> {
        self.apply_broadcast_suitability(
            min_fee_rate,
            can_broadcast(&self.psbt.clone().extract_tx_unchecked_fee_rate())
                .map_err(Error::Implementation)?,
        )
    }

    pub fn apply_broadcast_suitability(
        &self,
        min_fee_rate: Option<FeeRate>,
        is_broadcast_suitable: bool,
    ) -> Result<(), Error> {
        let original_psbt_fee_rate = self.psbt_fee_rate()?;
        if let Some(min_fee_rate) = min_fee_rate {
            if original_psbt_fee_rate < min_fee_rate {
                return Err(InternalPayloadError::PsbtBelowFeeRate(
                    original_psbt_fee_rate,
                    min_fee_rate,
                )
                .into());
            }
        }
        if is_broadcast_suitable {
            Ok(())
        } else {
            Err(InternalPayloadError::OriginalPsbtNotBroadcastable.into())
        }
    }

    /// Check that the original PSBT has no receiver-owned inputs.
    ///
    /// An attacker can try to spend the receiver's own inputs. This check prevents that.
    ///
    /// `is_owned` must answer whether the receiver's wallet can sign the coin at the
    /// given outpoint, resolved from its own authoritative wallet state. It must cover
    /// every outpoint the wallet can sign, including locked and unconfirmed coins that
    /// `listunspent` omits. Resolving the outpoint to its scriptPubKey and testing key
    /// ownership covers all of these.
    pub fn check_inputs_not_owned(
        &self,
        is_owned: &mut impl FnMut(&OutPoint) -> Result<bool, ImplementationError>,
    ) -> Result<(), Error> {
        let marked_checklist = mark_checklist(self.inputs_owned_checklist(), is_owned)
            .map_err(Error::Implementation)?;
        self.apply_inputs_owned_checklist(marked_checklist)
    }

    fn input_outpoints(&self) -> impl Iterator<Item = OutPoint> + '_ {
        self.psbt.input_pairs().map(|input| input.txin.previous_output)
    }

    pub fn inputs_owned_checklist(
        &self,
    ) -> impl Iterator<Item = ChecklistItem<InputOwnership>> + use<> {
        self.input_outpoints().map(ChecklistItem::new).collect::<Vec<_>>().into_iter()
    }

    pub fn apply_inputs_owned_checklist(
        &self,
        marked_checklist: impl IntoIterator<Item = MarkedChecklistItem<InputOwnership>>,
    ) -> Result<(), Error> {
        let validated_checklist = validate_checklist(marked_checklist, self.input_outpoints())
            .map_err(Error::Implementation)?;
        match validated_checklist.into_iter().find(|item| item.result()) {
            Some(item) => Err(InternalPayloadError::InputOwned(*item.value()).into()),
            None => Ok(()),
        }
    }

    pub fn check_no_inputs_seen_before(
        &self,
        is_known: &mut impl FnMut(&OutPoint) -> Result<bool, ImplementationError>,
    ) -> Result<(), Error> {
        let marked_checklist = mark_checklist(self.inputs_seen_checklist(), is_known)
            .map_err(Error::Implementation)?;
        self.apply_inputs_seen_checklist(marked_checklist)
    }

    pub fn inputs_seen_checklist(
        &self,
    ) -> impl Iterator<Item = ChecklistItem<InputSeenBefore>> + use<> {
        self.input_outpoints().map(ChecklistItem::new).collect::<Vec<_>>().into_iter()
    }

    pub fn apply_inputs_seen_checklist(
        &self,
        marked_checklist: impl IntoIterator<Item = MarkedChecklistItem<InputSeenBefore>>,
    ) -> Result<(), Error> {
        let validated_checklist = validate_checklist(marked_checklist, self.input_outpoints())
            .map_err(Error::Implementation)?;
        match validated_checklist.into_iter().find(|item| item.result()) {
            Some(item) => {
                tracing::warn!("Request contains an input we've seen before: {}. Preventing possible probing attack.", item.value());
                Err(InternalPayloadError::InputSeen(*item.value()))?
            }
            None => Ok(()),
        }
    }

    pub fn identify_receiver_outputs(
        self,
        is_receiver_output: &mut impl FnMut(&Script) -> Result<bool, ImplementationError>,
    ) -> Result<common::WantsOutputs, Error> {
        let marked_checklist =
            mark_checklist(self.outputs_owned_checklist(), &mut |script: &ScriptBuf| {
                is_receiver_output(script.as_script())
            })
            .map_err(Error::Implementation)?;
        self.apply_outputs_owned_checklist(marked_checklist)
    }

    fn output_scripts(&self) -> impl Iterator<Item = ScriptBuf> + '_ {
        self.psbt.unsigned_tx.output.iter().map(|output| output.script_pubkey.clone())
    }

    pub fn outputs_owned_checklist(
        &self,
    ) -> impl Iterator<Item = ChecklistItem<OutputOwnership>> + use<> {
        self.output_scripts().map(ChecklistItem::new).collect::<Vec<_>>().into_iter()
    }

    pub fn apply_outputs_owned_checklist(
        self,
        marked_checklist: impl IntoIterator<Item = MarkedChecklistItem<OutputOwnership>>,
    ) -> Result<common::WantsOutputs, Error> {
        let validated_checklist = validate_checklist(marked_checklist, self.output_scripts())
            .map_err(Error::Implementation)?;
        let owned_vouts = validated_checklist
            .iter()
            .enumerate()
            .filter(|(_, item)| item.result())
            .map(|(vout, _)| vout)
            .collect::<Vec<_>>();
        if owned_vouts.is_empty() {
            return Err(InternalPayloadError::MissingPayment.into());
        }

        Ok(common::WantsOutputs::new(self, owned_vouts))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use bitcoin::absolute::{LockTime, Time};
    use bitcoin::hashes::Hash;
    use bitcoin::key::{PublicKey, WPubkeyHash};
    use bitcoin::secp256k1::{Keypair, Message, SecretKey, SECP256K1};
    use bitcoin::taproot::TapLeafHash;
    use bitcoin::transaction::InputWeightPrediction;
    use bitcoin::{
        witness, Amount, PubkeyHash, ScriptBuf, ScriptHash, Sequence, TapSighashType, Txid,
        WScriptHash, XOnlyPublicKey,
    };
    use payjoin_test_utils::{
        DUMMY20, DUMMY32, MAX_ADDITIONAL_FEE_CONTRIBUTION, PARSED_ORIGINAL_PSBT,
        PARSED_PAYJOIN_PROPOSAL, QUERY_PARAMS,
    };

    use super::*;
    use crate::psbt::InternalPsbtInputError::InvalidScriptPubKey;
    use crate::psbt::{InconsistentPsbt, PsbtInputsError, NON_WITNESS_INPUT_WEIGHT};

    pub(crate) fn original_from_test_vector() -> OriginalPayload {
        let params = Params::from_query_str(QUERY_PARAMS, &[Version::One])
            .expect("Could not parse params from query str");
        OriginalPayload::new(PARSED_ORIGINAL_PSBT.clone(), params)
    }

    pub(crate) fn original_missing_prevtxout_from_test_vector() -> OriginalPayload {
        let params = Params::from_query_str(QUERY_PARAMS, &[Version::One])
            .expect("Could not parse params from query str");
        let mut psbt: Psbt = PARSED_ORIGINAL_PSBT.clone();
        for psbtin in psbt.inputs_mut() {
            psbtin.non_witness_utxo = None;
            psbtin.witness_utxo = None;
        }
        OriginalPayload::new(psbt.clone(), params)
    }

    pub(crate) fn psbt_context_from_test_vector() -> PsbtContext {
        PsbtContext {
            payjoin_psbt: PARSED_PAYJOIN_PROPOSAL.clone(),
            original_psbt: PARSED_ORIGINAL_PSBT.clone(),
        }
    }

    #[test]
    fn checklist_item_mark_preserves_value() {
        let outpoint = OutPoint::null();
        let item = ChecklistItem::<InputOwnership>::new(outpoint);
        assert_eq!(item.value(), &outpoint);

        let marked = item.mark(true);
        assert_eq!(marked.value(), &outpoint);
        assert!(marked.result());

        let marked = ChecklistItem::<InputOwnership>::new(outpoint).mark(false);
        assert!(!marked.result());
        assert_eq!(marked.value(), &outpoint);
    }

    #[test]
    fn validate_checklist_covers_all_outcomes() {
        fn outpoint(vout: u32) -> OutPoint { OutPoint { txid: Txid::all_zeros(), vout } }
        fn item(vout: u32) -> MarkedChecklistItem<InputOwnership> {
            ChecklistItem::<InputOwnership>::new(outpoint(vout)).mark(true)
        }
        let expected = || (0..3).map(outpoint);

        let validated = validate_checklist(vec![item(0), item(1), item(2)], expected())
            .expect("complete checklist should validate");
        assert_eq!(validated.len(), 3);
        for (marked, value) in validated.iter().zip(expected()) {
            assert_eq!(marked.value(), &value);
        }

        let empty: Vec<MarkedChecklistItem<InputOwnership>> = vec![];
        let validated = validate_checklist(empty, std::iter::empty())
            .expect("empty checklist against empty expectation should validate");
        assert!(validated.is_empty());

        let err = validate_checklist(vec![item(0), item(1)], expected())
            .expect_err("short checklist should fail");
        assert!(err.to_string().contains("does not match expected length"));

        let err = validate_checklist(vec![item(0), item(1), item(2), item(3)], expected())
            .expect_err("long checklist should fail");
        assert!(err.to_string().contains("does not match expected length"));

        let err = validate_checklist(vec![item(0), item(2), item(1)], expected())
            .expect_err("out-of-order checklist should fail");
        assert!(err.to_string().contains("unexpected checklist item at index 1"));

        let err = validate_checklist(vec![item(0), item(1), item(9)], expected())
            .expect_err("checklist with a foreign value should fail");
        assert!(err.to_string().contains("unexpected checklist item at index 2"));
    }

    #[test]
    fn checklist_from_another_receiver_is_rejected() {
        let original = original_from_test_vector();
        let mut other = original.clone();
        other.psbt.unsigned_tx.input[0].previous_output.vout += 1;

        let marked = mark_checklist(other.inputs_owned_checklist(), &mut |_| Ok(false))
            .expect("marking should succeed");
        let err = original
            .apply_inputs_owned_checklist(marked)
            .expect_err("another receiver's checklist should be rejected");
        assert!(matches!(err, Error::Implementation(_)), "{err:?}");
    }

    #[test]
    fn empty_input_checklists_pass() {
        let mut original = original_from_test_vector();
        original.psbt.unsigned_tx.input.clear();
        original.psbt.inputs.clear();

        assert_eq!(original.inputs_owned_checklist().count(), 0);
        original
            .check_inputs_not_owned(&mut |_| panic!("no inputs to check"))
            .expect("no inputs means none can be owned");
        original
            .check_no_inputs_seen_before(&mut |_| panic!("no inputs to check"))
            .expect("no inputs means none can have been seen");
    }

    #[test]
    fn empty_output_checklist_is_missing_payment() {
        let mut original = original_from_test_vector();
        original.psbt.unsigned_tx.output.clear();
        original.psbt.outputs.clear();

        assert_eq!(original.outputs_owned_checklist().count(), 0);
        let err = original
            .identify_receiver_outputs(&mut |_| panic!("no outputs to check"))
            .expect_err("no outputs means no payment");
        assert!(
            matches!(err, Error::Protocol(ref e) if e.to_string() == "Missing payment."),
            "{err:?}"
        );
    }

    #[test]
    fn input_pair_with_expected_weight() {
        let p2wsh_txout = TxOut {
            value: Amount::from_sat(123),
            script_pubkey: ScriptBuf::new_p2wsh(&WScriptHash::from_byte_array(DUMMY32)),
        };
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::Seconds(Time::MIN),
            input: vec![],
            output: vec![p2wsh_txout.clone()],
        };
        let expected_satifiability_weight = Weight::from_wu(42);

        let previous_output = OutPoint { txid: tx.compute_txid(), vout: 0 };
        let input_pair = InputPair::new(
            TxIn { previous_output, sequence: Sequence::MAX, ..Default::default() },
            psbt::Input { witness_utxo: Some(p2wsh_txout), ..Default::default() },
            Some(expected_satifiability_weight),
        )
        .unwrap();

        assert_eq!(input_pair.expected_weight, expected_satifiability_weight);
    }

    #[test]
    fn input_pair_outpoint_preserves_txid_and_vout() {
        let txout = TxOut {
            value: Amount::from_sat(123),
            script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array(DUMMY20)),
        };
        let outpoint = OutPoint { txid: Txid::from_byte_array(DUMMY32), vout: 31 };
        let input_pair = InputPair::new_p2wpkh(txout, outpoint).unwrap();

        assert_eq!(input_pair.outpoint(), outpoint);
    }

    #[test]
    fn create_p2pkh_input_pair() {
        let p2sh_txout = TxOut {
            value: Amount::from_sat(123),
            script_pubkey: ScriptBuf::new_p2sh(&ScriptHash::from_byte_array(DUMMY20)),
        };

        // With vout = 1, this is the TxOut that's being validated as p2pkh
        let p2pkh_txout = TxOut {
            value: Amount::from_sat(456),
            script_pubkey: ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array(DUMMY20)),
        };
        let utxo = Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: LockTime::Seconds(Time::MIN),
            input: vec![],
            output: vec![p2sh_txout, p2pkh_txout],
        };
        let outpoint = OutPoint { txid: utxo.compute_txid(), vout: 1 };
        let p2pkh_pair = InputPair::new_p2pkh(utxo.clone(), outpoint).unwrap();
        assert_eq!(p2pkh_pair.txin.previous_output, outpoint);
        assert_eq!(p2pkh_pair.psbtin.non_witness_utxo.unwrap(), utxo);
        assert_eq!(
            p2pkh_pair.expected_weight,
            InputWeightPrediction::P2PKH_COMPRESSED_MAX.weight() + NON_WITNESS_INPUT_WEIGHT
        );

        // Failures
        let utxo_with_p2sh = Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: LockTime::Seconds(Time::MIN),
            input: vec![],
            output: vec![TxOut {
                value: Amount::from_sat(123),
                script_pubkey: ScriptBuf::new_p2sh(&ScriptHash::from_byte_array(DUMMY20)),
            }],
        };
        let outpoint = OutPoint { txid: utxo_with_p2sh.compute_txid(), vout: 0 };
        let invalid_p2pkh_pair = InputPair::new_p2pkh(utxo_with_p2sh.clone(), outpoint);
        assert_eq!(
            invalid_p2pkh_pair.err().unwrap(),
            PsbtInputError::from(InvalidScriptPubKey(AddressType::P2pkh))
        );

        let utxo_empty_outputs = Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: LockTime::Seconds(Time::MIN),
            input: vec![],
            output: vec![],
        };
        let outpoint = OutPoint { txid: utxo_empty_outputs.compute_txid(), vout: 0 };
        let invalid_p2pkh_pair = InputPair::new_p2pkh(utxo_empty_outputs.clone(), outpoint);
        assert_eq!(
            invalid_p2pkh_pair.err().unwrap(),
            PsbtInputError::from(InternalPsbtInputError::PrevTxOut(
                PrevTxOutError::IndexOutOfBounds { index: outpoint.vout, output_count: 0 }
            ))
        );
    }

    #[test]
    fn create_p2sh_input_pair() {
        // With vout = 0, this is the TxOut that's being validated as p2sh
        let p2sh_txout = TxOut {
            value: Amount::from_sat(123),
            script_pubkey: ScriptBuf::new_p2sh(&ScriptHash::from_byte_array(DUMMY20)),
        };
        let p2pkh_txout = TxOut {
            value: Amount::from_sat(456),
            script_pubkey: ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array(DUMMY20)),
        };
        let utxo = Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: LockTime::Seconds(Time::MIN),
            input: vec![],
            output: vec![p2sh_txout, p2pkh_txout],
        };
        let outpoint = OutPoint { txid: utxo.compute_txid(), vout: 0 };
        let redeem_script = ScriptBuf::new_p2sh(&ScriptHash::from_byte_array(DUMMY20));

        let p2sh_pair = InputPair::new_p2sh(utxo.clone(), outpoint, redeem_script.clone());

        assert_eq!(
            p2sh_pair.err().unwrap(),
            PsbtInputError::from(InternalPsbtInputError::from(InputWeightError::NotSupported))
        );

        // Failures
        let utxo_with_p2pkh = Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: LockTime::Seconds(Time::MIN),
            input: vec![],
            output: vec![TxOut {
                value: Amount::from_sat(123),
                script_pubkey: ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array(DUMMY20)),
            }],
        };
        let outpoint = OutPoint { txid: utxo_with_p2pkh.compute_txid(), vout: 0 };
        let redeem_script = ScriptBuf::new_p2sh(&ScriptHash::from_byte_array(DUMMY20));
        let invalid_p2sh_pair =
            InputPair::new_p2sh(utxo_with_p2pkh.clone(), outpoint, redeem_script.clone());
        assert_eq!(
            invalid_p2sh_pair.err().unwrap(),
            PsbtInputError::from(InvalidScriptPubKey(AddressType::P2sh))
        );

        let utxo_empty_outputs = Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: LockTime::Seconds(Time::MIN),
            input: vec![],
            output: vec![],
        };
        let outpoint = OutPoint { txid: utxo_empty_outputs.compute_txid(), vout: 0 };
        let invalid_p2sh_pair =
            InputPair::new_p2sh(utxo_empty_outputs.clone(), outpoint, redeem_script);
        assert_eq!(
            invalid_p2sh_pair.err().unwrap(),
            PsbtInputError::from(InternalPsbtInputError::PrevTxOut(
                PrevTxOutError::IndexOutOfBounds { index: outpoint.vout, output_count: 0 }
            ))
        );
    }

    #[test]
    fn create_p2wpkh_input_pair() {
        let outpoint = OutPoint { txid: Txid::from_byte_array(DUMMY32), vout: 31 };
        let p2wpkh_txout = TxOut {
            value: Amount::from_sat(12345),
            script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array(DUMMY20)),
        };
        let p2wpkh_pair = InputPair::new_p2wpkh(p2wpkh_txout.clone(), outpoint).unwrap();
        assert_eq!(p2wpkh_pair.txin.previous_output, outpoint);
        assert_eq!(p2wpkh_pair.psbtin.witness_utxo.unwrap(), p2wpkh_txout);
        assert_eq!(
            p2wpkh_pair.expected_weight,
            InputWeightPrediction::P2WPKH_MAX.weight() + NON_WITNESS_INPUT_WEIGHT
        );

        let p2sh_txout = TxOut {
            value: Default::default(),
            script_pubkey: ScriptBuf::new_p2sh(&ScriptHash::all_zeros()),
        };
        assert_eq!(
            InputPair::new_p2wpkh(p2sh_txout, outpoint).err().unwrap(),
            PsbtInputError::from(InvalidScriptPubKey(AddressType::P2wpkh))
        )
    }

    #[test]
    fn create_p2wsh_input_pair() {
        let outpoint = OutPoint { txid: Txid::from_byte_array(DUMMY32), vout: 31 };
        let p2wsh_txout = TxOut {
            value: Amount::from_sat(12345),
            script_pubkey: ScriptBuf::new_p2wsh(&WScriptHash::from_byte_array(DUMMY32)),
        };
        let expected_weight = Weight::from_wu(42);
        let p2wsh_pair = InputPair::new_p2wsh(p2wsh_txout.clone(), outpoint, expected_weight)
            .expect("valid params for p2wsh");

        assert_eq!(p2wsh_pair.txin.previous_output, outpoint);
        assert_eq!(p2wsh_pair.psbtin.witness_utxo.unwrap(), p2wsh_txout);
        assert_eq!(p2wsh_pair.expected_weight, expected_weight);

        let p2wsh_pair = InputPair::new(
            TxIn { previous_output: outpoint, ..Default::default() },
            psbt::Input { witness_utxo: Some(p2wsh_txout.clone()), ..Default::default() },
            None,
        );
        // P2wsh is not supported when expected weight is not provided
        assert_eq!(
            p2wsh_pair.err().unwrap(),
            PsbtInputError::from(InternalPsbtInputError::from(InputWeightError::NotSupported))
        );

        let p2sh_txout = TxOut {
            value: Default::default(),
            script_pubkey: ScriptBuf::new_p2sh(&ScriptHash::all_zeros()),
        };
        assert_eq!(
            InputPair::new_p2wsh(p2sh_txout, outpoint, expected_weight).err().unwrap(),
            PsbtInputError::from(InvalidScriptPubKey(AddressType::P2wsh))
        );

        let mut dummy_witness = witness::Witness::new();
        dummy_witness.push(DUMMY32);
        let txin = TxIn {
            previous_output: outpoint,
            witness: dummy_witness.clone(),
            ..Default::default()
        };
        let input_weight = Weight::from_non_witness_data_size(txin.base_size() as u64)
            + Weight::from_witness_data_size(dummy_witness.size() as u64);

        // Add the witness straight to the txin
        let psbtin = psbt::Input { witness_utxo: Some(p2wsh_txout.clone()), ..Default::default() };
        let p2wsh_pair = InputPair::new(txin, psbtin, None).expect("witness is provided for p2wsh");
        assert_eq!(p2wsh_pair.expected_weight, input_weight);
        // Same check but add the witness to the psbtin
        let txin = TxIn { previous_output: outpoint, ..Default::default() };
        let psbtin = psbt::Input {
            witness_utxo: Some(p2wsh_txout),
            final_script_witness: Some(dummy_witness),
            ..Default::default()
        };
        let p2wsh_pair = InputPair::new(txin.clone(), psbtin.clone(), None)
            .expect("witness is provided for p2wsh");
        assert_eq!(p2wsh_pair.expected_weight, input_weight);

        // Should error out if expected weight is provided and witness is provided
        let p2wsh_pair = InputPair::new(txin, psbtin, Some(expected_weight));
        assert_eq!(
            p2wsh_pair.err().unwrap(),
            PsbtInputError::from(InternalPsbtInputError::ProvidedUnnecessaryWeight)
        );
    }

    #[test]
    fn create_p2tr_input_pair() {
        let outpoint = OutPoint { txid: Txid::from_byte_array(DUMMY32), vout: 31 };
        let pubkey_string = "0347ff3dacd07a1f43805ec6808e801505a6e18245178609972a68afbc2777ff2b";
        let pubkey = pubkey_string.parse::<PublicKey>().expect("valid pubkey");
        let xonly_pubkey = XOnlyPublicKey::from(pubkey.inner);
        let p2tr_txout = TxOut {
            value: Amount::from_sat(12345),
            script_pubkey: ScriptBuf::new_p2tr(SECP256K1, xonly_pubkey, None),
        };

        // Expected weight for p2tr keyspend
        assert_eq!(
            DEFAULT_SIGHASH_KEY_SPEND_INPUT_WEIGHT,
            InputWeightPrediction::P2TR_KEY_DEFAULT_SIGHASH.weight() + NON_WITNESS_INPUT_WEIGHT
        );
        let expected_key_weight = DEFAULT_SIGHASH_KEY_SPEND_INPUT_WEIGHT;
        let keyspend_pair = InputPair::new_p2tr_keyspend(p2tr_txout.clone(), outpoint).unwrap();
        assert_eq!(keyspend_pair.txin.previous_output, outpoint);
        let witness_utxo = keyspend_pair.psbtin.witness_utxo.clone().unwrap();
        assert_eq!(witness_utxo, p2tr_txout);
        assert_eq!(keyspend_pair.expected_weight, expected_key_weight);

        // Manual expected weight for p2tr scriptpath
        let script_expected_weight = Weight::from_wu(2048);
        let script_pair = InputPair::new_p2tr_scriptpath_spend(
            p2tr_txout.clone(),
            outpoint,
            script_expected_weight,
        )
        .unwrap();
        assert_eq!(script_pair.expected_weight, script_expected_weight);

        // P2TR without witness requires explicit weight (cannot auto-detect spend type)
        let txin = TxIn { previous_output: outpoint, ..Default::default() };
        let psbtin = psbt::Input { witness_utxo: Some(witness_utxo.clone()), ..Default::default() };
        let p2tr_pair = InputPair::new(txin.clone(), psbtin.clone(), None);
        assert_eq!(
            p2tr_pair.err().unwrap(),
            PsbtInputError::from(InternalPsbtInputError::from(InputWeightError::NotSupported))
        );

        // If UTXO is non-P2TR
        let p2sh_txout = TxOut {
            value: Default::default(),
            script_pubkey: ScriptBuf::new_p2sh(&ScriptHash::all_zeros()),
        };
        assert_eq!(
            InputPair::new_p2tr_keyspend(p2sh_txout, outpoint).err().unwrap(),
            PsbtInputError::from(InvalidScriptPubKey(AddressType::P2tr))
        )
    }

    #[test]
    fn p2tr_expected_weight_from_witness() {
        let outpoint = OutPoint { txid: Txid::from_byte_array(DUMMY32), vout: 31 };
        let pubkey_string = "0347ff3dacd07a1f43805ec6808e801505a6e18245178609972a68afbc2777ff2b";
        let pubkey = pubkey_string.parse::<PublicKey>().expect("valid pubkey");
        let xonly_pubkey = XOnlyPublicKey::from(pubkey.inner);
        let p2tr_txout = TxOut {
            value: Amount::from_sat(12345),
            script_pubkey: ScriptBuf::new_p2tr(SECP256K1, xonly_pubkey, None),
        };
        let base_txin = TxIn { previous_output: outpoint, ..Default::default() };
        let psbtin = psbt::Input { witness_utxo: Some(p2tr_txout.clone()), ..Default::default() };

        // P2tr with witness elements
        let mut script_witness = witness::Witness::new();
        script_witness.push(vec![0x03; 64]);
        script_witness.push(vec![0x04; 5]);
        script_witness.push(vec![0x05; 33]);
        let txin = TxIn { witness: script_witness.clone(), ..base_txin.clone() };
        let script_weight = Weight::from_non_witness_data_size(txin.base_size() as u64)
            + Weight::from_witness_data_size(script_witness.size() as u64);
        let pair = InputPair::new(txin, psbtin, None).expect("taproot witness provided");
        assert_eq!(pair.expected_weight, script_weight);

        // Witness stack supplied on the PSBT input instead of txin
        let txin = TxIn { witness: witness::Witness::new(), ..base_txin.clone() };
        let psbtin = psbt::Input {
            witness_utxo: Some(p2tr_txout.clone()),
            final_script_witness: Some(script_witness.clone()),
            ..Default::default()
        };
        let pair = InputPair::new(txin.clone(), psbtin.clone(), None)
            .expect("taproot witness provided via psbt input");
        assert_eq!(pair.expected_weight, script_weight);

        // Weight should not be manually provided if we can derive it from the witness stacks
        let err = InputPair::new(txin, psbtin, Some(script_weight)).unwrap_err();
        assert_eq!(err, PsbtInputError::from(InternalPsbtInputError::ProvidedUnnecessaryWeight));
    }

    #[test]
    fn test_check_broadcast_suitability() {
        let original = original_from_test_vector();

        // Outcome 1: min_fee_rate too high → PsbtBelowFeeRate error
        let err = original
            .clone()
            .check_broadcast_suitability(Some(FeeRate::MAX), |_| Ok(true))
            .expect_err("Should fail when fee rate is below minimum");
        match err {
            Error::Protocol(ProtocolError::OriginalPayload(PayloadError(
                InternalPayloadError::PsbtBelowFeeRate(original_fee_rate, min_fee_rate),
            ))) => {
                assert_eq!(original_fee_rate, original.psbt_fee_rate().unwrap());
                assert_eq!(min_fee_rate, FeeRate::MAX);
            }
            _ => panic!("Expected PsbtBelowFeeRate error, got: {err:?}"),
        }

        // Outcome 2: can_broadcast returns false → OriginalPsbtNotBroadcastable error
        let err = original
            .clone()
            .check_broadcast_suitability(None, |_| Ok(false))
            .expect_err("Should fail when can_broadcast returns false");
        match err {
            Error::Protocol(ProtocolError::OriginalPayload(PayloadError(
                InternalPayloadError::OriginalPsbtNotBroadcastable,
            ))) => {}
            _ => panic!("Expected OriginalPsbtNotBroadcastable error, got: {err:?}"),
        }

        // Outcome 3: can_broadcast returns an implementation error → Error::Implementation
        let err = original
            .clone()
            .check_broadcast_suitability(None, |_| {
                Err(ImplementationError::from("broadcast check failed"))
            })
            .expect_err("Should fail when can_broadcast returns an implementation error");
        match err {
            Error::Implementation(error_message) => {
                assert_eq!(error_message.to_string(), "broadcast check failed".to_string())
            }
            _ => panic!("Expected Error::Implementation, got: {err:?}"),
        }

        // Outcome 4: success
        original
            .check_broadcast_suitability(None, |_| Ok(true))
            .expect("Should succeed when fee rate is acceptable and can_broadcast returns true");
    }

    #[test]
    fn test_check_inputs_not_owned() {
        let original = original_from_test_vector();
        let original_missing_prevtxout = original_missing_prevtxout_from_test_vector();

        // Outcome 1: ownership is keyed on the outpoint, which is always present, so
        // the check succeeds even when the previous txout is missing
        original_missing_prevtxout
            .check_inputs_not_owned(&mut |_| Ok(false))
            .expect("Ownership check is independent of previous-txout availability");

        // Outcome 2: is_owned returns true → InputOwned error
        let err = original
            .clone()
            .check_inputs_not_owned(&mut |_| Ok(true))
            .expect_err("Should fail when input is owned");
        match err {
            Error::Protocol(ProtocolError::OriginalPayload(PayloadError(
                InternalPayloadError::InputOwned(_),
            ))) => {}
            _ => panic!("Expected InputOwned error, got: {err:?}"),
        }

        // Outcome 3: is_owned returns an implementation error → Error::Implementation
        let err = original
            .clone()
            .check_inputs_not_owned(&mut |_| {
                Err(ImplementationError::from("ownership check failed"))
            })
            .expect_err("Should fail when is_owned returns an implementation error");
        match err {
            Error::Implementation(error_message) => {
                assert_eq!(error_message.to_string(), "ownership check failed".to_string())
            }
            _ => panic!("Expected Error::Implementation, got: {err:?}"),
        }

        // Outcome 4: is_owned returns false → success
        original
            .check_inputs_not_owned(&mut |_| Ok(false))
            .expect("Should succeed when no inputs are owned");
    }

    #[test]
    fn check_inputs_not_owned_keys_on_outpoint_not_script() {
        // An owned input must be rejected even when its witness_utxo advertises a
        // scriptPubKey the wallet does not recognize.
        let mut original = original_from_test_vector();
        let real_outpoint = original.psbt.unsigned_tx.input[0].previous_output;

        original.psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::from_hex("00140000000000000000000000000000000000000000")
                .unwrap(),
        });

        let mut queried = Vec::new();
        let err = original
            .check_inputs_not_owned(&mut |outpoint: &OutPoint| {
                queried.push(*outpoint);
                Ok(*outpoint == real_outpoint)
            })
            .expect_err("an owned input must be rejected regardless of its witness_utxo script");

        assert!(queried.contains(&real_outpoint), "guard did not query the real outpoint");
        assert!(
            matches!(
                err,
                Error::Protocol(ProtocolError::OriginalPayload(PayloadError(
                    InternalPayloadError::InputOwned(op),
                ))) if op == real_outpoint
            ),
            "expected InputOwned(real_outpoint), got: {err:?}"
        );
    }

    #[test]
    fn parse_payload_rejects_inconsistent_input_utxo() {
        // An input whose witness_utxo contradicts its non_witness_utxo must be rejected
        // at ingestion.
        let prev_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::Seconds(Time::MIN),
            input: vec![],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array(DUMMY20)),
            }],
        };

        let mut psbt = PARSED_ORIGINAL_PSBT.clone();
        psbt.unsigned_tx.input[0].previous_output =
            OutPoint { txid: prev_tx.compute_txid(), vout: 0 };
        psbt.inputs[0].non_witness_utxo = Some(prev_tx);
        // A witness_utxo whose value disagrees with the non_witness_utxo output.
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(40_000),
            script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array(DUMMY20)),
        });

        let err = parse_payload(&psbt.to_string(), QUERY_PARAMS, &[Version::One])
            .expect_err("inconsistent input UTXO must be rejected at ingestion");
        assert!(
            matches!(err.0, InternalPayloadError::InvalidInputUtxo(_)),
            "expected InvalidInputUtxo, got: {err:?}"
        );
    }

    #[test]
    fn parse_payload_rejects_output_above_max_money() {
        let mut psbt = PARSED_ORIGINAL_PSBT.clone();
        let value = Amount::MAX_MONEY + Amount::ONE_SAT;
        psbt.unsigned_tx.output[1].value = value;

        let err = parse_payload(&psbt.to_string(), QUERY_PARAMS, &[Version::One])
            .expect_err("must be rejected at ingestion");
        assert!(
            matches!(
                err.0,
                InternalPayloadError::InconsistentPsbt(
                    InconsistentPsbt::OutputValueExceedsMaxMoney { vout: 1, value: v }
                ) if v == value
            ),
            "expected OutputValueExceedsMaxMoney, got: {err:?}"
        );
    }

    #[test]
    fn parse_payload_rejects_spent_utxo_above_max_money() {
        let mut psbt = PARSED_ORIGINAL_PSBT.clone();
        let value = Amount::MAX_MONEY + Amount::ONE_SAT;
        let input = &mut psbt.inputs[0];
        input.non_witness_utxo = None;
        input.witness_utxo.as_mut().expect("test vector input carries a witness_utxo").value =
            value;

        let err = parse_payload(&psbt.to_string(), QUERY_PARAMS, &[Version::One])
            .expect_err("must be rejected at ingestion");
        assert!(
            matches!(
                &err.0,
                InternalPayloadError::InvalidInputUtxo(PsbtInputsError {
                    index: 0,
                    error: InternalPsbtInputError::ValueExceedsMaxMoney { value: v },
                }) if *v == value
            ),
            "expected ValueExceedsMaxMoney on input 0, got: {err:?}"
        );
    }

    #[test]
    fn parse_payload_accepts_values_at_max_money() {
        let mut psbt = PARSED_ORIGINAL_PSBT.clone();
        psbt.unsigned_tx.output[1].value = Amount::MAX_MONEY;
        let input = &mut psbt.inputs[0];
        input.non_witness_utxo = None;
        input.witness_utxo.as_mut().expect("test vector input carries a witness_utxo").value =
            Amount::MAX_MONEY;

        parse_payload(&psbt.to_string(), QUERY_PARAMS, &[Version::One])
            .expect("MAX_MONEY is within the consensus bound");
    }

    #[test]
    fn test_check_no_inputs_seen_before() {
        let original = original_from_test_vector();

        // Outcome 1: is_known returns true → InputSeen error
        let err = original
            .clone()
            .check_no_inputs_seen_before(&mut |_| Ok(true))
            .expect_err("Should fail when input has been seen before");
        match err {
            Error::Protocol(ProtocolError::OriginalPayload(PayloadError(
                InternalPayloadError::InputSeen(_),
            ))) => {}
            _ => panic!("Expected InputSeen error, got: {err:?}"),
        }

        // Outcome 2: is_known returns an implementation error → Error::Implementation
        let err = original
            .clone()
            .check_no_inputs_seen_before(&mut |_| {
                Err(ImplementationError::from("input seen check failed"))
            })
            .expect_err("Should fail when is_known returns an implementation error");
        match err {
            Error::Implementation(error_message) => {
                assert_eq!(error_message.to_string(), "input seen check failed".to_string())
            }
            _ => panic!("Expected Error::Implementation, got: {err:?}"),
        }

        // Outcome 3: is_known returns false → success
        original
            .check_no_inputs_seen_before(&mut |_| Ok(false))
            .expect("Should succeed when no inputs have been seen before");
    }

    #[test]
    fn test_identify_receiver_outputs() {
        let original = original_from_test_vector();

        // Simple check that it correctly identifies the owned vouts and leaves params unchanged
        let wants_outputs = original
            .clone()
            .identify_receiver_outputs(&mut |script| {
                Ok(script == &PARSED_ORIGINAL_PSBT.unsigned_tx.output[1].script_pubkey)
            })
            .expect("receiver outputs should be identified");
        assert_eq!(wants_outputs.owned_vouts, vec![1]);
        assert_eq!(wants_outputs.original.params, original.params);

        // No outputs belong to the receiver, it should error
        let wants_outputs = original
            .clone()
            .identify_receiver_outputs(&mut |_| Ok(false))
            .expect_err("should error");
        assert_eq!(wants_outputs.to_string(), "Protocol error: Missing payment.");

        // Fee contribution output belongs to the receiver, it should correctly identify owned
        // vouts and ignore the additional fee contribution param
        let params = Params {
            additional_fee_contribution: Some((MAX_ADDITIONAL_FEE_CONTRIBUTION, 1)),
            ..original.params
        };
        let original = OriginalPayload { params, ..original };
        let wants_outputs = original
            .identify_receiver_outputs(&mut |_| Ok(true))
            .expect("receiver outputs should be identified");
        assert_eq!(wants_outputs.owned_vouts, vec![0, 1]);
        assert_eq!(wants_outputs.original.params.additional_fee_contribution, None);
    }

    #[test]
    fn test_finalize_proposal() {
        // Outcome 1: wallet_process_psbt returns a psbt with mismatched ntxid → ImplementationError
        let psbt_context = psbt_context_from_test_vector();
        let err = psbt_context
            .clone()
            .finalize_signed_proposal(
                // return a totally different psbt to trigger ntxid mismatch
                PARSED_ORIGINAL_PSBT.clone(),
            )
            .expect_err("Should fail when ntxid mismatches");
        assert!(err.to_string().contains("ntxid mismatch"));

        // Outcome 2: wallet_process_psbt succeeds → Ok(Psbt)
        let _psbt = psbt_context
            .finalize_signed_proposal(PARSED_PAYJOIN_PROPOSAL.clone())
            .expect("Should succeed when wallet_process_psbt returns a valid signed psbt");
    }

    #[test]
    fn finalize_rejects_signing_a_sender_input() {
        let psbt_context = psbt_context_from_test_vector();
        let sender_i = *psbt_context
            .sender_input_indexes()
            .first()
            .expect("test vector has at least one sender input");

        // Sign a sender-side input.
        let mut signed = psbt_context.psbt_to_sign();
        signed.inputs[sender_i].final_script_witness =
            Some(bitcoin::Witness::from_slice(&[vec![0x01u8]]));
        let err = psbt_context
            .finalize_signed_proposal(signed)
            .expect_err("finalize must reject a signed sender input");
        assert!(err.to_string().contains("unexpected signature"), "unexpected error: {err}");
    }

    #[test]
    fn test_psbt_input_is_signed_paths() {
        let sk = SecretKey::from_slice(&DUMMY32).expect("DUMMY32 is a valid secret key");
        let keypair = Keypair::from_secret_key(SECP256K1, &sk);
        let msg = Message::from_digest(DUMMY32);
        let taproot_sig = bitcoin::taproot::Signature {
            signature: SECP256K1.sign_schnorr_no_aux_rand(&msg, &keypair),
            sighash_type: TapSighashType::All,
        };

        // empty input is not signed
        let input = bitcoin::psbt::Input::default();
        assert!(!psbt_input_is_signed(&input));

        // final_script_sig present
        let input = bitcoin::psbt::Input {
            final_script_sig: Some(ScriptBuf::from_hex("0014").unwrap()),
            ..Default::default()
        };
        assert!(psbt_input_is_signed(&input));

        // final_script_witness present
        let input = bitcoin::psbt::Input {
            final_script_witness: Some(witness::Witness::from_slice(&[vec![0x01u8]])),
            ..Default::default()
        };
        assert!(psbt_input_is_signed(&input));

        // partial_sigs non-empty
        let pubkey = PublicKey::new(keypair.public_key());
        let ecdsa_sig = bitcoin::ecdsa::Signature::sighash_all(SECP256K1.sign_ecdsa(&msg, &sk));
        let input = bitcoin::psbt::Input {
            partial_sigs: [(pubkey, ecdsa_sig)].into_iter().collect(),
            ..Default::default()
        };
        assert!(psbt_input_is_signed(&input));

        // tap_key_sig present
        let input = bitcoin::psbt::Input { tap_key_sig: Some(taproot_sig), ..Default::default() };
        assert!(psbt_input_is_signed(&input));

        // tap_script_sigs non-empty
        let input = bitcoin::psbt::Input {
            tap_script_sigs: [(
                (XOnlyPublicKey::from_keypair(&keypair).0, TapLeafHash::from_byte_array(DUMMY32)),
                taproot_sig,
            )]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        assert!(psbt_input_is_signed(&input));
    }

    #[test]
    fn psbt_fee_rate_rejects_overflowing_fee() {
        let mut original = original_from_test_vector();
        // A sender is free to claim any prevout value it likes. Anything above
        // u64::MAX / 1000 sats makes the sat/kwu conversion overflow, which used
        // to wrap silently in release builds and hand back a bogus fee rate.
        original
            .psbt
            .inputs
            .first_mut()
            .expect("test vector has an input")
            .witness_utxo
            .as_mut()
            .expect("test vector input has a witness utxo")
            .value = Amount::MAX;

        let err = original
            .clone()
            .psbt_fee_rate()
            .expect_err("Fee rate should not be computable from an overflowing fee");
        assert!(matches!(err, InternalPayloadError::FeeCalculationOverflow));

        // The same PSBT must be rejected at the first receiver check rather than
        // panicking or passing the min-fee-rate comparison with a wrapped value.
        let err = original
            .check_broadcast_suitability(Some(FeeRate::from_sat_per_vb_u32(1)), |_| Ok(true))
            .expect_err("Broadcast suitability should fail on an overflowing fee");
        assert!(matches!(
            err,
            Error::Protocol(ProtocolError::OriginalPayload(PayloadError(
                InternalPayloadError::FeeCalculationOverflow
            )))
        ));
    }
}
