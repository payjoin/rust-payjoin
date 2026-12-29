//! Common typestates and methods for both BIP 77 v2 and BIP 78 v1.
//! This module isn't meant to be exposed publicly, but for v1 and v2
//! APIs to expose as relevant typestates.

use std::cmp::{max, min};
use std::collections::HashSet;

use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::rand;
use bitcoin::secp256k1::rand::seq::SliceRandom;
use bitcoin::{Amount, FeeRate, Script, TxIn, TxOut, Weight};
use serde::{Deserialize, Serialize};

use super::error::{
    InputContributionError, InternalCoinSelectionError, InternalInputContributionError,
    InternalOutputSubstitutionError,
};
use super::optional_parameters::Params;
use super::{CoinSelectionError, InputPair, OutputSubstitutionError};
use crate::output_substitution::OutputSubstitution;
use crate::psbt::PsbtExt;
use crate::receive::{InternalPayloadError, OriginalPayload, PsbtContext};

/// The session invariant, fixed once the receiver identifies its outputs: the
/// sender's original PSBT and sanitized params.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OriginalContext {
    pub(super) original_psbt: Psbt,
    pub(super) params: Params,
}

impl OriginalContext {
    /// Live and replay both route through here so the param sanitization can't diverge.
    pub(super) fn new(original_psbt: Psbt, mut params: Params, owned_vouts: &[usize]) -> Self {
        if let Some((max_additional_fee_contribution, additional_fee_output_index)) =
            params.additional_fee_contribution
        {
            // Per BIP78, ignore a fee-contribution index that is out of bounds or
            // pointing at a receiver output.
            // https://github.com/bitcoin/bips/master/bip-0078.mediawiki#optional-parameters
            // Also ignore a contribution the fee output cannot pay for:
            // subtracting more than the output's value would underflow.
            let fee_output = original_psbt.unsigned_tx.output.get(additional_fee_output_index);
            let in_valid_range = match fee_output {
                Some(fee_output) if !owned_vouts.contains(&additional_fee_output_index) =>
                    fee_output.value.checked_sub(max_additional_fee_contribution).is_some(),
                _ => false,
            };
            if !in_valid_range {
                params.additional_fee_contribution = None;
            }
        }
        Self { original_psbt, params }
    }
}

/// The fee rate `fee` pays for `weight`, saturating at the maximum rate.
///
/// `Amount / Weight` multiplies the fee by 1000 unchecked, which overflows for
/// the fees a receiver's input weights and fee rates can produce.
fn proposed_fee_rate(fee: Amount, weight: Weight) -> FeeRate {
    let sat_per_kwu = u128::from(fee.to_sat()) * 1000 / u128::from(weight.to_wu().max(1));
    FeeRate::from_sat_per_kwu(u64::try_from(sat_per_kwu).unwrap_or(u64::MAX))
}

/// The RNG-mutated state under construction. Commit events persist each step's
/// delta; replay rebuilds this state from them.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkingProposal {
    pub(super) payjoin_psbt: Psbt,
    pub(super) change_vout: usize,
    pub(super) receiver_inputs: Vec<InputPair>,
}

/// Typestate which the receiver may substitute or add outputs to.
///
/// In addition to contributing new inputs to an existing PSBT, Payjoin allows the
/// receiver to substitute the original PSBT's outputs to potentially preserve privacy and batch transfers.
/// The receiver does not have to limit themselves to the address shared with the sender in the
/// original Payjoin URI, and can make substitutions of the existing outputs in the proposal.
///
/// Call [`Self::commit_outputs`] to proceed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WantsOutputs {
    pub(super) original: OriginalContext,
    pub(super) payjoin_psbt: Psbt,
    change_vout: usize,
    pub(super) owned_vouts: Vec<usize>,
}

impl WantsOutputs {
    /// Create a new [`WantsOutputs`] typestate from an [`OriginalPayload`] typestate and a list of
    /// owned outputs.
    ///
    /// The first output in the `owned_vouts` list is used as the `change_vout`.
    pub(super) fn new(payload: OriginalPayload, owned_vouts: Vec<usize>) -> Self {
        let change_vout = owned_vouts[0];
        let original = OriginalContext::new(payload.psbt.clone(), payload.params, &owned_vouts);
        Self { original, payjoin_psbt: payload.psbt, change_vout, owned_vouts }
    }

    /// The sender's original PSBT.
    #[cfg(feature = "v2")]
    pub(crate) fn original_psbt(&self) -> &Psbt { &self.original.original_psbt }

    /// Returns whether the receiver is allowed to substitute original outputs or not.
    pub fn output_substitution(&self) -> OutputSubstitution {
        self.original.params.output_substitution
    }

    /// Substitute the receiver output script with the provided script.
    ///
    /// Like [`Self::replace_receiver_outputs`], this leaves the receiver holding a single
    /// output, carrying the drain output's value. Any further receiver outputs a prior
    /// call added are dropped, and their value goes to fees.
    pub fn substitute_receiver_script(
        self,
        output_script: &Script,
    ) -> Result<Self, OutputSubstitutionError> {
        // `change_vout` indexes the payjoin PSBT's outputs, not the original's.
        let output_value = self.payjoin_psbt.unsigned_tx.output[self.change_vout].value;
        let outputs = [TxOut { value: output_value, script_pubkey: output_script.into() }];
        self.replace_receiver_outputs(outputs, output_script)
    }

    /// Replaces **all** receiver outputs with the one or more provided `replacement_outputs`, and
    /// sets up the passed `drain_script` as the receiver-owned output which might have its value
    /// adjusted based on the modifications the receiver makes in the subsequent typestates.
    ///
    /// The sender's outputs are not touched. Existing receiver outputs will be replaced with the
    /// outputs in the `replacement_outputs` argument. The number of replacement outputs should
    /// match or exceed the number of receiver outputs in the original proposal PSBT.
    ///
    /// The drain script is the receiver script which will have its value adjusted based on the
    /// modifications the receiver makes on the transaction in the subsequent typestates. For
    /// example, if the receiver adds their own input, then the drain script output will have its
    /// value increased by the same amount. Or if an output needs to have its value reduced to
    /// account for fees, the value of the output for this script will be reduced.
    pub fn replace_receiver_outputs(
        self,
        replacement_outputs: impl IntoIterator<Item = TxOut>,
        drain_script: &Script,
    ) -> Result<Self, OutputSubstitutionError> {
        self.replace_receiver_outputs_with_rng(
            replacement_outputs,
            drain_script,
            &mut rand::thread_rng(),
        )
    }

    /// [`replace_receiver_outputs`](Self::replace_receiver_outputs) with the output-shuffle
    /// `rng` injected, so tests can seed it and assert against a fixed post-substitution state.
    pub(crate) fn replace_receiver_outputs_with_rng<R: rand::Rng>(
        self,
        replacement_outputs: impl IntoIterator<Item = TxOut>,
        drain_script: &Script,
        rng: &mut R,
    ) -> Result<Self, OutputSubstitutionError> {
        let mut payjoin_psbt = self.original.original_psbt.clone();
        let mut outputs = vec![];
        let mut replacement_outputs: Vec<TxOut> = replacement_outputs.into_iter().collect();
        // Sender outputs are kept as is, so once the drain script is not a sender
        // script, only a receiver output can carry it.
        let drain_pays_sender =
            self.original.original_psbt.unsigned_tx.output.iter().enumerate().any(|(i, txo)| {
                !self.owned_vouts.contains(&i) && txo.script_pubkey == *drain_script
            });
        if drain_pays_sender {
            return Err(InternalOutputSubstitutionError::DrainScriptPaysSender.into());
        }
        // The sender's fee output is found again by value and script, so a
        // receiver output identical to it could be charged the sender's fee
        // contribution in its place. Sanitized params guarantee the index
        // points at a sender output.
        let duplicates_sender_fee_output = self
            .original
            .params
            .additional_fee_contribution
            .and_then(|(_, index)| self.original.original_psbt.unsigned_tx.output.get(index))
            .is_some_and(|fee_output| replacement_outputs.contains(fee_output));
        if duplicates_sender_fee_output {
            return Err(InternalOutputSubstitutionError::DuplicatesSenderFeeOutput.into());
        }
        // Substitute the existing receiver outputs, keeping the sender/receiver output ordering
        for (i, original_output) in
            self.original.original_psbt.unsigned_tx.output.iter().enumerate()
        {
            if self.owned_vouts.contains(&i) {
                // Receiver output: substitute in-place a provided replacement output
                if replacement_outputs.is_empty() {
                    return Err(InternalOutputSubstitutionError::NotEnoughOutputs.into());
                }
                match replacement_outputs
                    .iter()
                    .position(|txo| txo.script_pubkey == original_output.script_pubkey)
                {
                    // Select an output with the same address if one was provided
                    Some(pos) => {
                        let txo = replacement_outputs.swap_remove(pos);
                        if self.output_substitution() == OutputSubstitution::Disabled
                            && txo.value < original_output.value
                        {
                            return Err(
                                InternalOutputSubstitutionError::DecreasedValueWhenDisabled.into(),
                            );
                        }
                        outputs.push(txo);
                    }
                    // Otherwise randomly select one of the replacement outputs
                    None => {
                        if self.output_substitution() == OutputSubstitution::Disabled {
                            return Err(
                                InternalOutputSubstitutionError::ScriptPubKeyChangedWhenDisabled
                                    .into(),
                            );
                        }
                        let index = rng.gen_range(0..replacement_outputs.len());
                        let txo = replacement_outputs.swap_remove(index);
                        outputs.push(txo);
                    }
                }
            } else {
                // Sender output: leave it as is
                outputs.push(original_output.clone());
            }
        }
        // Insert all remaining outputs at random indices for privacy
        interleave_shuffle(&mut outputs, &mut replacement_outputs, rng);
        // Identify the receiver output that will be used for change and fees
        let change_vout = outputs.iter().position(|txo| txo.script_pubkey == *drain_script);
        // Update the payjoin PSBT outputs
        payjoin_psbt.outputs = vec![Default::default(); outputs.len()];
        payjoin_psbt.unsigned_tx.output = outputs;
        Ok(Self {
            original: self.original,
            payjoin_psbt,
            change_vout: change_vout.ok_or(InternalOutputSubstitutionError::InvalidDrainScript)?,
            owned_vouts: self.owned_vouts,
        })
    }

    /// Commits the outputs as final, and moves on to the next typestate.
    ///
    /// Outputs cannot be modified after this function is called.
    pub fn commit_outputs(self) -> WantsInputs {
        WantsInputs {
            original: self.original,
            proposal: WorkingProposal {
                payjoin_psbt: self.payjoin_psbt,
                change_vout: self.change_vout,
                receiver_inputs: vec![],
            },
        }
    }
}

/// Shuffles `new` vector, then interleaves its elements with those from `original`,
/// maintaining the relative order in `original` but randomly inserting elements from `new`.
///
/// The combined result replaces the contents of `original`.
fn interleave_shuffle<T: Clone, R: rand::Rng>(original: &mut Vec<T>, new: &mut [T], rng: &mut R) {
    // Shuffle the substitute_outputs
    new.shuffle(rng);
    // Create a new vector to store the combined result
    let mut combined = Vec::with_capacity(original.len() + new.len());
    // Initialize indices
    let mut original_index = 0;
    let mut new_index = 0;
    // Interleave elements
    while original_index < original.len() || new_index < new.len() {
        if original_index < original.len() && (new_index >= new.len() || rng.gen_bool(0.5)) {
            combined.push(original[original_index].clone());
            original_index += 1;
        } else {
            combined.push(new[new_index].clone());
            new_index += 1;
        }
    }
    *original = combined;
}

/// Typestate for a checked proposal which the receiver may contribute inputs to.
///
/// Call [`Self::commit_inputs`] to proceed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WantsInputs {
    pub(super) original: OriginalContext,
    pub(super) proposal: WorkingProposal,
}

impl WantsInputs {
    /// The sender's original PSBT.
    #[cfg(feature = "v2")]
    pub(crate) fn original_psbt(&self) -> &Psbt { &self.original.original_psbt }

    /// Selects and returns an input from `candidate_inputs` which will preserve the receiver's privacy by
    /// avoiding the Unnecessary Input Heuristic 2 (UIH2) outlined in [Unnecessary Input
    /// Heuristics and PayJoin Transactions by Ghesmati et al. (2022)](https://eprint.iacr.org/2022/589).
    ///
    /// Privacy preservation is only supported for 2-output transactions. If the PSBT has more than
    /// 2 outputs or if none of the candidates are suitable for avoiding UIH2, this function
    /// defaults to the first candidate in `candidate_inputs` list.
    pub fn try_preserving_privacy(
        &self,
        candidate_inputs: impl IntoIterator<Item = InputPair>,
    ) -> Result<InputPair, CoinSelectionError> {
        let candidates: Vec<_> = candidate_inputs.into_iter().collect();
        self.avoid_uih(&candidates).or_else(|_| self.select_first_candidate(&candidates))
    }

    /// Returns the candidate input which avoids the UIH2 defined in [Unnecessary Input
    /// Heuristics and PayJoin Transactions by Ghesmati et al. (2022)](https://eprint.iacr.org/2022/589).
    ///
    /// Based on the paper, we are looking for the candidate input which, when added to the
    /// transaction with 2 existing outputs, results in the minimum input amount to be greater than the minimum
    /// output amount. Note that when calculating the minimum output amount, we consider the
    /// post-contribution amounts, and expect the output which pays to the receiver to have its
    /// value increased by the amount of the candidate input.
    ///
    /// Errors if the transaction does not have exactly 2 outputs.
    pub(super) fn avoid_uih(
        &self,
        candidate_inputs: &[InputPair],
    ) -> Result<InputPair, CoinSelectionError> {
        if self.proposal.payjoin_psbt.outputs.len() != 2 {
            return Err(InternalCoinSelectionError::UnsupportedOutputLength.into());
        }

        // The receiver output grows by the candidate's value, so only the
        // other output keeps its current value after the contribution.
        let min_out_sats = self
            .proposal
            .payjoin_psbt
            .unsigned_tx
            .output
            .iter()
            .enumerate()
            .filter(|(vout, _)| *vout != self.proposal.change_vout)
            .map(|(_, output)| output.value)
            .min()
            .unwrap_or(Amount::MAX_MONEY);

        let min_in_sats = self
            .proposal
            .payjoin_psbt
            .input_pairs()
            .filter_map(|input| input.previous_txout().ok().map(|txo| txo.value))
            .min()
            .unwrap_or(Amount::MAX_MONEY);

        let prior_payment_sats =
            self.proposal.payjoin_psbt.unsigned_tx.output[self.proposal.change_vout].value;

        for input_pair in candidate_inputs {
            let candidate_sats = input_pair.previous_txout().value;
            // The receiver output value is sender-supplied, so this sum can overflow.
            let candidate_min_out = min(
                min_out_sats,
                prior_payment_sats
                    .checked_add(candidate_sats)
                    .ok_or(InternalCoinSelectionError::AmountOverflow)?,
            );
            let candidate_min_in = min(min_in_sats, candidate_sats);

            if candidate_min_in > candidate_min_out {
                // The candidate avoids UIH2 but conforms to UIH1: Optimal change heuristic.
                // It implies the smallest output is the sender's change address.
                return Ok(input_pair.clone());
            }
        }

        // No suitable privacy preserving selection found
        Err(InternalCoinSelectionError::NotFound.into())
    }

    /// Returns the first candidate input in the provided list or errors if the list is empty.
    fn select_first_candidate(
        &self,
        candidate_inputs: &[InputPair],
    ) -> Result<InputPair, CoinSelectionError> {
        candidate_inputs.first().cloned().ok_or(InternalCoinSelectionError::Empty.into())
    }

    /// Contributes the provided list of inputs to the transaction at random indices. If the total input
    /// amount exceeds the total output amount after the contribution, adds all excess amount to
    /// the receiver change output.
    pub fn contribute_inputs(
        self,
        inputs: impl IntoIterator<Item = InputPair>,
    ) -> Result<WantsInputs, InputContributionError> {
        self.contribute_inputs_with_rng(inputs, &mut rand::thread_rng())
    }

    /// [`contribute_inputs`](Self::contribute_inputs) with the insertion `rng`
    /// injected, so tests can seed it.
    pub(crate) fn contribute_inputs_with_rng<R: rand::Rng>(
        self,
        inputs: impl IntoIterator<Item = InputPair>,
        rng: &mut R,
    ) -> Result<WantsInputs, InputContributionError> {
        let mut payjoin_psbt = self.proposal.payjoin_psbt.clone();
        // The payjoin proposal must not introduce mixed input sequence numbers
        let original_sequence = self
            .original
            .original_psbt
            .unsigned_tx
            .input
            .first()
            .map(|input| input.sequence)
            .unwrap_or_default();

        // Collect existing PSBT outpoints to detect duplicate inputs.
        let mut seen_outpoints: HashSet<_> = self
            .proposal
            .payjoin_psbt
            .unsigned_tx
            .input
            .iter()
            .map(|txin| txin.previous_output)
            .collect();
        let inputs: Vec<_> = inputs.into_iter().collect();
        for input in &inputs {
            if !seen_outpoints.insert(input.txin.previous_output) {
                return Err(InternalInputContributionError::DuplicateInput(
                    input.txin.previous_output,
                )
                .into());
            }
        }

        // Insert contributions at random indices for privacy
        let receiver_input_amount =
            checked_sum(inputs.iter().map(|input_pair| input_pair.previous_txout().value))?;
        for input_pair in inputs.clone() {
            // Draw from the growing PSBT, or later contributions could only
            // land among the first inputs.
            let index = rng.gen_range(0..=payjoin_psbt.unsigned_tx.input.len());
            payjoin_psbt.inputs.insert(index, input_pair.psbtin);
            // A scriptSig or witness on the TxIn only informs the weight estimate.
            // An unsigned transaction carries neither, or the PSBT stops parsing.
            let txin = TxIn {
                previous_output: input_pair.txin.previous_output,
                sequence: original_sequence,
                ..Default::default()
            };
            payjoin_psbt.unsigned_tx.input.insert(index, txin);
        }

        // Add the receiver change amount to the receiver change output, if applicable
        let receiver_min_input_amount = self.receiver_min_input_amount()?;
        if receiver_input_amount >= receiver_min_input_amount {
            let change_amount = receiver_input_amount - receiver_min_input_amount;
            // The change output's starting value is sender-supplied, so this can overflow.
            let change_output = &mut payjoin_psbt.unsigned_tx.output[self.proposal.change_vout];
            change_output.value = change_output
                .value
                .checked_add(change_amount)
                .ok_or(InternalInputContributionError::AmountOverflow)?;
        } else {
            return Err(InternalInputContributionError::ValueTooLow.into());
        }

        let mut receiver_inputs = self.proposal.receiver_inputs;
        receiver_inputs.extend(inputs);

        Ok(WantsInputs {
            original: self.original,
            proposal: WorkingProposal {
                payjoin_psbt,
                change_vout: self.proposal.change_vout,
                receiver_inputs,
            },
        })
    }

    // Compute the minimum amount that the receiver must contribute to the transaction as input.
    //
    // Output values are sender-supplied, so either sum can overflow. Earlier
    // contributions were already credited to the change output, so they count
    // toward the minimum rather than raising it.
    fn receiver_min_input_amount(&self) -> Result<Amount, InputContributionError> {
        let output_amount =
            checked_sum(self.proposal.payjoin_psbt.unsigned_tx.output.iter().map(|o| o.value))?;
        let original_output_amount =
            checked_sum(self.original.original_psbt.unsigned_tx.output.iter().map(|o| o.value))?;
        let contributed_amount = checked_sum(
            self.proposal.receiver_inputs.iter().map(|input| input.previous_txout().value),
        )?;
        Ok(output_amount
            .checked_sub(original_output_amount)
            .and_then(|deficit| deficit.checked_sub(contributed_amount))
            .unwrap_or(Amount::ZERO))
    }

    /// Commits the inputs as final, and moves on to the next typestate.
    ///
    /// Inputs cannot be modified after this function is called.
    pub fn commit_inputs(self) -> WantsFeeRange {
        WantsFeeRange { original: self.original, proposal: self.proposal }
    }
}

fn checked_sum(
    amounts: impl IntoIterator<Item = Amount>,
) -> Result<Amount, InputContributionError> {
    amounts
        .into_iter()
        .try_fold(Amount::ZERO, |acc, amount| acc.checked_add(amount))
        .ok_or(InternalInputContributionError::AmountOverflow.into())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WantsFeeRange {
    pub(super) original: OriginalContext,
    pub(super) proposal: WorkingProposal,
}

impl WantsFeeRange {
    /// The sender's original PSBT.
    #[cfg(feature = "v2")]
    pub(crate) fn original_psbt(&self) -> &Psbt { &self.original.original_psbt }

    /// Calculate the Payjoin PSBT with the specified fee range.
    ///
    /// This function is idempotent. It can be called multiple times with the same
    /// parameters and will produce the same result, as it doesn't mutate the original PSBT.
    fn calculate_psbt_with_fee_range(
        &self,
        min_fee_rate: Option<FeeRate>,
        max_effective_fee_rate: Option<FeeRate>,
    ) -> Result<Psbt, InternalPayloadError> {
        let min_fee_rate = min_fee_rate.unwrap_or(FeeRate::BROADCAST_MIN);
        tracing::trace!("min_fee_rate: {min_fee_rate:?}");
        tracing::trace!("params.min_fee_rate: {:?}", self.original.params.min_fee_rate);
        let min_fee_rate = max(min_fee_rate, self.original.params.min_fee_rate);
        tracing::debug!("min_fee_rate: {min_fee_rate:?}");

        let max_fee_rate = max_effective_fee_rate.unwrap_or(FeeRate::BROADCAST_MIN);

        let mut payjoin_psbt = self.proposal.payjoin_psbt.clone();

        // If the sender specified a fee contribution, the receiver is allowed to decrease the
        // sender's fee output to pay for additional input fees. Any fees in excess of
        // `max_additional_fee_contribution` must be covered by the receiver.
        // The receiver supplies input weights and fee rates, so the products
        // below can overflow.
        let overflow = || InternalPayloadError::FeeCalculationOverflow;
        let input_contribution_weight = self.additional_input_weight();
        let additional_fee =
            min_fee_rate.checked_mul_by_weight(input_contribution_weight).ok_or_else(overflow)?;
        tracing::trace!("additional_fee: {additional_fee}");
        let mut receiver_additional_fee = additional_fee;
        if additional_fee >= Amount::ONE_SAT {
            tracing::trace!(
                "self.params.additional_fee_contribution: {:?}",
                self.original.params.additional_fee_contribution
            );
            if let Some((max_additional_fee_contribution, additional_fee_output_index)) =
                self.original.params.additional_fee_contribution
            {
                // Find the sender's specified output in the original psbt.
                // This step is necessary because the sender output may have shifted if new
                // receiver outputs were added to the payjoin psbt.
                let sender_fee_output =
                    &self.original.original_psbt.unsigned_tx.output[additional_fee_output_index];
                // Find the index of that output in the payjoin psbt
                let sender_fee_vout = payjoin_psbt
                    .unsigned_tx
                    .output
                    .iter()
                    .position(|txo| txo == sender_fee_output)
                    .expect("Sender output is missing from payjoin PSBT");
                // Determine the additional amount that the sender will pay in fees
                let sender_additional_fee = min(max_additional_fee_contribution, additional_fee);
                tracing::trace!("sender_additional_fee: {sender_additional_fee}");
                // Remove additional miner fee from the sender's specified output
                payjoin_psbt.unsigned_tx.output[sender_fee_vout].value -= sender_additional_fee;
                receiver_additional_fee -= sender_additional_fee;
            }
        }

        // The sender's fee contribution can only be used to pay for additional input weight, so
        // any additional outputs must be paid for by the receiver.
        let output_contribution_weight = self.additional_output_weight();
        let output_fee =
            min_fee_rate.checked_mul_by_weight(output_contribution_weight).ok_or_else(overflow)?;
        receiver_additional_fee =
            receiver_additional_fee.checked_add(output_fee).ok_or_else(overflow)?;
        tracing::trace!("receiver_additional_fee: {receiver_additional_fee}");
        // Ensure that the receiver does not pay more in fees
        // than they would by building a separate transaction at max_effective_fee_rate instead.
        let total_weight = input_contribution_weight
            .checked_add(output_contribution_weight)
            .ok_or_else(overflow)?;
        let max_fee = max_fee_rate.checked_mul_by_weight(total_weight).ok_or_else(overflow)?;
        tracing::trace!("max_fee: {max_fee}");
        if receiver_additional_fee > max_fee {
            return Err(InternalPayloadError::FeeTooHigh(
                proposed_fee_rate(receiver_additional_fee, total_weight),
                max_fee_rate,
            ));
        }
        if receiver_additional_fee >= Amount::ONE_SAT {
            // Remove additional miner fee from the receiver's specified output.
            // Reject rather than underflow when a small payment plus a high
            // sender minfeerate makes the fee exceed the change output's value.
            let change_output = &mut payjoin_psbt.unsigned_tx.output[self.proposal.change_vout];
            change_output.value =
                change_output.value.checked_sub(receiver_additional_fee).ok_or_else(|| {
                    InternalPayloadError::FeeTooHigh(
                        proposed_fee_rate(receiver_additional_fee, total_weight),
                        max_fee_rate,
                    )
                })?;
        }
        let original_fee = self
            .original
            .original_psbt
            .fee()
            .map_err(|_| InternalPayloadError::FeeCalculationOverflow)?;
        let proposal_fee = match payjoin_psbt.fee() {
            Ok(fee) => fee,
            Err(bitcoin::psbt::Error::NegativeFee) =>
                return Err(InternalPayloadError::AbsoluteFeeDecreased),
            Err(_) => return Err(InternalPayloadError::FeeCalculationOverflow),
        };
        if proposal_fee < original_fee {
            return Err(InternalPayloadError::AbsoluteFeeDecreased);
        }
        Ok(payjoin_psbt)
    }

    /// Calculate the additional input weight contributed by the receiver.
    fn additional_input_weight(&self) -> Weight {
        self.proposal.receiver_inputs.iter().map(|input_pair| input_pair.expected_weight).sum()
    }

    /// Calculate the additional output weight contributed by the receiver.
    fn additional_output_weight(&self) -> Weight {
        let payjoin_outputs_weight = self
            .proposal
            .payjoin_psbt
            .unsigned_tx
            .output
            .iter()
            .fold(Weight::ZERO, |acc, txo| acc + txo.weight());
        let original_outputs_weight = self
            .original
            .original_psbt
            .unsigned_tx
            .output
            .iter()
            .fold(Weight::ZERO, |acc, txo| acc + txo.weight());
        // If the receiver's substitution shrank the total output size, the
        // contribution is negative; treat it as zero rather than underflowing.
        let output_contribution_weight =
            payjoin_outputs_weight.checked_sub(original_outputs_weight).unwrap_or(Weight::ZERO);
        tracing::trace!("output_contribution_weight : {output_contribution_weight}");
        output_contribution_weight
    }

    /// Apply the fee range to produce the common [`PsbtContext`].
    ///
    /// Use this function to create the higher level application-specific typestate.
    pub(super) fn calculate_psbt_context_with_fee_range(
        self,
        min_fee_rate: Option<FeeRate>,
        max_effective_fee_rate: Option<FeeRate>,
    ) -> Result<PsbtContext, InternalPayloadError> {
        let payjoin_psbt =
            self.calculate_psbt_with_fee_range(min_fee_rate, max_effective_fee_rate)?;
        Ok(PsbtContext { original_psbt: self.original.original_psbt, payjoin_psbt })
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use bitcoin::absolute::{LockTime, Time};
    use bitcoin::bip32::{DerivationPath, Fingerprint, Xpriv, Xpub};
    use bitcoin::hashes::Hash;
    use bitcoin::key::rand::rngs::StdRng;
    use bitcoin::key::rand::SeedableRng;
    use bitcoin::psbt::{Input, PsbtSighashType};
    use bitcoin::secp256k1::Secp256k1;
    use bitcoin::taproot::LeafVersion;
    use bitcoin::{
        Amount, Network, OutPoint, PubkeyHash, ScriptBuf, Sequence, TapLeafHash, TapNodeHash,
        Transaction, TxIn, TxOut, Txid, Weight, Witness,
    };
    use payjoin_test_utils::{DUMMY20, RECEIVER_INPUT_CONTRIBUTION};

    use super::*;
    use crate::receive::tests::original_from_test_vector;

    #[test]
    fn empty_candidates_inputs() {
        let original = original_from_test_vector();
        let wants_inputs = WantsOutputs::new(original, vec![0]).commit_outputs();
        let empty_candidate_inputs: Vec<InputPair> = vec![];
        let result = wants_inputs.try_preserving_privacy(empty_candidate_inputs);
        assert_eq!(
            result.unwrap_err(),
            CoinSelectionError::from(InternalCoinSelectionError::Empty),
            "try_preserving_privacy should fail with empty candidate inputs"
        );
    }

    #[test]
    fn test_pjos_disabled() {
        let mut original = original_from_test_vector();
        original.params.output_substitution = OutputSubstitution::Disabled;
        let wants_outputs = WantsOutputs::new(original, vec![0]);
        let script_pubkey = &wants_outputs.original.original_psbt.unsigned_tx.output
            [wants_outputs.change_vout]
            .script_pubkey;

        let output_value = wants_outputs.original.original_psbt.unsigned_tx.output
            [wants_outputs.change_vout]
            .value;
        let outputs = vec![TxOut { value: output_value, script_pubkey: script_pubkey.clone() }];
        let unchanged_amount =
            wants_outputs.clone().replace_receiver_outputs(outputs, script_pubkey.as_script());
        assert!(
            unchanged_amount.is_ok(),
            "Not touching the receiver output amount is always allowed"
        );
        assert_ne!(wants_outputs.payjoin_psbt, unchanged_amount.unwrap().payjoin_psbt);

        let output_value = wants_outputs.original.original_psbt.unsigned_tx.output
            [wants_outputs.change_vout]
            .value
            + Amount::ONE_SAT;
        let outputs = vec![TxOut { value: output_value, script_pubkey: script_pubkey.clone() }];
        let increased_amount =
            wants_outputs.clone().replace_receiver_outputs(outputs, script_pubkey.as_script());
        assert!(
            increased_amount.is_ok(),
            "Increasing the receiver output amount is always allowed"
        );
        assert_ne!(wants_outputs.payjoin_psbt, increased_amount.unwrap().payjoin_psbt);

        let output_value = wants_outputs.original.original_psbt.unsigned_tx.output
            [wants_outputs.change_vout]
            .value
            - Amount::ONE_SAT;
        let outputs = vec![TxOut { value: output_value, script_pubkey: script_pubkey.clone() }];
        let decreased_amount =
            wants_outputs.clone().replace_receiver_outputs(outputs, script_pubkey.as_script());
        assert_eq!(
            decreased_amount.unwrap_err(),
            OutputSubstitutionError::from(
                InternalOutputSubstitutionError::DecreasedValueWhenDisabled
            ),
            "Payjoin receiver amount has been decreased and should error"
        );

        let script = Script::new();
        let replace_receiver_script_pubkey = wants_outputs.substitute_receiver_script(script);
        assert_eq!(
            replace_receiver_script_pubkey.unwrap_err(),
            OutputSubstitutionError::from(
                InternalOutputSubstitutionError::ScriptPubKeyChangedWhenDisabled
            ),
            "Payjoin receiver script pubkey has been modified and should error"
        );
    }

    fn candidate_input_from_test_vector(value: Amount) -> InputPair {
        let txout = TxOut {
            value,
            script_pubkey: ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array(DUMMY20)),
        };
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::Seconds(Time::MIN),
            input: vec![],
            output: vec![txout.clone()],
        };
        let outpoint = OutPoint { txid: tx.compute_txid(), vout: 0 };
        InputPair::new(
            TxIn { previous_output: outpoint, sequence: Sequence::MAX, ..Default::default() },
            Input { witness_utxo: Some(txout), ..Default::default() },
            None,
        )
        .unwrap()
    }

    #[test]
    fn try_preserving_privacy_falls_back_when_avoid_uih_not_found() {
        let original = original_from_test_vector();
        let wants_inputs = WantsOutputs::new(original, vec![0]).commit_outputs();
        let candidates = vec![
            candidate_input_from_test_vector(Amount::ONE_SAT),
            candidate_input_from_test_vector(Amount::from_sat(2)),
        ];

        let selected = wants_inputs.try_preserving_privacy(candidates.clone()).unwrap();

        assert_eq!(selected, candidates[0]);
    }

    #[test]
    fn avoid_uih_selects_candidate_when_min_in_greater_than_min_out() {
        let original = original_from_test_vector();
        let wants_inputs = WantsOutputs::new(original, vec![0]).commit_outputs();
        let candidate = candidate_input_from_test_vector(Amount::from_sat(3_000_000));
        let result = wants_inputs.avoid_uih(std::slice::from_ref(&candidate));
        assert_eq!(result.unwrap(), candidate);
    }

    #[test]
    fn avoid_uih_counts_the_receiver_output_after_contribution() {
        let original = original_from_test_vector();
        // Output 1 pays the receiver 2_000_000 sats and is the smaller output.
        let wants_inputs = WantsOutputs::new(original, vec![1]).commit_outputs();
        let outputs = &wants_inputs.proposal.payjoin_psbt.unsigned_tx.output;
        assert!(outputs[1].value < outputs[0].value);
        // Contributing it raises the receiver output to 4_000_001 sats, above
        // the candidate, so the smallest input stays below the smallest output.
        let candidate = candidate_input_from_test_vector(Amount::from_sat(2_000_001));
        let result = wants_inputs.avoid_uih(std::slice::from_ref(&candidate));
        assert_eq!(result, Err(InternalCoinSelectionError::NotFound.into()));
    }

    #[test]
    fn try_preserving_privacy_falls_back_when_min_in_equals_min_out() {
        let original = original_from_test_vector();
        let wants_inputs = WantsOutputs::new(original, vec![0]).commit_outputs();
        let small = candidate_input_from_test_vector(Amount::ONE_SAT);
        let boundary = candidate_input_from_test_vector(Amount::from_sat(2_000_000));
        let result = wants_inputs.try_preserving_privacy([small.clone(), boundary.clone()]);
        assert_eq!(result.unwrap(), small);
    }

    #[test]
    fn try_preserving_privacy_falls_back_when_avoid_uih_unsupported() {
        let original = original_from_test_vector();
        let mut wants_inputs = WantsOutputs::new(original, vec![0]).commit_outputs();
        wants_inputs.proposal.payjoin_psbt.unsigned_tx.output.pop();
        wants_inputs.proposal.payjoin_psbt.outputs.pop();
        let candidate = candidate_input_from_test_vector(Amount::ONE_SAT);

        let selected = wants_inputs.try_preserving_privacy([candidate.clone()]).unwrap();

        assert_eq!(selected, candidate);
    }

    #[test]
    fn test_avoid_uih_one_output() {
        let original = original_from_test_vector();
        let proposal_psbt = Psbt::from_str(RECEIVER_INPUT_CONTRIBUTION).unwrap();
        let input = InputPair::new(
            proposal_psbt.unsigned_tx.input[1].clone(),
            proposal_psbt.inputs[1].clone(),
            None,
        )
        .unwrap();
        let mut payjoin = WantsOutputs::new(original, vec![0])
            .commit_outputs()
            .contribute_inputs([input.clone()])
            .expect("Failed to contribute inputs");

        payjoin.proposal.payjoin_psbt.outputs.pop();
        let avoid_uih = payjoin.avoid_uih(std::slice::from_ref(&input));
        assert_eq!(
            avoid_uih.unwrap_err(),
            CoinSelectionError::from(InternalCoinSelectionError::UnsupportedOutputLength),
            "Payjoin below minimum allowed outputs for avoid uih and should error"
        );
    }

    #[test]
    fn test_interleave_shuffle() {
        let mut original1 = vec![1, 2, 3];
        let mut original2 = original1.clone();
        let mut original3 = original1.clone();
        let mut new1 = vec![4, 5, 6];
        let mut new2 = new1.clone();
        let mut new3 = new1.clone();
        let mut rng1 = StdRng::seed_from_u64(123);
        let mut rng2 = StdRng::seed_from_u64(234);
        let mut rng3 = StdRng::seed_from_u64(345);
        // Operate on the same data multiple times with different RNG seeds.
        interleave_shuffle(&mut original1, &mut new1, &mut rng1);
        interleave_shuffle(&mut original2, &mut new2, &mut rng2);
        interleave_shuffle(&mut original3, &mut new3, &mut rng3);
        // The result should be different for each seed
        // and the relative ordering from `original` always preserved/
        assert_eq!(original1, vec![1, 6, 2, 5, 4, 3]);
        assert_eq!(original2, vec![1, 5, 4, 2, 6, 3]);
        assert_eq!(original3, vec![4, 5, 1, 2, 6, 3]);
    }

    #[test]
    fn test_multiple_contribute_inputs() {
        let original = original_from_test_vector();
        let wants_inputs = WantsOutputs::new(original, vec![0]).commit_outputs();
        let txout = TxOut {
            value: Amount::from_sat(123),
            script_pubkey: ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array(DUMMY20)),
        };
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::Seconds(Time::MIN),
            input: vec![],
            output: vec![txout.clone()],
        };
        let ot1 = OutPoint { txid: tx.compute_txid(), vout: 0 };
        let ot2 = OutPoint { txid: tx.compute_txid(), vout: 1 };

        let input_pair_1 = InputPair::new(
            TxIn { previous_output: ot1, sequence: Sequence::MAX, ..Default::default() },
            Input { witness_utxo: Some(txout.clone()), ..Default::default() },
            None,
        )
        .unwrap();
        let input_pair_2 = InputPair::new(
            TxIn { previous_output: ot2, sequence: Sequence::MAX, ..Default::default() },
            Input { witness_utxo: Some(txout), ..Default::default() },
            None,
        )
        .unwrap();

        let wants_inputs = wants_inputs.contribute_inputs(vec![input_pair_1.clone()]).unwrap();
        assert_eq!(wants_inputs.proposal.receiver_inputs.len(), 1);
        assert_eq!(wants_inputs.proposal.receiver_inputs[0], input_pair_1);
        // Contribute the same input again (should error) and a new input.
        let duplicate_input = wants_inputs
            .clone()
            .contribute_inputs(vec![input_pair_2.clone(), input_pair_1.clone()])
            .unwrap_err();
        assert_eq!(
            duplicate_input,
            InputContributionError::from(InternalInputContributionError::DuplicateInput(ot1))
        );
        // Contribute only the new input
        let wants_inputs = wants_inputs.contribute_inputs(vec![input_pair_2.clone()]).unwrap();
        assert_eq!(wants_inputs.proposal.receiver_inputs.len(), 2);
        assert_eq!(wants_inputs.proposal.receiver_inputs[0], input_pair_1);
        assert_eq!(wants_inputs.proposal.receiver_inputs[1], input_pair_2);
    }

    fn p2wpkh_input(vout: u32, value: Amount) -> InputPair {
        let txout = TxOut {
            value,
            script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array(DUMMY20)),
        };
        let outpoint = OutPoint { txid: Txid::from_byte_array([1; 32]), vout };
        InputPair::new_p2wpkh(txout, outpoint).expect("valid p2wpkh input")
    }

    fn output_sum(psbt: &Psbt) -> Amount { psbt.unsigned_tx.output.iter().map(|o| o.value).sum() }

    #[test]
    fn contributed_inputs_can_land_after_earlier_contributions() {
        let original = original_from_test_vector();
        let last_lands_last = (0..64).any(|seed| {
            let wants_inputs = WantsOutputs::new(original.clone(), vec![1]).commit_outputs();
            let inputs: Vec<_> =
                (0..3).map(|vout| p2wpkh_input(vout, Amount::from_sat(100_000))).collect();
            let last = inputs[2].txin.previous_output;
            let contributed = wants_inputs
                .contribute_inputs_with_rng(inputs, &mut StdRng::seed_from_u64(seed))
                .expect("contribution should succeed");
            let txins = &contributed.proposal.payjoin_psbt.unsigned_tx.input;
            txins.last().map(|txin| txin.previous_output) == Some(last)
        });
        assert!(last_lands_last, "the last contribution never landed at the end");
    }

    #[test]
    fn every_contribution_is_credited_to_change() {
        let original = original_from_test_vector();
        let original_sum = output_sum(&original.psbt);
        let wants_inputs = WantsOutputs::new(original, vec![1]).commit_outputs();
        let value = Amount::from_sat(100_000);

        let one_call = wants_inputs
            .clone()
            .contribute_inputs([p2wpkh_input(0, value), p2wpkh_input(1, value)])
            .expect("contribution should succeed");
        let two_calls = wants_inputs
            .contribute_inputs([p2wpkh_input(0, value)])
            .expect("first contribution should succeed")
            .contribute_inputs([p2wpkh_input(1, value)])
            .expect("second contribution should succeed");

        for proposal in [one_call.proposal, two_calls.proposal] {
            assert_eq!(
                output_sum(&proposal.payjoin_psbt),
                original_sum + value + value,
                "every contributed sat must reach the change output, not the miner"
            );
        }
    }

    #[test]
    fn drain_script_must_not_be_a_sender_script() {
        let original = original_from_test_vector();
        let sender_output = original.psbt.unsigned_tx.output[0].clone();
        let wants_outputs = WantsOutputs::new(original, vec![1]);
        let receiver_output = wants_outputs.payjoin_psbt.unsigned_tx.output[1].clone();

        // Draining to the sender's script would credit the receiver's change to
        // the sender, even when a receiver output also carries that script.
        let err = wants_outputs
            .clone()
            .substitute_receiver_script(&sender_output.script_pubkey)
            .expect_err("a sender script cannot be the drain");
        assert_eq!(err, InternalOutputSubstitutionError::DrainScriptPaysSender.into());
        let err = wants_outputs
            .clone()
            .replace_receiver_outputs([receiver_output.clone()], &sender_output.script_pubkey)
            .expect_err("a sender output cannot be the drain");
        assert_eq!(err, InternalOutputSubstitutionError::DrainScriptPaysSender.into());

        // A drain script no output carries names no receiver output either.
        let unknown_script = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array(DUMMY20));
        let err = wants_outputs
            .replace_receiver_outputs([receiver_output], &unknown_script)
            .expect_err("the drain must be a replacement output");
        assert_eq!(err, InternalOutputSubstitutionError::InvalidDrainScript.into());
    }

    #[test]
    fn replacement_must_not_duplicate_the_sender_fee_output() {
        let original = original_from_test_vector();
        // The test vector's fee contribution points at the sender output 0.
        assert_eq!(original.params.additional_fee_contribution.map(|(_, i)| i), Some(0));
        let fee_output = original.psbt.unsigned_tx.output[0].clone();
        let wants_outputs = WantsOutputs::new(original.clone(), vec![1]);
        let receiver_output = wants_outputs.payjoin_psbt.unsigned_tx.output[1].clone();

        // The sender's fee contribution is taken from the first output equal
        // to the fee output, which could be the receiver's copy.
        let err = wants_outputs
            .clone()
            .replace_receiver_outputs(
                [receiver_output.clone(), fee_output.clone()],
                &receiver_output.script_pubkey,
            )
            .expect_err("a receiver output cannot duplicate the sender's fee output");
        assert_eq!(err, InternalOutputSubstitutionError::DuplicatesSenderFeeOutput.into());

        // The same script at another value is a distinct output.
        let other_value = TxOut { value: fee_output.value + Amount::ONE_SAT, ..fee_output.clone() };
        wants_outputs
            .replace_receiver_outputs(
                [receiver_output.clone(), other_value],
                &receiver_output.script_pubkey,
            )
            .expect("an output differing from the fee output is accepted");

        // Without a fee contribution no output is searched for, so a copy of
        // a sender output is accepted.
        let mut original = original;
        original.params.additional_fee_contribution = None;
        WantsOutputs::new(original, vec![1])
            .replace_receiver_outputs(
                [receiver_output.clone(), fee_output],
                &receiver_output.script_pubkey,
            )
            .expect("a copy of a sender output is accepted without a fee contribution");
    }

    #[test]
    fn contributed_inputs_leave_the_transaction_unsigned() {
        let original = original_from_test_vector();
        let wants_inputs = WantsOutputs::new(original, vec![1]).commit_outputs();
        let txout = TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array(DUMMY20)),
        };
        let txin = TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([1; 32]), vout: 0 },
            script_sig: ScriptBuf::from_bytes(vec![0x51]),
            witness: Witness::from_slice(&[vec![0x30; 72], vec![0x02; 33]]),
            ..Default::default()
        };
        let input = InputPair::new(
            txin,
            bitcoin::psbt::Input { witness_utxo: Some(txout), ..Default::default() },
            None,
        )
        .expect("the witness gives the input's weight");

        let psbt = wants_inputs
            .contribute_inputs([input])
            .expect("contribution should succeed")
            .proposal
            .payjoin_psbt;
        for txin in &psbt.unsigned_tx.input {
            assert!(txin.script_sig.is_empty() && txin.witness.is_empty(), "{txin:?} is signed");
        }
        assert_eq!(Psbt::from_str(&psbt.to_string()).expect("the proposal parses"), psbt);
    }

    #[test]
    fn receiver_rejects_proposal_with_outputs_exceeding_inputs() {
        let original = original_from_test_vector();
        let original_output = original.psbt.unsigned_tx.output[1].clone();
        let wants_outputs = WantsOutputs::new(original, vec![1]);
        let replacement_output = TxOut {
            value: original_output.value + Amount::ONE_SAT,
            script_pubkey: original_output.script_pubkey.clone(),
        };

        let wants_fee_range = wants_outputs
            .replace_receiver_outputs(
                [replacement_output],
                original_output.script_pubkey.as_script(),
            )
            .expect("Output replacement should succeed")
            .commit_outputs()
            .commit_inputs();

        let result = wants_fee_range.calculate_psbt_with_fee_range(None, None);
        assert!(
            matches!(result, Err(InternalPayloadError::AbsoluteFeeDecreased)),
            "A proposal that increases output value without receiver inputs must be rejected"
        );
    }

    #[test]
    fn receiver_accepts_output_increase_covered_by_receiver_input() {
        let original = original_from_test_vector();
        let original_fee = original.psbt.fee().expect("Original PSBT should have a valid fee");
        let original_output = original.psbt.unsigned_tx.output[1].clone();
        let increase = original_fee + Amount::ONE_SAT;

        let wants_outputs = WantsOutputs::new(original, vec![1]);
        let replacement_output = TxOut {
            value: original_output.value + increase,
            script_pubkey: original_output.script_pubkey.clone(),
        };
        let wants_inputs = wants_outputs
            .replace_receiver_outputs(
                [replacement_output],
                original_output.script_pubkey.as_script(),
            )
            .expect("Output replacement should succeed")
            .commit_outputs()
            .contribute_inputs([candidate_input_from_test_vector(increase)])
            .expect("An input covering the output increase should be accepted")
            .commit_inputs();

        let result = wants_inputs.calculate_psbt_with_fee_range(None, None);
        assert!(result.is_ok(), "An input covering the output increase must be accepted");
    }

    #[test]
    fn sender_specifies_excessive_fee_rate() {
        let original = original_from_test_vector();
        let mut original_params = original.params.clone();
        assert_eq!(original.psbt_fee_rate().unwrap().to_sat_per_vb_floor(), 2);
        // Specify excessive fee rate in sender params
        original_params.min_fee_rate = FeeRate::from_sat_per_vb_u32(1000);
        let updated_original = OriginalPayload { params: original_params, ..original };

        let proposal_psbt = Psbt::from_str(RECEIVER_INPUT_CONTRIBUTION).unwrap();
        let input = InputPair::new(
            proposal_psbt.unsigned_tx.input[1].clone(),
            proposal_psbt.inputs[1].clone(),
            None,
        )
        .unwrap();
        let mut payjoin = WantsOutputs::new(updated_original, vec![0])
            .commit_outputs()
            .contribute_inputs(vec![input])
            .expect("Failed to contribute inputs")
            .commit_inputs();
        let additional_output = TxOut {
            value: Amount::ZERO,
            script_pubkey: payjoin.original.original_psbt.unsigned_tx.output[0]
                .script_pubkey
                .clone(),
        };
        payjoin.proposal.payjoin_psbt.unsigned_tx.output.push(additional_output);
        let psbt =
            payjoin.calculate_psbt_with_fee_range(None, Some(FeeRate::from_sat_per_vb_u32(1000)));
        assert!(psbt.is_ok(), "Payjoin should be a valid PSBT");
        let psbt =
            payjoin.calculate_psbt_with_fee_range(None, Some(FeeRate::from_sat_per_vb_u32(995)));
        match psbt {
            Err(InternalPayloadError::FeeTooHigh(proposed, max)) => {
                // The owned vout (0) is also the sender's `additionalfeeoutputindex`,
                // so `additional_fee_contribution` is dropped and the receiver pays
                // the full additional fee.
                assert_eq!(FeeRate::from_str("250000").unwrap(), proposed);
                assert_eq!(FeeRate::from_sat_per_vb_u32(995), max);
            }
            _ => panic!(
                "Payjoin exceeds receiver fee preference and should error or unexpected error type"
            ),
        }
    }

    #[test]
    fn additional_input_weight_matches_known_weight() {
        // All expected input weights pulled from:
        // https://bitcoin.stackexchange.com/questions/84004/how-do-virtual-size-stripped-size-and-raw-size-compare-between-legacy-address-f#84006
        // Input weight for a single P2PKH (legacy) receiver input
        let p2pkh_proposal = WantsFeeRange {
            original: OriginalContext { original_psbt: Psbt::from_str("cHNidP8BAHECAAAAAb2qhegy47hqffxh/UH5Qjd/G3sBH6cW2QSXZ86nbY3nAAAAAAD9////AhXKBSoBAAAAFgAU4TiLFD14YbpddFVrZa3+Zmz96yQQJwAAAAAAABYAFB4zA2o+5MsNRT/j+0twLi5VbwO9AAAAAAABAIcCAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/////wMBSgD/////AgDyBSoBAAAAGXapFGUxpU6cGldVpjUm9rV2B+jTlphDiKwAAAAAAAAAACZqJKohqe3i9hw/cdHe/T+pmd+jaVN1XGkGiXmZYrSL69g2l06M+QAAAAABB2pHMEQCIGsOxO/bBv20bd68sBnEU3cxHR8OxEcUroL3ENhhjtN3AiB+9yWuBGKXu41hcfO4KP7IyLLEYc6j8hGowmAlCPCMPAEhA6WNSN4CqJ9F+42YKPlIFN0wJw7qawWbdelGRMkAbBRnACICAsdIAjsfMLKgfL2J9rfIa8yKdO1BOpSGRIFbFMBdTsc9GE4roNNUAACAAQAAgAAAAIABAAAAAAAAAAAA").unwrap(), params: Params::default() },
            proposal: WorkingProposal {
                payjoin_psbt: Psbt::from_str("cHNidP8BAJoCAAAAAtTRxwAtk38fRMP3ffdKkIi5r+Ss9AjaO8qEv+eQ/ho3AAAAAAD9////vaqF6DLjuGp9/GH9QflCN38bewEfpxbZBJdnzqdtjecAAAAAAP3///8CgckFKgEAAAAWABThOIsUPXhhul10VWtlrf5mbP3rJBAZBioBAAAAFgAUiDIby0wSbj1kv3MlvwoEKw3vNZUAAAAAAAEAhwIAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD/////AwFoAP////8CAPIFKgEAAAAZdqkUPXhu3I6D9R0wUpvTvvUm+VGNcNuIrAAAAAAAAAAAJmokqiGp7eL2HD9x0d79P6mZ36NpU3VcaQaJeZlitIvr2DaXToz5AAAAAAEBIgDyBSoBAAAAGXapFD14btyOg/UdMFKb0771JvlRjXDbiKwBB2pHMEQCIGzKy8QfhHoAY0+LZCpQ7ZOjyyXqaSBnr89hH3Eg/xsGAiB3n8hPRuXCX/iWtURfXoJNUFu3sLeQVFf1dDFCZPN0dAEhA8rTfrwcq6dEBSNOrUfNb8+dm7q77vCtfdOmWx0HfajRAAEAhwIAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD/////AwFKAP////8CAPIFKgEAAAAZdqkUZTGlTpwaV1WmNSb2tXYH6NOWmEOIrAAAAAAAAAAAJmokqiGp7eL2HD9x0d79P6mZ36NpU3VcaQaJeZlitIvr2DaXToz5AAAAAAAAAA==").unwrap(),
                change_vout: 0,
                receiver_inputs: vec![
                InputPair::new(
                    TxIn{
                        previous_output: OutPoint::from_str("371afe90e7bf84ca3bda08f4ace4afb988904af77df7c3441f7f932d00c7d1d4:0").unwrap(),
                        ..Default::default()
                    }, Input {
                        witness_utxo: Some(TxOut {
                            value: Amount::from_sat(5_000_000_000),
                            script_pubkey: ScriptBuf::from_hex("76a9143d786edc8e83f51d30529bd3bef526f9518d70db88ac").unwrap(),
                        }),
                        ..Default::default()
                    }, None)
                .unwrap()],
            },
        };
        assert_eq!(p2pkh_proposal.additional_input_weight(), Weight::from_wu(592));

        // Input weight for a single nested P2WPKH (nested segwit) receiver input
        let nested_p2wpkh_proposal = WantsFeeRange {
            original: OriginalContext { original_psbt: Psbt::from_str("cHNidP8BAHECAAAAAeOsT9cRWRz3te+bgmtweG1vDLkdSH4057NuoodDNPFWAAAAAAD9////AhAnAAAAAAAAFgAUtp3bPFM/YWThyxD5Cc9OR4mb8tdMygUqAQAAABYAFODlplDoE6EGlZvmqoUngBgsu8qCAAAAAAABAIUCAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/////wMBZwD/////AgDyBSoBAAAAF6kU2JnIn4Mmcb5kuF3EYeFei8IB43qHAAAAAAAAAAAmaiSqIant4vYcP3HR3v0/qZnfo2lTdVxpBol5mWK0i+vYNpdOjPkAAAAAAQEgAPIFKgEAAAAXqRTYmcifgyZxvmS4XcRh4V6LwgHjeocBBxcWABSPGoPK1yl60X4Z9OfA7IQPUWCgVwEIawJHMEQCICZG3s2cbulPnLTvK4TwlKhsC+cem8tD2GjZZ3eMJD7FAiADh/xwv0ib8ksOrj1M27DYLiw7WFptxkMkE2YgiNMRVgEhAlDMm5DA8kU+QGiPxEWUyV1S8+XGzUOepUOck257ZOhkAAAiAgP+oMbeca66mt+UtXgHm6v/RIFEpxrwG7IvPDim5KWHpBgfVHrXVAAAgAEAAIAAAACAAQAAAAAAAAAA").unwrap(), params: Params::default() },
            proposal: WorkingProposal {
                payjoin_psbt: Psbt::from_str("cHNidP8BAJoCAAAAAuXYOTUaVRiB8cPPhEXzcJ72/SgZOPEpPx5pkG0fNeGCAAAAAAD9////46xP1xFZHPe175uCa3B4bW8MuR1IfjTns26ih0M08VYAAAAAAP3///8CEBkGKgEAAAAWABQHuuu4H4fbQWV51IunoJLUtmMTfEzKBSoBAAAAFgAU4OWmUOgToQaVm+aqhSeAGCy7yoIAAAAAAAEBIADyBSoBAAAAF6kUQ4BssmVBS3r0s95c6dl1DQCHCR+HAQQWABQbDc333XiiOeEXroP523OoYNb1aAABAIUCAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/////wMBZwD/////AgDyBSoBAAAAF6kU2JnIn4Mmcb5kuF3EYeFei8IB43qHAAAAAAAAAAAmaiSqIant4vYcP3HR3v0/qZnfo2lTdVxpBol5mWK0i+vYNpdOjPkAAAAAAQEgAPIFKgEAAAAXqRTYmcifgyZxvmS4XcRh4V6LwgHjeocBBxcWABSPGoPK1yl60X4Z9OfA7IQPUWCgVwEIawJHMEQCICZG3s2cbulPnLTvK4TwlKhsC+cem8tD2GjZZ3eMJD7FAiADh/xwv0ib8ksOrj1M27DYLiw7WFptxkMkE2YgiNMRVgEhAlDMm5DA8kU+QGiPxEWUyV1S8+XGzUOepUOck257ZOhkAAAA").unwrap(),
                change_vout: 0,
                receiver_inputs: vec![
                InputPair::new(
                    TxIn {
                        previous_output: OutPoint::from_str("82e1351f6d90691e3f29f1381928fdf69e70f34584cfc3f18118551a3539d8e5:0").unwrap(),
                        ..Default::default()
                    },
                    Input {
                        witness_utxo: Some(TxOut {
                            value: Amount::from_sat(5_000_000_000),
                            script_pubkey: ScriptBuf::from_hex("a91443806cb265414b7af4b3de5ce9d9750d0087091f87").unwrap(),
                        }),
                        redeem_script: Some(ScriptBuf::from_hex("00141b0dcdf7dd78a239e117ae83f9db73a860d6f568").unwrap()),
                        ..Default::default()
                    }, None)
                .unwrap()],
            },
        };
        assert_eq!(nested_p2wpkh_proposal.additional_input_weight(), Weight::from_wu(364));

        // Input weight for a single P2WPKH (native segwit) receiver input
        let p2wpkh_proposal = WantsFeeRange {
            original: OriginalContext { original_psbt: Psbt::from_str("cHNidP8BAHECAAAAASom13OiXZIr3bKk+LtUndZJYqdHQQU8dMs1FZ93IctIAAAAAAD9////AmPKBSoBAAAAFgAU6H98YM9NE1laARQ/t9/90nFraf4QJwAAAAAAABYAFBPJFmYuJBsrIaBBp9ur98pMSKxhAAAAAAABAIQCAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/////wMBWwD/////AgDyBSoBAAAAFgAUjTJXmC73n+URSNdfgbS6Oa6JyQYAAAAAAAAAACZqJKohqe3i9hw/cdHe/T+pmd+jaVN1XGkGiXmZYrSL69g2l06M+QAAAAABAR8A8gUqAQAAABYAFI0yV5gu95/lEUjXX4G0ujmuickGAQhrAkcwRAIgUqbHS0difIGTRwN56z2/EiqLQFWerfJspyjuwsGSCXcCIA3IRTu8FVgniU5E4gecAMeegVnlTbTVfFyusWhQ2kVVASEDChVRm26KidHNWLdCLBTq5jspGJr+AJyyMqmUkvPkwFsAIgIDeBqmRB3ESjFWIp+wUXn/adGZU3kqWGjdkcnKpk8bAyUY94v8N1QAAIABAACAAAAAgAEAAAAAAAAAAAA=").unwrap(), params: Params::default() },
            proposal: WorkingProposal {
                payjoin_psbt: Psbt::from_str("cHNidP8BAJoCAAAAAiom13OiXZIr3bKk+LtUndZJYqdHQQU8dMs1FZ93IctIAAAAAAD9////NG21aH8Vat3thaVmPvWDV/lvRmymFHeePcfUjlyngHIAAAAAAP3///8CH8oFKgEAAAAWABTof3xgz00TWVoBFD+33/3ScWtp/hAZBioBAAAAFgAU1mbnqky3bMxfmm0OgFaQCAs5fsoAAAAAAAEAhAIAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD/////AwFbAP////8CAPIFKgEAAAAWABSNMleYLvef5RFI11+BtLo5ronJBgAAAAAAAAAAJmokqiGp7eL2HD9x0d79P6mZ36NpU3VcaQaJeZlitIvr2DaXToz5AAAAAAEBHwDyBSoBAAAAFgAUjTJXmC73n+URSNdfgbS6Oa6JyQYAAQCEAgAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP////8DAWcA/////wIA8gUqAQAAABYAFJFtkfHTt3y1EDMaN6CFjjNWtpCRAAAAAAAAAAAmaiSqIant4vYcP3HR3v0/qZnfo2lTdVxpBol5mWK0i+vYNpdOjPkAAAAAAQEfAPIFKgEAAAAWABSRbZHx07d8tRAzGjeghY4zVraQkQEIawJHMEQCIDTC49IB9AnItqd8zy5RDc05f2ApBAfJ5x4zYfj3bsD2AiAQvvSt5ipScHcUwdlYB9vFnEi68hmh55M5a5e+oWvxMAEhAqErVSVulFb97/r5KQryOS1Xgghff8R7AOuEnvnmslQ5AAAA").unwrap(),
                change_vout: 0,
                receiver_inputs: vec![
                InputPair::new(
                    TxIn {
                        previous_output: OutPoint::from_str("7280a75c8ed4c73d9e7714a66c466ff95783f53e66a585eddd6a157f68b56d34:0").unwrap(),
                        ..Default::default()
                    }, Input {
                        witness_utxo: Some(TxOut {
                            value: Amount::from_sat(5_000_000_000),
                            script_pubkey: ScriptBuf::from_hex("0014916d91f1d3b77cb510331a37a0858e3356b69091").unwrap(),
                        }),
                        ..Default::default()
                    }, None)
                .unwrap()],
            },
        };
        assert_eq!(p2wpkh_proposal.additional_input_weight(), Weight::from_wu(272));

        // Input weight for a single P2TR (taproot) receiver input
        // P2TR without witness requires explicit weight since spend type is unknown.
        let p2tr_proposal = WantsFeeRange {
            original: OriginalContext { original_psbt: Psbt::from_str("cHNidP8BAHECAAAAAU/CHxd1oi9Lq1xOD2GnHe0hsQdGJ2mkpYkmeasTj+w1AAAAAAD9////Am3KBSoBAAAAFgAUqJL/PDPnHeihhNhukTz8QEdZbZAQJwAAAAAAABYAFInyO0NQF7YR22Sm0YTPGm6yf19YAAAAAAABASsA8gUqAQAAACJRIGOPekNKFs9ASLj3FdlCLiou/jdPUegJGzlA111A80MAAQhCAUC3zX8eSeL8+bAo6xO0cpon83UsJdttiuwfMn/pBwub82rzMsoS6HZNXzg7hfcB3p1uj8JmqsBkZwm8k6fnU2peACICA+u+FjwmhEgWdjhEQbO49D0NG8iCYUoqhlfsj0LN7hiRGOcVI65UAACAAQAAgAAAAIABAAAAAAAAAAAA").unwrap(), params: Params::default() },
            proposal: WorkingProposal {
                payjoin_psbt: Psbt::from_str("cHNidP8BAJoCAAAAAk/CHxd1oi9Lq1xOD2GnHe0hsQdGJ2mkpYkmeasTj+w1AAAAAAD9////Fz+ELsYp/55j6+Jl2unG9sGvpHTiSyzSORBvtu1GEB4AAAAAAP3///8CM8oFKgEAAAAWABSokv88M+cd6KGE2G6RPPxAR1ltkBAZBioBAAAAFgAU68J5imRcKy3g5JCT3bEoP9IXEn0AAAAAAAEBKwDyBSoBAAAAIlEgY496Q0oWz0BIuPcV2UIuKi7+N09R6AkbOUDXXUDzQwAAAQErAPIFKgEAAAAiUSCfbbX+FHJbzC71eEFLsMjDouMJbu8ogeR0eNoNxMM9CwEIQwFBeyOLUebV/YwpaLTpLIaTXaSiPS7Dn6o39X4nlUzQLfb6YyvCAsLA5GTxo+Zb0NUINZ8DaRyUWknOpU/Jzuwn2gEAAAA=").unwrap(),
                change_vout: 0,
                receiver_inputs: vec![
                InputPair::new(
                    TxIn {
                        previous_output: OutPoint::from_str("1e1046edb66f1039d22c4be274a4afc1f6c6e9da65e2eb639eff29c62e843f17:0").unwrap(),
                        ..Default::default()
                    }, Input {
                        witness_utxo: Some(TxOut {
                            value: Amount::from_sat(5_000_000_000),
                            script_pubkey: ScriptBuf::from_hex("51209f6db5fe14725bcc2ef578414bb0c8c3a2e3096eef2881e47478da0dc4c33d0b").unwrap(),
                        }),
                        ..Default::default()
                    }, Some(Weight::from_wu(230)))
                .unwrap()],
            },
        };
        assert_eq!(p2tr_proposal.additional_input_weight(), Weight::from_wu(230));
    }

    fn run_prepare_psbt(processed_psbt: Psbt) -> Psbt {
        let psbt_context = WantsOutputs::new(original_from_test_vector(), vec![0])
            .commit_outputs()
            .commit_inputs()
            .calculate_psbt_context_with_fee_range(None, None)
            .expect("Contributed inputs should allow for valid fee contributions");
        psbt_context.prepare_psbt(processed_psbt)
    }

    #[test]
    fn test_prepare_psbt_excludes_keypaths() {
        let original = original_from_test_vector();
        let mut processed_psbt = original.psbt.clone();

        let secp = Secp256k1::new();
        let (_, pk) = secp.generate_keypair(&mut bitcoin::key::rand::thread_rng());
        let xpriv = Xpriv::new_master(Network::Bitcoin, &[]).expect("Could not generate new xpriv");
        let (x_only, _) = pk.x_only_public_key();

        processed_psbt.xpub.insert(
            Xpub::from_priv(&secp, &xpriv),
            (Fingerprint::default(), DerivationPath::default()),
        );

        for input in &mut processed_psbt.inputs {
            input.bip32_derivation.insert(pk, (Fingerprint::default(), DerivationPath::default()));
            input.tap_key_origins.insert(
                x_only,
                (
                    vec![TapLeafHash::from_script(&ScriptBuf::new(), LeafVersion::TapScript)],
                    (Fingerprint::default(), DerivationPath::default()),
                ),
            );
            input.tap_internal_key = Some(x_only);
        }

        for output in &mut processed_psbt.outputs {
            output.bip32_derivation.insert(pk, (Fingerprint::default(), DerivationPath::default()));
            output.tap_key_origins.insert(
                x_only,
                (
                    vec![TapLeafHash::from_script(&ScriptBuf::new(), LeafVersion::TapScript)],
                    (Fingerprint::default(), DerivationPath::default()),
                ),
            );
            output.tap_internal_key = Some(x_only);
        }

        let result = run_prepare_psbt(processed_psbt);

        assert!(result.xpub.is_empty());
        for input in &result.inputs {
            assert!(input.bip32_derivation.is_empty());
            assert!(input.tap_key_origins.is_empty());
            assert!(input.tap_internal_key.is_none());
        }
        for output in &result.outputs {
            assert!(output.bip32_derivation.is_empty());
            assert!(output.tap_key_origins.is_empty());
            assert!(output.tap_internal_key.is_none());
        }
    }

    #[test]
    fn test_prepare_psbt_preserves_input_fields() {
        let original = original_from_test_vector();
        let mut processed_psbt = original.psbt.clone();
        let dummy_tx = processed_psbt.unsigned_tx.clone();

        for input in &mut processed_psbt.inputs {
            input.witness_utxo =
                Some(TxOut { value: Amount::from_sat(100_000), script_pubkey: ScriptBuf::new() });
            input.non_witness_utxo = Some(dummy_tx.clone());
            input.final_script_sig = Some(ScriptBuf::from(vec![0x00, 0x01, 0x02]));
            input.final_script_witness = Some(Witness::from_slice(&[&[0x03, 0x04, 0x05]]));
        }

        let result = run_prepare_psbt(processed_psbt);

        for input in &result.inputs {
            assert!(input.witness_utxo.is_some());
            assert!(input.non_witness_utxo.is_some());
            assert!(input.final_script_sig.is_some());
            assert!(input.final_script_witness.is_some());
        }
    }

    #[test]
    fn test_prepare_psbt_strips_metadata() {
        let original = original_from_test_vector();
        let mut processed_psbt = original.psbt.clone();
        let secp = Secp256k1::new();
        let (_, pk) = secp.generate_keypair(&mut bitcoin::key::rand::thread_rng());
        let (x_only, _) = pk.x_only_public_key();

        for input in &mut processed_psbt.inputs {
            input.sighash_type = Some(PsbtSighashType::from_u32(0x01));
            input.tap_key_sig =
                Some(bitcoin::taproot::Signature::from_slice(&[42u8; 64]).expect("valid sig"));
            let sig = bitcoin::taproot::Signature::from_slice(&[42u8; 64]).expect("valid sig");
            input.tap_script_sigs.insert(
                (x_only, TapLeafHash::from_script(&ScriptBuf::new(), LeafVersion::TapScript)),
                sig,
            );
            input.tap_merkle_root =
                Some(TapNodeHash::from_slice(&[42u8; 32]).expect("valid tap node hash"));
            input.bip32_derivation.insert(pk, (Fingerprint::default(), DerivationPath::default()));
            input.tap_key_origins.insert(
                x_only,
                (
                    vec![TapLeafHash::from_script(&ScriptBuf::new(), LeafVersion::TapScript)],
                    (Fingerprint::default(), DerivationPath::default()),
                ),
            );
            input.tap_internal_key = Some(x_only);
            input.redeem_script = Some(ScriptBuf::new());
            input.witness_script = Some(ScriptBuf::new());
        }

        for output in &mut processed_psbt.outputs {
            output.bip32_derivation.insert(pk, (Fingerprint::default(), DerivationPath::default()));
            output.tap_key_origins.insert(
                x_only,
                (
                    vec![TapLeafHash::from_script(&ScriptBuf::new(), LeafVersion::TapScript)],
                    (Fingerprint::default(), DerivationPath::default()),
                ),
            );
            output.tap_internal_key = Some(x_only);
            output.redeem_script = Some(ScriptBuf::new());
            output.witness_script = Some(ScriptBuf::new());
        }

        let result = run_prepare_psbt(processed_psbt);

        for input in &result.inputs {
            assert!(input.sighash_type.is_none());
            assert!(input.tap_key_sig.is_none());
            assert!(input.tap_script_sigs.is_empty());
            assert!(input.tap_merkle_root.is_none());
            assert!(input.bip32_derivation.is_empty());
            assert!(input.tap_key_origins.is_empty());
            assert!(input.tap_internal_key.is_none());
            assert!(input.redeem_script.is_none());
            assert!(input.witness_script.is_none());
        }
        for output in &result.outputs {
            assert!(output.bip32_derivation.is_empty());
            assert!(output.tap_key_origins.is_empty());
            assert!(output.tap_internal_key.is_none());
            assert!(output.redeem_script.is_none());
            assert!(output.witness_script.is_none());
        }
    }

    // `original.original_psbt` and `proposal.payjoin_psbt` are both `Psbt`, so
    // swapping them type-checks but silently miscomputes fees. Owned vout 1 differs
    // from the sender's fee index 0, so the contribution survives and is asserted exactly.
    #[test]
    fn fee_contribution_decrements_sender_output_exactly() {
        let original = original_from_test_vector();
        let sender_script = original.psbt.unsigned_tx.output[0].script_pubkey.clone();
        let sender_value_before = original.psbt.unsigned_tx.output[0].value;
        let original_input_count = original.psbt.unsigned_tx.input.len();

        // owned_vouts = [1]: the receiver owns output 1, so the fee index 0 (a sender
        // output) is not owned and `additional_fee_contribution` survives sanitization.
        let wants_inputs = WantsOutputs::new(original, vec![1]).commit_outputs();

        let proposal_psbt = Psbt::from_str(RECEIVER_INPUT_CONTRIBUTION).unwrap();
        let input = InputPair::new(
            proposal_psbt.unsigned_tx.input[1].clone(),
            proposal_psbt.inputs[1].clone(),
            None,
        )
        .unwrap();
        let contributed_outpoint = input.txin.previous_output;
        let input_weight = input.expected_weight;
        let wants_fee_range = wants_inputs
            .contribute_inputs([input])
            .expect("contribution should succeed")
            .commit_inputs();

        // Independently recompute the sender's subsidy from the same inputs the
        // production code uses.
        let (max_contribution, fee_index) = wants_fee_range
            .original
            .params
            .additional_fee_contribution
            .expect("contribution should survive sanitization");
        assert_eq!(fee_index, 0, "fee index must point at the sender output");
        let min_fee_rate = FeeRate::from_sat_per_vb_u32(10);
        let effective_min =
            std::cmp::max(min_fee_rate, wants_fee_range.original.params.min_fee_rate);
        let additional_fee = input_weight * effective_min;
        let sender_additional_fee = std::cmp::min(max_contribution, additional_fee);
        assert!(sender_additional_fee > Amount::ZERO, "subsidy must be exercised");

        let psbt = wants_fee_range
            .calculate_psbt_with_fee_range(
                Some(min_fee_rate),
                Some(FeeRate::from_sat_per_vb_u32(1000)),
            )
            .expect("fee range should be valid");

        // The result must be built from the mutated psbt (it carries the receiver
        // input); a swap that used `original_psbt` as the proposal psbt would drop it.
        assert_eq!(psbt.unsigned_tx.input.len(), original_input_count + 1);
        assert!(
            psbt.unsigned_tx.input.iter().any(|txin| txin.previous_output == contributed_outpoint),
            "result must contain the contributed receiver input"
        );
        let sender_out = psbt
            .unsigned_tx
            .output
            .iter()
            .find(|txo| txo.script_pubkey == sender_script)
            .expect("sender output must be present");
        assert_eq!(sender_out.value, sender_value_before - sender_additional_fee);
    }

    // The receiver may add an output that reuses the sender's fee output script, and
    // the interleave shuffle can place it ahead of the sender's output. Matching the
    // fee output by script alone would then debit the receiver's output instead of the
    // sender's, so the lookup must match the whole `TxOut`.
    #[test]
    fn fee_contribution_resolves_duplicate_script_to_sender_output() {
        let original = original_from_test_vector();
        let sender_fee_output = original.psbt.unsigned_tx.output[0].clone();
        let wants_outputs = WantsOutputs::new(original, vec![1]);
        let receiver_script =
            wants_outputs.payjoin_psbt.unsigned_tx.output[1].script_pubkey.clone();
        let receiver_value = wants_outputs.payjoin_psbt.unsigned_tx.output[1].value;

        // A receiver output that shares the sender's fee script but not its value,
        // carved out of the receiver's own output so the transaction stays balanced.
        let lookalike = TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: sender_fee_output.script_pubkey.clone(),
        };
        assert_ne!(lookalike.value, sender_fee_output.value);
        let receiver_output = TxOut {
            value: receiver_value - lookalike.value,
            script_pubkey: receiver_script.clone(),
        };
        let mut rng = StdRng::seed_from_u64(0);
        let wants_outputs = (0..64)
            .find_map(|_| {
                let candidate = wants_outputs
                    .clone()
                    .replace_receiver_outputs_with_rng(
                        [receiver_output.clone(), lookalike.clone()],
                        &receiver_script,
                        &mut rng,
                    )
                    .expect("substitution should succeed");
                (candidate.payjoin_psbt.unsigned_tx.output[0] == lookalike).then_some(candidate)
            })
            .expect("shuffle should place the lookalike ahead of the sender output");
        let sender_vout = wants_outputs
            .payjoin_psbt
            .unsigned_tx
            .output
            .iter()
            .position(|txo| *txo == sender_fee_output)
            .expect("sender output must survive substitution");
        assert!(sender_vout > 0, "lookalike must precede the sender output");

        let proposal_psbt = Psbt::from_str(RECEIVER_INPUT_CONTRIBUTION).unwrap();
        let input = InputPair::new(
            proposal_psbt.unsigned_tx.input[1].clone(),
            proposal_psbt.inputs[1].clone(),
            None,
        )
        .unwrap();
        let wants_fee_range = wants_outputs
            .commit_outputs()
            .contribute_inputs([input])
            .expect("contribution should succeed")
            .commit_inputs();
        let (max_contribution, _) = wants_fee_range
            .original
            .params
            .additional_fee_contribution
            .expect("contribution should survive sanitization");

        let psbt = wants_fee_range
            .calculate_psbt_with_fee_range(
                Some(FeeRate::from_sat_per_vb_u32(10)),
                Some(FeeRate::from_sat_per_vb_u32(1000)),
            )
            .expect("fee range should be valid");

        assert_eq!(
            psbt.unsigned_tx.output[0], lookalike,
            "receiver's lookalike output must be untouched"
        );
        assert_eq!(
            psbt.unsigned_tx.output[sender_vout].value,
            sender_fee_output.value - max_contribution,
            "sender's output must carry the fee contribution"
        );
    }

    // A sender-supplied `additionalfeeoutputindex` past the end of the original outputs
    // must be dropped at sanitization. Before the bounds check it survived (an
    // out-of-bounds index is never an owned vout) and `calculate_psbt_with_fee_range`
    // panicked indexing `original_psbt.unsigned_tx.output` once the receiver
    // contributed an input and at least one sat of additional fee was due.
    #[test]
    fn out_of_bounds_fee_output_index_is_ignored() {
        let mut original = original_from_test_vector();
        let output_count = original.psbt.unsigned_tx.output.len();
        original.params.additional_fee_contribution = Some((Amount::from_sat(182), output_count));

        let wants_inputs = WantsOutputs::new(original, vec![1]).commit_outputs();

        let proposal_psbt = Psbt::from_str(RECEIVER_INPUT_CONTRIBUTION).unwrap();
        let input = InputPair::new(
            proposal_psbt.unsigned_tx.input[1].clone(),
            proposal_psbt.inputs[1].clone(),
            None,
        )
        .unwrap();
        let wants_fee_range = wants_inputs
            .contribute_inputs([input])
            .expect("contribution should succeed")
            .commit_inputs();

        assert_eq!(
            wants_fee_range.original.params.additional_fee_contribution, None,
            "out-of-bounds fee contribution must be dropped at sanitization"
        );
        wants_fee_range
            .calculate_psbt_with_fee_range(
                Some(FeeRate::from_sat_per_vb_u32(10)),
                Some(FeeRate::from_sat_per_vb_u32(1000)),
            )
            .expect("fee calculation should succeed without the sender contribution");
    }

    // A `maxadditionalfeecontribution` outside the valid range — greater than
    // the fee output's value — must be ignored at sanitization so the
    // receiver, not the sender output, pays the additional fee, rather than
    // clamped or underflowing the output's Amount subtraction.
    #[test]
    fn excessive_fee_contribution_is_ignored() {
        let mut original = original_from_test_vector();
        let sender_script = original.psbt.unsigned_tx.output[0].script_pubkey.clone();
        // Fee index 0 is a sender output when the receiver owns vout 1, so the
        // contribution survives the index checks; the 100_000_000 sat
        // contribution exceeds the output's 95983068 sat value and is out of
        // range.
        original.params.additional_fee_contribution = Some((Amount::from_sat(100_000_000), 0));

        let wants_inputs = WantsOutputs::new(original, vec![1]).commit_outputs();
        assert_eq!(
            wants_inputs.original.params.additional_fee_contribution, None,
            "out-of-range fee contribution must be dropped at sanitization"
        );

        let proposal_psbt = Psbt::from_str(RECEIVER_INPUT_CONTRIBUTION).unwrap();
        let input = InputPair::new(
            proposal_psbt.unsigned_tx.input[1].clone(),
            proposal_psbt.inputs[1].clone(),
            None,
        )
        .unwrap();
        let wants_fee_range = wants_inputs
            .contribute_inputs([input])
            .expect("contribution should succeed")
            .commit_inputs();

        let psbt = wants_fee_range
            .calculate_psbt_with_fee_range(
                Some(FeeRate::from_sat_per_vb_u32(1000)),
                Some(FeeRate::from_sat_per_vb_u32(1000)),
            )
            .expect("receiver must cover the fee without the sender contribution");

        let sender_out = psbt
            .unsigned_tx
            .output
            .iter()
            .find(|txo| txo.script_pubkey == sender_script)
            .expect("sender output must be present");
        assert_eq!(sender_out.value, Amount::from_sat(95_983_068));
    }

    // A contribution of exactly the fee output's value is the top of the
    // valid range and must survive sanitization; one sat more must be dropped.
    #[test]
    fn fee_contribution_value_boundary() {
        let mut original = original_from_test_vector();
        let max_contribution = original.psbt.unsigned_tx.output[0].value;

        original.params.additional_fee_contribution = Some((max_contribution, 0));
        let wants_outputs = WantsOutputs::new(original.clone(), vec![1]);
        assert_eq!(
            wants_outputs.original.params.additional_fee_contribution,
            Some((max_contribution, 0)),
            "a contribution of exactly the output's value is in range"
        );

        original.params.additional_fee_contribution = Some((max_contribution + Amount::ONE_SAT, 0));
        let wants_outputs = WantsOutputs::new(original, vec![1]);
        assert_eq!(
            wants_outputs.original.params.additional_fee_contribution, None,
            "a contribution above the output's value is out of range"
        );
    }

    // A receiver fee exceeding the receiver change output's value must return
    // FeeTooHigh instead of panicking on the Amount subtraction.
    #[test]
    fn receiver_fee_exceeding_change_outputs_fee_too_high() {
        use crate::receive::InternalPayloadError;

        let original = original_from_test_vector();
        let mut wants_fee_range =
            WantsOutputs::new(original, vec![0]).commit_outputs().commit_inputs();
        let payjoin_psbt = &mut wants_fee_range.proposal.payjoin_psbt;
        // A large additional output makes the receiver owe substantial weight
        // fees while the change output stays too small to cover them.
        payjoin_psbt.unsigned_tx.output.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(vec![0x51; 10_000]),
        });
        payjoin_psbt.outputs.push(Default::default());
        payjoin_psbt.unsigned_tx.output[0].value = Amount::from_sat(100);

        // Equal min and max rates so the max_fee check passes and only the
        // change-value check fires.
        let fee_rate = FeeRate::from_sat_per_vb_u32(25_000);
        let result = wants_fee_range.calculate_psbt_with_fee_range(Some(fee_rate), Some(fee_rate));
        match result {
            Err(InternalPayloadError::FeeTooHigh(proposed, max)) => {
                assert_eq!(max, fee_rate);
                assert!(proposed > FeeRate::BROADCAST_MIN);
            }
            _ => panic!("expected FeeTooHigh when receiver fee exceeds change output"),
        }
    }

    // A receiver fee that drains the change output below zero cannot be
    // subtracted and must error rather than underflow. A change output
    // covering the fee exactly must succeed and leave a zero-value output;
    // keeping the remaining output above dust is deferred to a follow-up.
    #[test]
    fn receiver_fee_at_change_value_boundary() {
        use crate::receive::InternalPayloadError;

        let original = original_from_test_vector();
        let mut wants_fee_range =
            WantsOutputs::new(original, vec![0]).commit_outputs().commit_inputs();
        let payjoin_psbt = &mut wants_fee_range.proposal.payjoin_psbt;
        // One extra 1-byte-script output contributes 8 + 1 + 1 = 10 bytes
        // = 40 weight units, so at 1 sat/vb (250 sat/kwu) the receiver fee is
        // exactly ceil(40 * 250 / 1000) = 10 sats.
        payjoin_psbt
            .unsigned_tx
            .output
            .push(TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::from_bytes(vec![0x51]) });
        payjoin_psbt.outputs.push(Default::default());
        payjoin_psbt.unsigned_tx.output[0].value = Amount::from_sat(9);

        // Equal min and max rates so the max_fee check passes and only the
        // change-value boundary is exercised.
        let fee_rate = FeeRate::from_sat_per_vb_u32(1);
        let result = wants_fee_range.calculate_psbt_with_fee_range(Some(fee_rate), Some(fee_rate));
        match result {
            Err(InternalPayloadError::FeeTooHigh(proposed, max)) => {
                assert_eq!(proposed, fee_rate);
                assert_eq!(max, fee_rate);
            }
            _ => panic!("expected FeeTooHigh when the fee exceeds the change output's value"),
        }

        // Covering the 10 sat fee exactly must succeed and leave zero sats.
        let mut wants_fee_range = WantsOutputs::new(original_from_test_vector(), vec![0])
            .commit_outputs()
            .commit_inputs();
        let payjoin_psbt = &mut wants_fee_range.proposal.payjoin_psbt;
        payjoin_psbt
            .unsigned_tx
            .output
            .push(TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::from_bytes(vec![0x51]) });
        payjoin_psbt.outputs.push(Default::default());
        payjoin_psbt.unsigned_tx.output[0].value = Amount::from_sat(10);
        let psbt = wants_fee_range
            .calculate_psbt_with_fee_range(Some(fee_rate), Some(fee_rate))
            .expect("change covering the fee exactly must not error");
        assert_eq!(psbt.unsigned_tx.output[0].value, Amount::ZERO);
    }

    // Each input weight and fee rate fits a block on its own, but the sum of
    // several heavy inputs times a high rate overflows u64 sats. That must
    // error rather than panic, or wrap to a tiny fee in release builds.
    #[test]
    fn heavy_inputs_at_high_fee_rate_do_not_overflow() {
        use crate::receive::InternalPayloadError;

        let original = original_from_test_vector();
        let mut wants_fee_range =
            WantsOutputs::new(original, vec![0]).commit_outputs().commit_inputs();
        for vout in 0..2 {
            let mut input = p2wpkh_input(vout, Amount::from_sat(100_000));
            input.expected_weight = Weight::MAX_BLOCK;
            wants_fee_range.proposal.receiver_inputs.push(input);
        }
        // The highest rate whose fee for a single block still fits a u64.
        let fee_rate = FeeRate::from_sat_per_kwu((u64::MAX - 999) / Weight::MAX_BLOCK.to_wu());
        assert!(fee_rate.checked_mul_by_weight(Weight::MAX_BLOCK).is_some());

        let result = wants_fee_range.calculate_psbt_with_fee_range(Some(fee_rate), Some(fee_rate));
        assert!(
            matches!(result, Err(InternalPayloadError::FeeCalculationOverflow)),
            "expected FeeCalculationOverflow, got {result:?}"
        );
    }

    // The input fee and the output fee each fit u64 sats, but `Amount / Weight`
    // multiplies their sum by 1000 to report the proposed rate. Reporting
    // FeeTooHigh must not overflow there.
    #[test]
    fn fee_too_high_rate_does_not_overflow() {
        use crate::receive::InternalPayloadError;

        let original = original_from_test_vector();
        let wants_outputs = WantsOutputs::new(original, vec![1]);
        let receiver_output = wants_outputs.payjoin_psbt.unsigned_tx.output[1].clone();
        let extra_output = TxOut { value: Amount::ONE_SAT, ..receiver_output.clone() };
        let mut wants_fee_range = wants_outputs
            .replace_receiver_outputs(
                [receiver_output.clone(), extra_output],
                &receiver_output.script_pubkey,
            )
            .expect("substitution should succeed")
            .commit_outputs()
            .commit_inputs();
        let mut input = p2wpkh_input(0, Amount::from_sat(100_000));
        input.expected_weight = Weight::MAX_BLOCK;
        wants_fee_range.proposal.receiver_inputs.push(input);
        // The highest rate whose fee for a single block still fits a u64, so
        // the input fee alone is within 1000 sats of u64::MAX / 1000.
        let min_rate = FeeRate::from_sat_per_kwu((u64::MAX - 999) / Weight::MAX_BLOCK.to_wu());

        let result = wants_fee_range
            .calculate_psbt_with_fee_range(Some(min_rate), Some(FeeRate::BROADCAST_MIN));
        // The sender's contribution and rounding keep the reported rate within
        // a sat/kwu of the min rate; an overflow would wrap it far below.
        assert!(
            matches!(
                result,
                Err(InternalPayloadError::FeeTooHigh(rate, max))
                    if rate.to_sat_per_kwu().abs_diff(min_rate.to_sat_per_kwu()) <= 1
                        && max == FeeRate::BROADCAST_MIN
            ),
            "expected FeeTooHigh at the min rate, got {result:?}"
        );
    }

    // Substituting a receiver output script smaller than the original shrinks
    // the total output weight; the Weight subtraction must saturate at zero
    // instead of underflowing.
    #[test]
    fn shrinking_output_substitution_does_not_underflow() {
        let original = original_from_test_vector();
        let mut wants_fee_range =
            WantsOutputs::new(original, vec![0]).commit_outputs().commit_inputs();
        wants_fee_range.proposal.payjoin_psbt.unsigned_tx.output[0].script_pubkey =
            ScriptBuf::new();

        let psbt = wants_fee_range
            .calculate_psbt_with_fee_range(None, None)
            .expect("shrinking substitution must not underflow output weight");
        assert!(psbt.unsigned_tx.output[0].script_pubkey.is_empty());
    }

    // The seeds cover both placements of the drain: beyond the original output count,
    // and in range at a moved position.
    #[test]
    fn substitute_after_replace_keeps_drain_value() {
        let original = original_from_test_vector();
        let orig_len = original.psbt.unsigned_tx.output.len();
        let wants_outputs = WantsOutputs::new(original, vec![0]);
        let drain = ScriptBuf::from_bytes(vec![0x51, 0x53]);
        let drain_value = Amount::from_sat(10_000);
        let replacements = vec![
            TxOut { value: drain_value, script_pubkey: drain.clone() },
            TxOut {
                value: Amount::from_sat(20_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51, 0x54]),
            },
            TxOut {
                value: Amount::from_sat(30_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51, 0x55]),
            },
        ];
        let new_script = ScriptBuf::from_bytes(vec![0x51, 0x56]);
        let mut saw_beyond_original = false;
        let mut saw_moved_in_range = false;
        for seed in 0..64u64 {
            let mut rng = StdRng::seed_from_u64(seed);
            let replaced = wants_outputs
                .clone()
                .replace_receiver_outputs_with_rng(replacements.clone(), &drain, &mut rng)
                .expect("substitution succeeds");
            let change_vout = replaced.change_vout;
            saw_beyond_original |= change_vout >= orig_len;
            saw_moved_in_range |= change_vout != 0 && change_vout < orig_len;
            let next = replaced
                .substitute_receiver_script(new_script.as_script())
                .expect("script substitution succeeds");
            let substituted = &next.payjoin_psbt.unsigned_tx.output[next.change_vout];
            assert_eq!(substituted.script_pubkey, new_script, "seed {seed}");
            assert_eq!(substituted.value, drain_value, "seed {seed}");
        }
        assert!(saw_beyond_original, "no seed placed the drain beyond the original output count");
        assert!(saw_moved_in_range, "no seed moved the drain within the original output range");
    }

    // The overflow is in the output sums, before any change is credited.
    #[test]
    fn contribute_inputs_errors_on_overflowing_original_outputs() {
        let mut original = original_from_test_vector();
        original.psbt.unsigned_tx.output[0].value = Amount::from_sat(u64::MAX);
        original.psbt.unsigned_tx.output[1].value = Amount::from_sat(u64::MAX);

        let wants_inputs = WantsOutputs::new(original, vec![0]).commit_outputs();
        let candidate = candidate_input_from_test_vector(Amount::from_sat(3_000_000));

        assert_eq!(
            wants_inputs.contribute_inputs([candidate]).unwrap_err(),
            InputContributionError::from(InternalInputContributionError::AmountOverflow)
        );
    }

    // The output sums stay within u64, so the overflow is the change credit.
    #[test]
    fn contribute_inputs_errors_crediting_change_to_inflated_output() {
        let mut original = original_from_test_vector();
        original.psbt.unsigned_tx.output[0].value = Amount::from_sat(u64::MAX - 10);
        original.psbt.unsigned_tx.output[1].value = Amount::from_sat(5);

        let wants_inputs = WantsOutputs::new(original, vec![0]).commit_outputs();
        let candidate = candidate_input_from_test_vector(Amount::from_sat(3_000_000));

        assert_eq!(
            wants_inputs.contribute_inputs([candidate]).unwrap_err(),
            InputContributionError::from(InternalInputContributionError::AmountOverflow)
        );
    }

    #[test]
    fn avoid_uih_errors_on_overflowing_receiver_output() {
        let mut original = original_from_test_vector();
        original.psbt.unsigned_tx.output[0].value = Amount::from_sat(u64::MAX);

        let wants_inputs = WantsOutputs::new(original, vec![0]).commit_outputs();
        let candidate = candidate_input_from_test_vector(Amount::from_sat(3_000_000));

        assert_eq!(
            wants_inputs.avoid_uih(std::slice::from_ref(&candidate)).unwrap_err(),
            CoinSelectionError::from(InternalCoinSelectionError::AmountOverflow)
        );
        let selected = wants_inputs
            .try_preserving_privacy([candidate.clone()])
            .expect("falls back to the first candidate");
        assert_eq!(selected, candidate);
    }
}
