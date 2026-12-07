### Bug Fixes

- The sender rejects a proposal in which an input contributed by the
  receiver carries UTXO information that contradicts the outpoint it
  spends: a `non_witness_utxo` whose txid differs from the outpoint, or a
  `witness_utxo` that differs from the output of the `non_witness_utxo`.
  An input that carries only a `witness_utxo` is accepted as before.
- The sender computes the fees of the Original PSBT and of the proposal
  from the same previous outputs its weight checks read, with checked
  arithmetic, so the absolute fee, the fee contribution and the fee rate
  checks agree on every spent value.
