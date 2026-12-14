### Bug Fixes

- `Receiver<WantsOutputs>::replace_receiver_outputs` rejects a
  replacement output identical to the output the sender designated for
  its fee contribution. The sender's contribution could otherwise be
  taken from the receiver's copy instead of the sender's output.
