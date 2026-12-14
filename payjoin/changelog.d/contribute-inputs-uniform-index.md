### Bug Fixes

- `WantsInputs::contribute_inputs` draws each insertion index from the
  inputs present so far. It drew from the inputs before the call, so
  when contributing several inputs the later ones could only land among
  the first positions, skewing the input order.
