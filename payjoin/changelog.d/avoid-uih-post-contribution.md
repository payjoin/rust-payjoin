### Bug Fixes

- `WantsInputs::try_preserving_privacy` compares candidates against the
  receiver output's value after the contribution. It used the value
  before, so when the receiver output was the smaller one it could pick
  a candidate that does not avoid UIH2.
