### Bug Fixes

- The v2 receiver decides a sender's protocol version from how its message
  arrived, as BIP 77 requires, instead of from the `v` parameter. An
  HPKE-encrypted Original PSBT without `v=2` no longer loses output
  substitution, and a plaintext BIP 78 request claiming `v=2` no longer
  keeps it. Senders still write `v=2`.
