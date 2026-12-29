### Bug Fixes

- `ReceiverBuilder::with_post_quantum` no longer panics when the receiver
  key tweak fails. As BIP 77 requires, it generates a new ML-KEM-768 key
  and tries again. A tweak fails with a probability of about 2^-128.
