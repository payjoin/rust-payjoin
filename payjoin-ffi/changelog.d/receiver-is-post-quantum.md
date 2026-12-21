### Features

- Add `MaybeInputsOwned.is_post_quantum`. It returns whether the sender's
  Message A used BIP 77's post-quantum layer. A receiver that requires the
  layer can, when it returns `false`, cancel the session and broadcast the
  `fallback_tx` of the resulting `ReceiverPendingFallback` instead of
  contributing inputs.
