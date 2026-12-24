### API Additions

- Add `Receiver<MaybeInputsOwned>::is_post_quantum` to the `v2`
  receiver. It returns whether the sender's Message A used BIP 77's
  post-quantum layer, so the session's replies are post-quantum. A
  session that offers the layer still answers a classic Message A, so a
  receiver that requires the layer can check this and, when it is
  `false`, cancel the session and broadcast the fallback transaction
  instead of contributing inputs.
