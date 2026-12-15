### Bug Fixes

- A receiver session built with `ReceiverBuilder::with_post_quantum`
  refuses a plaintext BIP 78 Original PSBT and closes, since a receiver
  that offers the post-quantum layer should not also accept BIP 78
  requests.
