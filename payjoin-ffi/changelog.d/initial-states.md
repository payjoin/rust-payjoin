### Breaking Changes

- A session's first state depends on BIP 77's post-quantum layer, as
  in the `payjoin` crate.
  `save` on the transition from `SenderBuilder`'s build methods returns
  `InitialSender`: `FetchingPqKeys` when the URI offers the layer,
  `WithReplyKey` otherwise. `FetchingPqKeys.create_pq_key_request`
  builds each request, and saving `process_response` yields `Stasis`
  with the next `FetchingPqKeys` until the keys arrive, then `Progress`
  with the `WithReplyKey` that posts the Original PSBT.
  `save` on the transition from `ReceiverBuilder.build` returns
  `InitialReceiver`: `PublishingPqKey` for a session that offers the
  layer, `Initialized` otherwise. `PublishingPqKey.create_pq_key_request`
  stores the key message, and saving `process_response` yields the
  `Initialized` whose `pj_uri` can be shared.
  `SendSession` gains `FetchingPqKeys` and `ReceiveSession` gains
  `PublishingPqKey`; a restored session resumes in them until the step
  succeeds.
