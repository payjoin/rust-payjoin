### Breaking Changes

- A session's first state depends on BIP 77's post-quantum layer, as
  in the `payjoin` crate.
  `save` on the transition from `ReceiverBuilder.build` returns
  `InitialReceiver`: `PublishingPqKey` for a session that offers the
  layer, `Initialized` otherwise. `PublishingPqKey.create_pq_key_request`
  stores the key message, and saving `process_response` yields the
  `Initialized` whose `pj_uri` can be shared.
