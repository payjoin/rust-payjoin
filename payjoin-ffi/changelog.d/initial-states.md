### Breaking Changes

- A session's first state depends on BIP 77's post-quantum layer, as
  in the `payjoin` crate.
  `save` on the transition from `ReceiverBuilder.build` returns
  `InitialReceiver`: `PublishingPqKey` for a session that offers the
  layer, `Initialized` otherwise. `PublishingPqKey.create_pq_key_request`
  stores the key message, and saving `process_response` yields the
  `Initialized` whose `pj_uri` can be shared.
  `ReceiveSession` gains `PublishingPqKey`; a restored session resumes
  there until the key message is stored.
- The post-quantum byte fields in the JSON of session events that a
  persister stores, such as an ML-KEM key or a post-quantum OHTTP key
  configuration, are lowercase hex strings.
