### Breaking Changes

- A session's first state depends on BIP 77's post-quantum layer, as
  in the `payjoin` crate.
  `save` on the transition from `SenderBuilder`'s build methods returns
  `InitialSender`: `FetchingPqKeys` when the URI offers the layer,
  `WithReplyKey` otherwise. `FetchingPqKeys` fetches the keys in two
  steps. `create_directory_pq_key_config_request` and
  `process_directory_pq_key_config_response` return the directory's
  post-quantum configurations as a `DirectoryPqKeyConfig`, which the
  caller holds. `create_pq_key_request` and `process_response` take it,
  and saving the latter yields `Stasis` with the next `FetchingPqKeys`
  while the key mailbox is empty, then `Progress` with the
  `WithReplyKey` that posts the Original PSBT.
  `save` on the transition from `ReceiverBuilder.build` returns
  `InitialReceiver`: `PublishingPqKey` for a session that offers the
  layer, `Initialized` otherwise. `PublishingPqKey.create_pq_key_request`
  stores the key message, and saving `process_response` yields the
  `Initialized` whose `pj_uri` can be shared.
  `SendSession` gains `FetchingPqKeys`; a restored session resumes
  there until the keys are fetched.
  `ReceiveSession` gains `PublishingPqKey`; a restored session resumes
  there until the key message is stored.
- The post-quantum byte fields in the JSON of session events that a
  persister stores, such as an ML-KEM key or a post-quantum OHTTP key
  configuration, are lowercase hex strings.
