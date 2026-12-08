### Breaking Changes

- `ReceiverBuilder::build` now returns a transition to
  `InitialReceiver`: `PublishingPqKey` for a session built with
  `ReceiverBuilder::with_post_quantum`, `Initialized` otherwise.
  `ReceiveSession` gains `PublishingPqKey`, and `SessionEvent` gains
  `PublishedPqKey`.
  Migration: match on the `InitialReceiver` that `save` returns. A
  classic session is `Initialized` as before. A post-quantum one stores
  its key message with `Receiver<PublishingPqKey>::create_pq_key_request`
  and `process_pq_key_response`, whose saved result is the
  `Receiver<Initialized>` that offers `pj_uri`. Add a `PublishingPqKey`
  arm wherever you match `ReceiveSession`. A restored session resumes
  there until the key message is stored.
- A receiver session that offers the post-quantum layer sends every
  request through the directory's ML-KEM-768 OHTTP key, nested inside
  its secp256k1 key: requests are 9728 bytes and responses 8320, where
  classic ones are 8192 bytes each. A relay or HTTP client that caps
  messages at 8192 bytes fails such a session.
- Such a session accepts BIP 77's post-quantum Message A, whose
  plaintext carries the Original PSBT in binary, preceded by its length
  as a 2-byte big-endian integer, where `PjV2MsgA` carries it in
  base64. It still accepts classic messages and answers each in the
  form it came in.
- The post-quantum byte fields of a receiver's session events, its
  ML-KEM-768 key seed, the reply secret of a post-quantum Message A and
  the directory's post-quantum OHTTP key configuration, are stored as
  lowercase hex strings in a human-readable format such as JSON, and as
  byte strings in a binary format.

### API Additions

- Add BIP 77's post-quantum layer to the `v2` receiver.
  `ReceiverBuilder::with_post_quantum` tweaks the receiver key in the
  Payjoin URI to commit to a fresh ML-KEM-768 key and to the directory's
  post-quantum OHTTP key configuration, `PqOhttpKeys`. A receiver learns
  whether its directory offers one with
  `ReceiverBuilder::create_pq_config_request` and
  `ReceiverBuilder::process_pq_config_response`. Adds `InitialReceiver`,
  `PublishingPqKey` and `PqOhttpKeys`.
- Add `directory::PQ_ENCAPSULATED_REQUEST_BYTES` and
  `directory::PQ_ENCAPSULATED_RESPONSE_BYTES`, the sizes of a
  nested post-quantum OHTTP request and response.
