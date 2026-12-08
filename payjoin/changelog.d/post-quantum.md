### Breaking Changes

- A sender uses BIP 77's post-quantum layer whenever the receiver's URI
  offers it. `SenderBuilder`'s build methods now return a transition to
  `InitialSender`: `FetchingPqKeys` when the URI has a `PQ` parameter,
  `WithReplyKey` otherwise. They fail if the `PQ` parameter has a value.
  `SendSession` gains `FetchingPqKeys`, and `SessionEvent` gains
  `FetchedPqKeys`.
  Migration: match on the `InitialSender` that `save` returns. A
  `Sender<FetchingPqKeys>` builds each request with
  `create_pq_key_request`, and saving `process_pq_key_response` yields
  `Stasis` (ask again) or `Progress` with the `Sender<WithReplyKey>`
  that posts the Original PSBT. Add a `FetchingPqKeys` arm wherever you
  match `SendSession`.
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
- Session logs saved by payjoin 1.3.0 still replay.

### API Additions

- Add BIP 77's post-quantum layer to the `v2` API.
  `ReceiverBuilder::with_post_quantum` tweaks the receiver key in the
  Payjoin URI to commit to a fresh ML-KEM-768 key and to the directory's
  post-quantum OHTTP key configuration. A sender checks the key message
  against the URI and stores the keys in its event log before it posts
  the Original PSBT, so every message carries the ML-KEM-768 layer.
  While the key mailbox is empty the sender keeps polling it and never
  sends the classic form. When the receiver committed to a suite this
  crate doesn't implement, the session continues classic. Receivers keep
  accepting classic messages. Adds `PqOhttpKeys` and `send::v2::PqKeys`.
- Add `directory::PQ_ENCAPSULATED_REQUEST_BYTES` and
  `directory::PQ_ENCAPSULATED_RESPONSE_BYTES`, the sizes of a
  nested post-quantum OHTTP request and response.
- A post-quantum session sends every request through the directory's
  ML-KEM-768 OHTTP key, nested inside its secp256k1 key: requests are
  9728 bytes and responses 8320. A receiver learns whether its directory
  offers that with `ReceiverBuilder::create_pq_config_request` and
  `ReceiverBuilder::process_pq_config_response`. A sender fetches the
  directory's key configuration list for each session and ends the
  session if the configuration the receiver committed to is not on it.
- Add `OhttpKeys::from_config_list`, which reads the
  secp256k1 configuration from a directory's key configuration list.
