### Breaking Changes

- A sender uses BIP 77's post-quantum layer whenever the receiver's URI
  offers it. `SenderBuilder`'s build methods now return a transition to
  `InitialSender`: `FetchingPqKeys` when the URI has a `PQ` parameter,
  `WithReplyKey` otherwise.
  `SendSession` gains `FetchingPqKeys`, and `SessionEvent` gains
  `FetchedPqKeys`.
  Migration: match on the `InitialSender` that `save` returns. A
  `Sender<FetchingPqKeys>` first gets the directory's post-quantum
  configurations from `create_directory_pq_key_config_request` and
  `process_directory_pq_key_config_response`, which return a
  `DirectoryPqKeyConfig` and store nothing. Then it passes that to
  `create_pq_key_request` and `process_pq_key_response`, and saving the
  latter yields `Stasis` while the key mailbox is empty (ask again with
  the same `DirectoryPqKeyConfig`) or `Progress` with the
  `Sender<WithReplyKey>` that posts the Original PSBT. A session
  restored in `FetchingPqKeys` starts again at the first step. Add a
  `FetchingPqKeys` arm wherever you match `SendSession`.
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
- A receiver session that offers the post-quantum layer, and a sender
  session that follows it once it has the directory's key
  configuration list, send every request through the directory's
  ML-KEM-768 OHTTP key, nested inside its secp256k1 key: requests are
  9728 bytes and responses 8320, where classic ones are 8192 bytes
  each. A relay or HTTP client that caps messages at 8192 bytes fails
  such a session.
- A receiver session that offers the layer accepts BIP 77's
  post-quantum Message A, whose plaintext carries the Original PSBT in
  binary, preceded by its length as a 2-byte big-endian integer, where
  `PjV2MsgA` carries it in base64. It still accepts classic messages
  and answers each in the form it came in.
- The post-quantum byte fields of session events are stored as
  lowercase hex strings in a human-readable format such as JSON, and as
  byte strings in a binary format: a receiver's ML-KEM-768 key seed,
  the reply secret of a post-quantum Message A and the directory's
  post-quantum OHTTP key configuration, and a sender's copy of the
  receiver's ML-KEM-768 encapsulation key and OHTTP key configuration
  and the seed of its own encapsulation.
- Session logs saved by payjoin 1.3.0 still replay.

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
- Add BIP 77's post-quantum layer to the `v2` sender. A sender checks
  the key message against the URI and stores the keys in its event log
  before it posts the Original PSBT, so every message carries the
  ML-KEM-768 layer. While the key mailbox is empty the sender keeps
  polling it and never sends the classic form. A sender fetches the
  directory's key configuration list for each session, never keeps it
  across sessions, and ends the session if the configuration the
  receiver committed to is not on it. The seed of the sender's ML-KEM
  encapsulation is drawn when the keys arrive and stored with them.
  When the receiver committed to a suite this crate doesn't implement,
  the session continues classic. Adds `send::v2::PqKeys` and
  `DirectoryPqKeyConfig`, an opaque type for the configurations a
  directory lists.
- Add `OhttpKeys::from_config_list`, which reads the
  secp256k1 configuration from a directory's key configuration list.
