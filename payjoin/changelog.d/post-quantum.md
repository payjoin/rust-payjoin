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

### API Additions

- Add `directory::PQ_ENCAPSULATED_REQUEST_BYTES` and
  `directory::PQ_ENCAPSULATED_RESPONSE_BYTES`, the sizes of a
  nested post-quantum OHTTP request and response.
