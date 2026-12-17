### API Additions

- Add BIP 77's post-quantum layer to the `v2` receiver, for callers
  that ask for it. `ReceiverBuilder::create_pq_config_request` and
  `ReceiverBuilder::process_pq_config_response` learn whether the
  directory offers a post-quantum OHTTP key configuration,
  `PqOhttpKeys`. `ReceiverBuilder::with_post_quantum` gives the
  session a fresh receiver key, tweaked to commit to it and to a fresh
  ML-KEM-768 key, and returns a `PqReceiverBuilder`, which stores the
  receiver's key message at the directory and then gives back the
  session's initial state transition in a `PqKeyPostStep`. The amount,
  expiration and maximum fee rate are set on the `ReceiverBuilder`
  before `with_post_quantum`. A session that offers the
  layer still accepts and answers classic BIP 77 messages, and refuses
  a plaintext BIP 78 Original PSBT and closes.
- Add BIP 77's post-quantum layer to the `v2` sender, for callers that
  ask for it. Two steps fetch the keys of a receiver whose URI offers
  the layer, before a session exists: `send::v2::PqConfigFetch` asks
  the directory for the configurations it lists and returns the second
  step, `send::v2::PqKeyFetch`, in a `PqConfigFetchStep`. The second
  step fetches the receiver's key message and checks it against the
  URI, with the outcome in a `PqKeyFetchStep`. Either step returns an
  error, which ends the session, when the directory's answer won't
  change on another request. An empty key mailbox is such an error,
  since a receiver shares its URI only once the directory has stored
  the key message. `SenderBuilder::with_pq_keys` takes the
  resulting `PqKeys`, and every message of the session it builds
  carries the ML-KEM-768 layer. A sender that does not call it pays a
  URI that offers the layer as classic BIP 77.
- A session that uses the post-quantum layer sends nested requests of
  9728 bytes and gets responses of 8320, where classic ones are 8192
  bytes each, so a relay or HTTP client that caps messages at 8192
  bytes fails it. A post-quantum Message A carries the Original PSBT in
  BIP 174 binary form, where a classic one carries it in base64.
  Classic sessions keep their sizes and format.
- Add `directory::PQ_ENCAPSULATED_REQUEST_BYTES` and
  `directory::PQ_ENCAPSULATED_RESPONSE_BYTES`, the sizes of a
  nested post-quantum OHTTP request and response.
- Session logs saved by payjoin 1.3.0 still replay.
