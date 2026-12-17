### Features

- Receivers and senders can use BIP 77's post-quantum layer when they ask
  for it. `PqOhttpKeys` holds the directory's post-quantum configuration.
  `ReceiverBuilder`'s `create_pq_config_request` and
  `process_pq_config_response` ask the directory for it.
  `ReceiverBuilder.with_post_quantum` takes it, draws a fresh receiver key
  for the session and returns a `PqReceiverBuilder`, which stores the
  receiver's key message at the directory, then gives back the session's
  `InitialReceiveTransition` in a `PqKeyPostStep`. The amount, expiration
  and maximum fee rate are set on the `ReceiverBuilder` before
  `with_post_quantum`.
- `PjUri.pq_config_fetch` returns a `PqConfigFetch` when the URI offers the
  post-quantum layer. Its response yields a `PqKeyFetch` in a
  `PqConfigFetchStep`, and the `PqKeyFetch` fetches the receiver's keys and
  reports the outcome in a `PqKeyFetchStep`. Either step raises an error,
  which ends the session, when the directory's answer won't change on
  another request. An empty key mailbox is such an error.
  `SenderBuilder.with_pq_keys` takes the resulting `PqKeys`. A sender that
  does not fetch them pays the URI as classic BIP 77.
