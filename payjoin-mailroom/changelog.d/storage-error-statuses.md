- Report storage failures as server errors instead of `400 Bad Request`. A
  v1 response for a sender that is no longer waiting now returns
  `410 Gone`, and a mailbox write that hits a storage error returns
  `500 Internal Server Error`, matching what mailbox reads already
  return. A mailbox write when storage is full now returns
  `503 Service Unavailable` instead of `500`.
- This changes v1 receiver behavior on operational storage failures.
  Receivers treat `4xx` as fatal and `5xx` as transient, so a v1
  response that previously aborted on `400 Bad Request` now retries on
  `500 Internal Server Error`; retrying a backend failure is intended.
  With the files backend, `post_v1_response` only reports
  `V1SenderUnavailable`, so the status observed there moves from `400`
  to `410 Gone` and remains fatal.
