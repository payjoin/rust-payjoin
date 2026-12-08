- A v2 response from an OHTTP relay is read up to 8320 bytes, the size of
  a response nested in a directory's post-quantum OHTTP configuration, so
  a relay that returns one no longer counts as failing.
- A receive session that is storing its post-quantum key message at the
  directory shows that in `history`. `resume` stores the message before
  it prints the URI, and cancels the session if no relay stores it, since
  nobody has its URI yet. Cancelling such a session leaves no fallback
  transaction to broadcast.
