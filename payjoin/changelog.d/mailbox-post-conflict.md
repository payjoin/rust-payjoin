### Bug Fixes

- Senders and receivers read a directory's `409 Conflict` to the Original
  PSBT, the proposal or an error reply as delivered and keep going, since
  the mailbox most likely holds their own message from a post whose
  response was lost. A receiver whose post-quantum key message gets `409`
  ends the session, since another key message is there.
