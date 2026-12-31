- Answer a BIP 78 POST to a mailbox that holds a message, or where
  another BIP 78 request waits, with `409 Conflict` and the BIP 78
  `unavailable` error. A POST to a mailbox with a stored message used to
  be accepted and read in place of that message. A POST while another
  request waited got a bare `503`
- Refuse a v2 mailbox POST while a BIP 78 request waits in that mailbox,
  without storing it, as for a mailbox that holds a different message.
  The POST used to be stored while the receiver read the BIP 78 request
  in its place

### API Changes

- `db::Error` and `db::files::Error` are `#[non_exhaustive]` and have a
  new `Occupied` variant
