### Breaking Changes

- `ReceiverSessionHistory.pj_uri` returns an optional `PjUri`, as in the
  `payjoin` crate: none for a post-quantum session until its key
  message is stored.

### API Additions

- Add `ReceiverSessionHistory.address`, the address a receiver session's
  Payjoin URI pays.
