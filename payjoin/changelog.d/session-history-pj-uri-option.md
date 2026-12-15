### Breaking Changes

- `SessionHistory::pj_uri` now returns an `Option`. A session built with
  `ReceiverBuilder::with_post_quantum` has no URI to share until
  `PublishedPqKey` is in its log, since a sender can't complete a
  session whose key message isn't stored yet. A classic session has its
  URI at once.
  Migration: handle `None`, and call `SessionHistory::address` where
  only the address the URI pays is needed.

### API Additions

- Add `SessionHistory::address`, the address a receiver session's
  Payjoin URI pays.
