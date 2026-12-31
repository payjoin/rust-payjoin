### Bug Fixes

- A v2 receiver sends its error reply to a BIP 78 sender as a PUT, so the
  sender gets the receiver's `unavailable` error instead of timing out.
