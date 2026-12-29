### Bug Fixes

- Correct the receiver `cancel` message for an already-cancelled session so it
  no longer tells users to broadcast the fallback transaction manually when it
  may already be on chain.