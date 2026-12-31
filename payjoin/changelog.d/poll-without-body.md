### Bug Fixes

- The v2 sender polls with no body, like the receiver, instead of with a
  throwaway Original PSBT message, so the directory cannot tell a sender's
  poll from a receiver's.
