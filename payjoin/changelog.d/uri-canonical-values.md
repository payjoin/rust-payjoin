### Stricter URI Parsing

- Reject an `EX`, `OH` or `RK` value that is not the one encoding of its
  bytes: one with more characters than its bytes need, or with nonzero
  leftover bits in its last character.
