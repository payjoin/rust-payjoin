### Stricter URI Parsing

- Reject a v2 `pj` URL whose fragment has a parameter that is not a key of
  uppercase letters and digits other than `1`, the `1` separator and a
  value in the uppercase bech32 character set, or that repeats a key. This
  covers parameters payjoin does not implement too.
- A `pj` URL whose fragment lacks any of the `EX`, `OH` and `RK` keys is a
  BIP 78 endpoint, whatever else the fragment holds. A lowercase fragment
  without those keys, such as `#section`, used to be rejected. A fragment
  with lowercase keys is read as a BIP 78 endpoint too.
