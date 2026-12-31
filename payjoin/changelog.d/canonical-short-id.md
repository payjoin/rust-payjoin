### Stricter URI Parsing

- `ShortId::from_str` accepts only the 13 uppercase characters a `ShortId`
  displays as, and checks the HRP, so a path with a `1` in it no longer
  parses as a Short ID. A `pj` URL whose path is another encoding of a
  Short ID is read as a BIP 78 endpoint.

### API Additions

- Add `ShortIdError::NonCanonical`.
