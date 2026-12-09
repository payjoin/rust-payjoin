### Bug Fixes

- A directory response that fails OHTTP decapsulation is now a transient
  error instead of a fatal one. The OHTTP relay can return such a response
  in place of the directory's, so a relay could close a sender session or
  move a receiver session to its fallback. A response that decapsulates
  but is not valid binary HTTP is still fatal.

### Features

- Add `is_ohttp_decapsulation_failure` to `send::v2::DecapsulationError`,
  `send::ResponseError`, `send::ValidationError` and
  `receive::ProtocolError`. It returns `true`
  when the directory's response failed OHTTP decapsulation or was not the
  size of an encapsulated response. The OHTTP relay may have produced such
  a response, so an application can try another OHTTP relay right away.
