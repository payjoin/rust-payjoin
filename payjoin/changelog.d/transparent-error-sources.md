### Bug Fixes

- Stop `ImplementationError`, `BuildSenderError`, `PsbtInputError`, the
  receiver's `PayloadError` and v1 `RequestError`, and the sender's
  `ValidationError` for an invalid proposal from repeating a wrapped
  error's message in their source chains. Their `Display` still includes
  the wrapped error's message, so `source()` now returns that error's
  source (#2093).
- When a v1 request's Content-Length header is not a number, the
  receiver's reply now names the header, as in "Invalid Content-Length
  header: invalid digit found in string".
- `BuildSenderError` now shows an invalid or inconsistent original PSBT
  with its message instead of its `Debug` output. For an invalid input,
  plain `{}` names only the input, and the reason it is invalid is in
  `source()`.

### API Additions

- `ImplementationError::get_ref()` returns the wrapped error, for
  downcasting to the application's error type.

### Action Required

- `ImplementationError::source()` now returns the source of the error it
  wraps instead of that error. Code that downcast `source()` to recover the
  wrapped error should downcast `get_ref()` instead.
