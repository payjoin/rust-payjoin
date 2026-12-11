### Changed

- The messages of `CreateRequestError`, `DecapsulationError`,
  `ValidationError`, `ReceiverCreateRequestError`, `ProtocolError` and
  `SessionError` now include each underlying cause, so they keep reporting
  the cause as payjoin moves it from an error's message into its source
  (#2093).
