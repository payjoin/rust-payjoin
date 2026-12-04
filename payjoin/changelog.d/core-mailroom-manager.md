### Features

- Add `payjoin::request_handler`, which moves OHTTP relay selection and
  failover from `payjoin-cli` into the library. A `RequestHandler` holds
  the configured relays and is shared across sessions. Each request tries
  the relays in a new random order and moves on to the next relay on any
  failure, including an error status that looks like the directory's
  fault, so one bad relay cannot make a receiver give up on a working
  directory. A relay counts as successful only once the session accepts
  its response. Register a `RelayObserver` to record each relay's
  successes and failures.
- With the `io` feature, `RequestHandler::post` sends a session's request
  to the session's own directory, persists the outcome, and returns a
  `RelayOutcome`. A relay that does not deliver its whole response within
  60 seconds, or sends a body longer than an OHTTP response, counts as
  failing and the next relay is tried. `DirectoryHandle::fetch_ohttp_keys` and
  `RequestHandler::fetch_ohttp_keys_from` fetch OHTTP keys, the second
  falling back across candidate directories for a new receiver session.
  Without `io`, applications drive the sealed `RelayExchange` trait,
  implemented for every session typestate that talks to the directory,
  with their own HTTP client.
- Add `PjParam::directory`, `Sender::directory` and `Receiver::directory`
  accessors for the session directory.
