- v2 relay selection and failover now use `payjoin::request_handler`
  instead of logic copied into `payjoin-cli`. Relay retries and
  `relay-stats` work as before. A relay whose URL is the session's
  directory is now skipped, since a server acting as both rejects the
  request. The error when every relay fails now reads "Request failed
  via all N relays, last error: ...".
- With `_manual-tls`, v2 commands read `root_certificate` once at
  startup and fail right away if it cannot be read, instead of failing
  on the first request.
