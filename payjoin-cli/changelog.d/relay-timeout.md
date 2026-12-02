- A v2 request through an OHTTP relay now times out after 60 seconds,
  counting until the whole response has arrived. A relay that stalls
  counts as failing in `relay-stats`, and the request moves on to the
  next relay instead of waiting forever. This leaves room for the 30
  seconds BIP 77 says a directory should hold a poll on an empty
  mailbox.
