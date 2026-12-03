- Add `payjoin-cli relay-stats`, which shows how many requests each OHTTP
  relay forwarded and how many failed, with the time and message of the
  last failure. Use it to spot relays to drop from `ohttp_relays`. Like
  `history`, it reads only the database and needs no bitcoind connection.
