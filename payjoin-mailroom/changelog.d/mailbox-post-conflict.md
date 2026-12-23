- Answer a mailbox POST with `409 Conflict` when the mailbox holds
  different bytes, as BIP 77 requires, and keep `200` for a byte-identical
  repost. The directory used to answer `200` and keep the stored message,
  so a client could not tell its message had not landed. Payjoin 1.3.0 and
  1.4.0 clients read `409` as fatal
