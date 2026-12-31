- Skip address screening for a receiver's BIP 78 error reply, which is
  JSON rather than a PSBT, so a configured blocklist no longer logs a
  parse warning for each one
