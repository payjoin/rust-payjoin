- Fix receiving and resuming sessions against Bitcoin Core 32, which no
  longer returns `bip125-replaceable` from `gettransaction`. Wallet
  transaction lookups failed with "missing field `bip125-replaceable`",
  so the receiver could not check whether inputs belonged to its wallet
  and v2 sessions could not settle.
