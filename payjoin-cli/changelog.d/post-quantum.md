- `send` uses BIP 77's post-quantum layer when the Payjoin URI has a
  `PQ` parameter. It fetches the receiver's keys from the directory
  before it creates the Original PSBT. If it can't, `send` fails, with
  nothing sent and no session saved, rather than fall back to the classic
  form.
