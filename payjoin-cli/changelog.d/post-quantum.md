- `receive` offers BIP 77's post-quantum layer when its directory serves
  a post-quantum OHTTP configuration. The Payjoin URI then carries a `PQ`
  parameter, and the receiver stores its key message at the directory
  before the session exists. A directory that serves none leaves the
  session classic. A directory whose key configuration list can't be read
  through any relay, or that doesn't store the key message, is skipped
  like one whose OHTTP keys can't be fetched. The expiration, as set with
  `--expire-in`, now starts before this exchange with the directory, and
  `receive` fails with an expiry error if it passes before the session
  exists.
- `send` uses BIP 77's post-quantum layer when the Payjoin URI has a
  `PQ` parameter. It fetches the receiver's keys from the directory
  before it creates the Original PSBT. If it can't, `send` fails, with
  nothing sent and no session saved, rather than fall back to the classic
  form.
