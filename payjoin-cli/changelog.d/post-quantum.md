- `receive` offers BIP 77's post-quantum layer when its directory serves
  a post-quantum OHTTP configuration. The Payjoin URI then carries a `PQ`
  parameter, and the receiver stores its key message at the directory
  before it prints the URI; `resume` stores it first if a session
  stopped before that. A directory that serves none leaves the session
  classic. A directory whose key configuration list can't be read
  through any relay is skipped like one whose OHTTP keys can't be
  fetched.
