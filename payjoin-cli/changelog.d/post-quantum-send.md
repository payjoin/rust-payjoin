- `send` follows a URI's `PQ` parameter. Before it posts the Original
  PSBT it fetches the receiver's keys from the directory and saves them
  with the session, so `resume` continues a session stopped partway
  through without falling back to the classic form.
