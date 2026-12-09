- A relay now counts as successful in `relay-stats` only once its response
  passes OHTTP decryption. A relay that returns a success status with a
  truncated body, or with a body that fails OHTTP decryption, is counted as
  failing, and the request moves on to the next relay right away instead
  of failing or waiting to retry. A transient error inside a decrypted
  response comes from the directory, so the request stops instead of
  moving on to the next relay.
