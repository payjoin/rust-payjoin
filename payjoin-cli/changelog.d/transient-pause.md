- A v2 session whose request fails through every OHTTP relay no longer
  retries every 5 seconds or ends the run with an error. It stops, prints
  the error, and says to try again later with
  `payjoin-cli resume --session-id <id>` or to cancel with
  `payjoin-cli cancel <id>`. Stopping this way is not an error: `send`,
  `receive` and `resume` exit successfully, and the session stays open.
