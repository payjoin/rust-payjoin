- A v2 request that fails at one OHTTP relay is retried through the other
  configured relays, tried in a new random order for each request. A relay
  that fails is no longer skipped for the rest of the run. A directory is
  dropped only when fetching its OHTTP keys fails through every relay, so
  one relay returning an error status can no longer make the receiver give
  up on a working directory.
