- A v2 response from an OHTTP relay is read only up to the size of an
  OHTTP response. A relay that sends a longer body counts as failing in
  `relay-stats`, and the request moves on to the next relay.
