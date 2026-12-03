- A relay now counts as successful in `relay-stats` only once the session
  has processed its response. A relay that returns a success status with a
  truncated or transiently rejected body is counted as failing, and the
  request moves on to the next relay right away instead of failing or
  waiting to retry.
