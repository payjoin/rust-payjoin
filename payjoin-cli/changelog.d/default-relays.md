- `ohttp_relays` now defaults to the mailroom operators listed at
  https://payjoin.org/mailroom: `https://pj.pow.plan-b.foundation`,
  `https://payjoin.lab.vinteum.org` and `https://pj.bobspacebkk.com`, the
  same operators as the default directories. A v2 config no longer needs
  an `ohttp_relays` entry. Each session uses a relay of a different
  operator than its directory.
