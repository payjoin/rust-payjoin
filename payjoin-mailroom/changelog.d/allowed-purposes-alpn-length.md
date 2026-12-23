- The relay reads an `allowed_purposes` response whose u16 prefix is the
  byte length of the protocol list, as RFC 7301 and BIP 77 define it, as
  well as the entry count form directories serve now. The directory still
  serves the count form, so relays that have not upgraded keep forwarding
  to it
