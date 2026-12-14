- A v2 session never sends a request through an OHTTP relay under the
  same registrable domain (the last two labels of the host name) as its
  directory, since one operator running both could link the client's IP
  address to its mailbox. A receiver only picks a directory that has a
  relay under another domain. When no relay qualifies, the session fails
  with an error naming the shared domain.
