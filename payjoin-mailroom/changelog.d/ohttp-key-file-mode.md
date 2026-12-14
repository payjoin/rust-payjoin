- Create new OHTTP key files readable and writable only by the
  mailroom's user (mode `0600`) instead of following the umask. Key
  files that already exist keep their mode.
