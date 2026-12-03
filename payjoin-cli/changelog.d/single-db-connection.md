- Fix "database is locked" errors when `resume` runs several sessions at
  once, or when the v1 receiver handles overlapping requests. After one
  such collision, every later database call in the process could fail.
  The database now uses a single connection, so overlapping calls wait
  for each other.
