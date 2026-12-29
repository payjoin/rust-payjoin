- A v2 sender that pays a v1 receiver now refuses a response larger than
  5,333,333 bytes instead of reading all of it into memory. When it can't read
  the response, it prints the command to broadcast the fallback transaction.
