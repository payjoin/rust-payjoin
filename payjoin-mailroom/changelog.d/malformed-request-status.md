- Answer an encapsulated request whose bhttp carries an invalid method,
  authority, path or header with a `400` logged as a warning, instead
  of a `500` logged as an error, since the request is malformed and the
  directory is not at fault.
