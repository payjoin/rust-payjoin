### Features

- Add `io::Error::is_directory_response_error`. It returns `true` when the
  payjoin directory answered a request for its OHTTP keys, but with an
  error status, a body that is too large, or keys that do not decode. For
  an `https` directory the OHTTP relay only tunnels TLS to the directory,
  so an application can blame the directory rather than the relay.
- `io::fetch_ohttp_keys` no longer follows a redirect from an `https`
  directory to an `http` URL, where the OHTTP relay could change the
  response.
