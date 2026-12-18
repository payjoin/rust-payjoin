- Load the OHTTP key file at startup, creating it if it is missing. A
  key file that can't be read, or isn't 32 bytes, now stops startup with
  an error instead of a panic or a misleading "File exists".

### API Changes

- `key_config::read_server_config` is now
  `key_config::load_or_create_server_config`, and creates the key file
  if it is missing.
