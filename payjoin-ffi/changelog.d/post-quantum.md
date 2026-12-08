- Receivers offer BIP 77's post-quantum layer when their directory
  does. `OhttpKeys.decode` also reads the key configuration list a
  directory serves at `/.well-known/ohttp-gateway?config_list`, and the
  fetch helpers in the Python, Dart and C# packages now request it. A
  receiver built from keys that include a post-quantum configuration
  commits its Payjoin URI to it and starts in `PublishingPqKey`.
