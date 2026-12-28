- Depend on the npm release 0.31.0-8 of `uniffi-bindgen-react-native` and
  `@ubjs/core` instead of a GitHub fork, so installing `payjoin` no longer
  fetches a git repository. The low-level FFI converters in the generated
  bindings' default export now read and write through a cursor
  (`readFromCursor`/`writeIntoCursor` instead of `read`/`write`).
