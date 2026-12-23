# payjoin-cli Changelog

## 1.1.0

- Use payjoin 1.4.0, up from 1.2.0. `send` now parses URIs under BIP 321: keys match in any case, `req-pj` is accepted, and a URI with a repeated `amount` is rejected (#1975)
- Answer a browser `GET` on the v1 receiver, other than `/bip21`, with `405 Method Not Allowed`, `Allow: POST` and a page saying the `pj` URL is meant for a wallet supporting payjoin, instead of `404 Not found` (#55)
- The v2 receiver no longer prints the fallback transaction hex when the Original PSBT arrives. The message now points to `payjoin-cli cancel <session-id>`, which broadcasts the fallback transaction if the payjoin fails.
- When `cancel` fails to broadcast the fallback transaction, it now says the session is still open and points to `cancel --no-broadcast` to close it. The hint for a cancelled session awaiting its fallback mentions the flag too.
- `cancel --no-broadcast` now says the session closed without broadcasting the fallback transaction, and to broadcast it only if it isn't already on chain and its inputs are unspent.
- `resume` checks the wallet once for transactions settling each open receiver session, in any state, and closes a session once its settling transaction has one confirmation. It reports whether the Payjoin, the fallback, or another transaction settled it. Sessions with non-SegWit senders are now tracked too. The receiver no longer polls the mempool after posting the proposal.
- Fix `send` failing against Bitcoin Core 32, which returns version 2 PSBTs by default. A version 0 PSBT is now requested from Core 32 and later.
- The default v2 payjoin directories are now `https://pj.pow.plan-b.foundation`, `https://payjoin.lab.vinteum.org` and `https://pj.bobspacebkk.com`, replacing `https://payjo.in` and `https://lets.payjo.in`, which are shutting down. A `pj_directories` value in `config.toml` or on the command line still takes precedence, so a config that names payjo.in needs updating by hand.
- `history` reads only the database and no longer connects to bitcoind, so it works when the node is down or unreachable.
- With `--bip78`, the sender and receiver no longer read a whole HTTP body into memory before checking its size. A body larger than its declared `Content-Length` or 5,333,333 bytes is refused as it arrives. When the sender refuses a response, it prints the command to broadcast the fallback transaction.
- TLS connections now use the aws-lc-rs crypto provider instead of ring and prefer the hybrid post-quantum X25519MLKEM768 key exchange, falling back to classical key exchange when the peer does not support it.
- `receive` offers BIP 77's post-quantum layer. The Payjoin URI carries a `PQ` parameter, and the receiver stores its key message at the directory before the session exists. A directory that doesn't store the key message is skipped like one whose OHTTP keys can't be fetched. The expiration, as set with `--expire-in`, now starts before this exchange with the directory, and `receive` fails with an expiry error if it passes before the session exists.
- `send` uses BIP 77's post-quantum layer when the Payjoin URI has a `PQ` parameter. It fetches the receiver's keys from the directory before it creates the Original PSBT. If it can't, `send` fails, with nothing sent and no session saved, rather than fall back to the classic form. Only when the receiver's keys use a suite payjoin-cli does not implement does `send` say so and continue with the classic form.
- A v2 response from an OHTTP relay is read only up to the size of an OHTTP response. A relay that sends a longer body counts as failing in `relay-stats`, and the request moves on to the next relay.
- A v2 request that fails at one OHTTP relay is retried through the other configured relays, tried in a new random order for each request. A relay that fails is no longer skipped for the rest of the run. A directory is dropped when fetching its OHTTP keys fails through every relay, or when an `https` directory itself answers with an error or keys that do not decode. One relay returning an error status can no longer make the receiver give up on a working directory.
- A relay now counts as successful in `relay-stats` only once its response passes OHTTP decryption. A relay that returns a success status with a truncated body, or with a body that fails OHTTP decryption, is counted as failing, and the request moves on to the next relay right away instead of failing or waiting to retry. A transient error inside a decrypted response comes from the directory, so the request stops instead of moving on to the next relay.
- Add `payjoin-cli relay-stats`, which shows how many requests each OHTTP relay forwarded and how many failed, with the time and message of the last failure. Use it to spot relays to drop from `ohttp_relays`. Like `history`, it reads only the database and needs no bitcoind connection.
- A v2 request through an OHTTP relay now times out after 60 seconds, counting until the whole response has arrived. A relay that stalls counts as failing in `relay-stats`, and the request moves on to the next relay instead of waiting forever. This leaves room for the 30 seconds BIP 77 says a directory should hold a poll on an empty mailbox.
- The sender signs only the inputs of its original transaction, as BIP 78 requires. It refuses a proposal in which any other input belongs to its wallet, before signing, and prints the fallback transaction instead.
- Fix "database is locked" errors when `resume` runs several sessions at once, or when the v1 receiver handles overlapping requests. After one such collision, every later database call in the process could fail. The database now uses a single connection, so overlapping calls wait for each other.
- Any unsupported coin is simply skipped instead of crashing the cli.
- Fix panic when spending taproot UTXOs. They are now contributed as key-path spends with an assumed default input weight.
- A v2 session whose request fails through every OHTTP relay no longer retries every 5 seconds or ends the run with an error. It stops, prints the error, and says to try again later with `payjoin-cli resume --session-id <id>` or to cancel with `payjoin-cli cancel <id>`. A transient error from the directory stops the session the same way, without trying the other relays. Stopping this way is not an error: `send`, `receive` and `resume` exit successfully, and the session stays open.

## 1.0.0

The first stable payjoin-cli release, tracking payjoin 1.2.0. The CLI adopts
payjoin's non-blocking receive interface in place of synchronous callbacks,
driving the receiver state machine from session events replayed from SQLite so
a resumed session picks up where it left off. OHTTP key fetches now cap the
response body size so a malicious directory cannot return unbounded data.

Selected Improvements:

- Update payjoin-cli to non-blocking receive interface by @xstoicunicornx in [#1446](https://github.com/payjoin/rust-payjoin/pull/1446)
- Cap the ohttp key body size by @benalleng in [#1846](https://github.com/payjoin/rust-payjoin/pull/1846)
- Bump payjoin to version 1.2.0 by @DanGould
- Update payjoin-cli cargo toml edition 2024 by @benalleng in [#1874](https://github.com/payjoin/rust-payjoin/pull/1874)

## 1.0.0-rc.2

Track payjoin 1.0.0-rc.8, whose `check_inputs_not_owned` callback now
identifies inputs by outpoint instead of script. The CLI resolves each
outpoint's scriptPubKey from the receiver node's own record of the funding
transaction before checking ownership. A receiver session with no spendable
inputs to contribute now remains recoverable instead of being cancelled
automatically: the receiver can fund the wallet and resume the session, or run
`payjoin-cli cancel <id>` to fall back to the original transaction.

Selected Improvements:

- Bump payjoin to version 1.0.0-rc.8 by @spacebear21 in [#1795](https://github.com/payjoin/rust-payjoin/pull/1795)
- Bump payjoin to version 1.0.0-rc.7 by @spacebear21 in [#1782](https://github.com/payjoin/rust-payjoin/pull/1782)
- Keep receiver input failures recoverable by @Jolah1 in [#1769](https://github.com/payjoin/rust-payjoin/pull/1769)

## 1.0.0-rc.1

Track payjoin 1.0.0-rc.6. The library insulated the `bitcoin_uri` crate from its
public API, so the CLI now reads BIP21 URIs through payjoin's own accessor
methods (`address()`, `amount()`, `set_amount()`) and the inherent
`check_pj_supported` method instead of the removed `UriExt` trait. No
user-facing behavior changes.

Selected Improvements:

- Insulate `bitcoin_uri` from the public API by @spacebear21 in [#1756](https://github.com/payjoin/rust-payjoin/pull/1756)

## 1.0.0-rc.0

The 1.0.0-rc.0 release rewrites payjoin-cli's foundations. Session storage migrated from
sled to SQLite, and the Bitcoin RPC client was replaced twice, landing on bitcoind-async-
client with official mainnet/testnet support. New CLI commands include cancel and directory
fallback behavior. Error handling was stabilized with better messages and max fee rate gated
to v2-only config. Concurrent sends are guarded with exclusive DB locks. Bugs fixed include
premature resume success, RPC error regression, send-log ordering, and spendable UTXO checks.
OHTTP relay got documented relay selection guidance and enforced fixed-config selection.  
Testing and code quality improved across the board.

Selected Improvements:

- Remove redundant clones by @shinghim in [#845](https://github.com/payjoin/rust-payjoin/pull/845)
- Use tempfile for temporary e2e test directories by @spacebear21 in [#868](https://github.com/payjoin/rust-payjoin/pull/868)
- Migrate payjoin-cli from sled to rusqlite by @Mshehu5 in [#873](https://github.com/payjoin/rust-payjoin/pull/873)
- Add default directory to payjoin-cli by @zealsham in [#874](https://github.com/payjoin/rust-payjoin/pull/874)
- e2e test concurrency fixes by @nothingmuch in [#913](https://github.com/payjoin/rust-payjoin/pull/913)
- Replace bitcoincore-rpc with custom reqwest client by @bc1cindy in [#945](https://github.com/payjoin/rust-payjoin/pull/945)
- Update msrv deps by @benalleng in [#959](https://github.com/payjoin/rust-payjoin/pull/959)
- Fix RPC error message regression in reqwest client by @bc1cindy in [#971](https://github.com/payjoin/rust-payjoin/pull/971)
- Replace String clones with references in CLI RPC methods by @bc1cindy in [#977](https://github.com/payjoin/rust-payjoin/pull/977)
- Add receiver pk to session metadata by @arminsabouri in [#995](https://github.com/payjoin/rust-payjoin/pull/995)
- Simplify session id pj cli by @arminsabouri in [#999](https://github.com/payjoin/rust-payjoin/pull/999)
- FFI: tighten error conversions by @chavic in [#1029](https://github.com/payjoin/rust-payjoin/pull/1029)
- Remove optional return types from session history methods by @0xZaddyy in [#1055](https://github.com/payjoin/rust-payjoin/pull/1055)
- Replace custom RPC client with bitcoind-async-client by @arminsabouri in [#1063](https://github.com/payjoin/rust-payjoin/pull/1063)
- Check for spendable UTXOs before payjoin operations by @0xZaddyy in [#1071](https://github.com/payjoin/rust-payjoin/pull/1071)
- Remove redundant try_for_each in history method by @arminsabouri in [#1139](https://github.com/payjoin/rust-payjoin/pull/1139)
- Nixos stable 25.11 by @benalleng in [#1210](https://github.com/payjoin/rust-payjoin/pull/1210)
- Skip check_payment in Receiver<Monitor> for non-segwit addresses by @mehmetefeumit in [#1218](https://github.com/payjoin/rust-payjoin/pull/1218)
- Guard concurrent sends with exclusive DB lock and URI/RK checks by @Mshehu5 in [#1376](https://github.com/payjoin/rust-payjoin/pull/1376)
- Document OHTTP relay random selection guidance by @bc1cindy in [#1380](https://github.com/payjoin/rust-payjoin/pull/1380)
- Ensure random relay selection with fixed ohttp-keys config by @benalleng in [#1390](https://github.com/payjoin/rust-payjoin/pull/1390)
- Use official bitcoind-async-client release with mainnet and testnet support by @benalleng in [#1441](https://github.com/payjoin/rust-payjoin/pull/1441)
- Only set max_fee_rate when configured in v2 by @codaMW in [#1490](https://github.com/payjoin/rust-payjoin/pull/1490)
- Fix send success log error and order by @Arowolokehinde in [#1498](https://github.com/payjoin/rust-payjoin/pull/1498)
- Fix mailroom reject post requests over capacity by @va-an in [#1509](https://github.com/payjoin/rust-payjoin/pull/1509)
- Fix resume succeeding prematurely by @zealsham in [#1573](https://github.com/payjoin/rust-payjoin/pull/1573)
- Stabilize 1.0 errors by carving out errors used in state machine control flow by @DanGould in [#1602](https://github.com/payjoin/rust-payjoin/pull/1602)
- Improve error when config file is missing by @benalleng in [#1632](https://github.com/payjoin/rust-payjoin/pull/1632)
- Rename Monitor method by @spacebear21 in [#1661](https://github.com/payjoin/rust-payjoin/pull/1661)
- Fix spelling mistakes by @chavic in [#1665](https://github.com/payjoin/rust-payjoin/pull/1665)
- Add directory fallback behavior by @benalleng in [#1695](https://github.com/payjoin/rust-payjoin/pull/1695)
- Cli cancel UX by @benalleng in [#1700](https://github.com/payjoin/rust-payjoin/pull/1700)
- Look up RK instead of looping by @benalleng in [#1706](https://github.com/payjoin/rust-payjoin/pull/1706)
- Cleanup readmes for 1.0 by @benalleng in [#1727](https://github.com/payjoin/rust-payjoin/pull/1727)
- Consume self in Monitor check_for_transaction by @xstoicunicornx in [#1729](https://github.com/payjoin/rust-payjoin/pull/1729)
- Cli Refactor by @xstoicunicornx in [#1737](https://github.com/payjoin/rust-payjoin/pull/1737)

## 0.2.0

- Support sender and receiver being generic over their typestate ([#728](https://github.com/payjoin/rust-payjoin/pull/728), [#719](https://github.com/payjoin/rust-payjoin/pull/719))
- Remove existing persistence strategy and replace with new SessionPersister trait ([#789](https://github.com/payjoin/rust-payjoin/pull/789), [#750](https://github.com/payjoin/rust-payjoin/pull/750))
- Update references to BIP-77 ([#733](https://github.com/payjoin/rust-payjoin/pull/733))
- Rename RelayState to RelayManager for clarity ([#727](https://github.com/payjoin/rust-payjoin/pull/727))
- Refactor config to use proc macros over builder ([#703](https://github.com/payjoin/rust-payjoin/pull/703))
- Create fallback ohttp-relay logic for payjoin-cli ([#607](https://github.com/payjoin/rust-payjoin/pull/607))
- Separate v2 cli logic into mod and ohttp components ([#714](https://github.com/payjoin/rust-payjoin/pull/714))
- Update Nigiri instructions ([#691](https://github.com/payjoin/rust-payjoin/pull/691), [#682](https://github.com/payjoin/rust-payjoin/pull/682))
- Dedupe ImplementationError ([#669](https://github.com/payjoin/rust-payjoin/pull/669))
- Add Quick Start, Configuration, Reference to CLI README ([#624](https://github.com/payjoin/rust-payjoin/pull/624))

## 0.1.0

- Bump payjoin to 0.23.0 with stable wire protocol
- Allow mixed input scripts [#367](https://github.com/payjoin/rust-payjoin/pull/367) [#505](https://github.com/payjoin/rust-payjoin/pull/505)
- Fix bug to propagate missing config parameter or argument error [#441](https://github.com/payjoin/rust-payjoin/pull/441)
- Don't pause between long polling requests [#463](https://github.com/payjoin/rust-payjoin/pull/463)
- Hide danger-local-https feature with \_ prefix [#423](https://github.com/payjoin/rust-payjoin/pull/423)
- Allow specifying a max-feerate for receivers [#332](https://github.com/payjoin/rust-payjoin/pull/332)
- Fix e2e tests and coverage reporting [#443](https://github.com/payjoin/rust-payjoin/pull/443) [#497](https://github.com/payjoin/rust-payjoin/pull/497) [#532](https://github.com/payjoin/rust-payjoin/pull/532)
- Handle recoverable receiver errors by replying to sender with error response [#474](https://github.com/payjoin/rust-payjoin/pull/474) [#526](https://github.com/payjoin/rust-payjoin/pull/526) [#534](https://github.com/payjoin/rust-payjoin/pull/534)
- Make config.toml hierarchical [#538](https://github.com/payjoin/rust-payjoin/pull/538)
- Make v1/v2 features additive [#538](https://github.com/payjoin/rust-payjoin/pull/538)

## 0.0.9-alpha

- Make backwards-compatible v2 to v1 sends possible
- Bump payjoin to v0.20.0

## 0.0.8-alpha

This release attempts to stabilize the Payjoin V2 Bitcoin URI format. That includes placing v2-specific parameters in the URI's pj parameter's fragment and including the exp expiration parameter.

- Update to `payjoin-0.19.0`
  - Error if send or receive session expires with `exp` parameter [#299](https://github.com/payjoin/rust-payjoin/pull/299)
  - Encode `&ohttp=` and `&exp=` parameters in the `&pj=` URL as a fragment instead of as URI params [#298](https://github.com/payjoin/rust-payjoin/pull/298)
  - Allow receivers to make payjoins out of sweep transactions [#259](https://github.com/payjoin/rust-payjoin/pull/259)

## 0.0.7-alpha

- Resume multiple payjoins easily with the `resume` subcommand. A repeat `send`
  subcommand will also resume an existing session ([#283](https://github.com/payjoin/rust-payjoin/pull/283))
- Normalize dash-separated long args ([#295](https://github.com/payjoin/rust-payjoin/pull/295))
- Use sled database. Old .json storage files will no longer be read and should be deleted.
- read Network::from_core_arg ([#304](https://github.com/payjoin/rust-payjoin/pull/304))
- Don't needlessly substitute outputs for v2 receivers ([#277](https://github.com/payjoin/rust-payjoin/pull/277))
- Print instructions and info on interrupt ([#303](https://github.com/payjoin/rust-payjoin/pull/303))

### Contributors:

@DanGould, @grizznaut, @thebrandonlucas

## 0.0.6-alpha

- fetch ohttp keys from `payjoin/io` feature
- add example.config.toml
- Rename config.toml & CLI argument field pj_host to port (#253)
- add `--version` & `-V` CLI arguments
- replace dependency on `ureq` with `reqwest`
- Unify `pj_host`, `--host-port` arguments to `port` for v1 receivers
- remove `sub_only` CLI argument and config option
- Include more verbose context when bitcoind fails (#251)
- Use `*rpcpassword` instead of `*rpcpass` config and option to match bitcoind
- Test with JoinMarket
- respect `disableoutputsubstitution` send parameter
- depend on `payjoin-0.16.0`
- separate V1 `pj_endpoint` and V2 `pj_directory` config params / cli arguments

Contributors:

@jbesraa, @grizznaut, @thebrandonlucas, @DanGould

## 0.0.5-alpha

- fetch ohttp keys through CONNECT tunnel (#194) instead of manual configuration
- Name payjoin-directory and OHTTP relay according to BIP 77 (#203)

## 0.0.4-alpha

- Remove annoying duplicate code in tests. (#197)
- Refactor payjoin-cli v1, v2 features into modules (#198)
- Parse AppConfig types when they're passed (#195)
- Use spec OHTTP media types (#160)
- Handle ResponseError version-unsupported variant supported field (#165)

## 0.0.3-alpha

- Parse `WellKnownError` `ResponseError` from receivers (#120)
- Show OHTTP Config issue was unclear (#153)
- Better compatibility for `receive` on taproot wallets (#147)

## 0.0.2-alpha

- New `v2` oblivious, asynchronous, serverless payjoin support

## 0.0.1-alpha

- Release initial payjoin-cli to send and receive payjoin from bitcoind
