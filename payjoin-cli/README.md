# Payjoin CLI

A command-line payjoin client for [Bitcoin Core](https://github.com/bitcoin/bitcoin?tab=readme-ov-file) in Rust

`payjoin-cli` is the reference implementation for the payjoin protocol, written using the [Payjoin Dev Kit](https://payjoindevkit.org).

It enables sending and receiving [BIP 78 Payjoin
(v1)](https://github.com/bitcoin/bips/blob/master/bip-0078.mediawiki) and
[BIP 77 Async Payjoin (v2)](https://github.com/bitcoin/bips/blob/master/bip-0077.md)
transactions via `bitcoind`. By default it supports Payjoin v2, which is
backwards compatible with v1. Enable the `v1` feature to disable Payjoin v2 to
send and receive using only v1.

This tool supports bitcoin core versions 29.0 and above as we depend on [bitcoind-async-client](https://github.com/alpenlabs/bitcoind-async-client) for our bitcoin client API.

While this code and design have had significant testing, it is still alpha-quality experimental software. Use at your own risk.

Independent audit is welcome.

## Quick Start

Here's a minimal payjoin example using `payjoin-cli` with the `v2` feature connected to `bitcoind` on [regtest](https://developer.bitcoin.org/examples/testing.html#regtest-mode). This example uses [`nigiri`](https://github.com/vulpemventures/nigiri) to setup a regtest environment.

Payjoin `v2` allows for transactions to be completed asynchronously. Thus the sender and receiver do not need to be online at the same time to payjoin. Learn more about how `v2` works [here](https://payjoin.org/docs/how-it-works/payjoin-v2-bip-77).

To get started, install `nigiri` and [`docker`](https://www.docker.com/get-started). Payjoin requires the sender and receiver each to have spendable [UTXOs](https://www.unchained.com/blog/what-is-a-utxo-bitcoin), so we'll create two wallets and fund each.

```sh
# Download nigiri and check that installation has succeeded.
curl https://getnigiri.vulpem.com | bash
nigiri --version

# Create two regtest wallets.
nigiri rpc createwallet sender
nigiri rpc createwallet receiver

# We need 101 blocks for the UTXOs to be spendable due to the coinbase maturity requirement.
nigiri rpc generatetoaddress 101 $(nigiri rpc -rpcwallet=sender getnewaddress)
nigiri rpc generatetoaddress 101 $(nigiri rpc -rpcwallet=receiver getnewaddress)

# Check the balances before doing a Payjoin transaction.
nigiri rpc -rpcwallet=sender getbalance
nigiri rpc -rpcwallet=receiver getbalance
```

Great! Our wallets are setup. Now let's do an async payjoin.

### Install `payjoin-cli`

The following command will install the most recent version of payjoin-cli. See the crates.io page [here](https://crates.io/crates/payjoin-cli).

```sh
cargo install payjoin-cli
```

Optionally, you can install a specific version by setting the `--version` flag in the command.

Next, create a directory for the sender & receiver and create a file called `config.toml` for each. This file provides the information required for `payjoin-cli` to connect to your node and, for `v2`, to know which Payjoin Directory and OHTTP Relay to use.

When running commands, `payjoin-cli` will read the `config.toml` file which is in the current working directory.

```sh
mkdir sender receiver
touch sender/config.toml receiver/config.toml
```

Edit the `config.toml` files.

#### `sender/config.toml`

```toml
# Nigiri uses the following RPC credentials
[bitcoind]
rpcuser = "admin1"
rpcpassword = "123"
rpchost = "http://localhost:18443/wallet/sender"

# For v2, payjoin directories and OHTTP relays. These are the defaults, the
# operators listed at https://payjoin.org/mailroom, so this section is optional.
[v2]
pj_directories = ["https://pj.pow.plan-b.foundation", "https://payjoin.lab.vinteum.org", "https://pj.bobspacebkk.com"]
ohttp_relays = ["https://pj.pow.plan-b.foundation", "https://payjoin.lab.vinteum.org", "https://pj.bobspacebkk.com"]
```

#### `receiver/config.toml`

```toml
# Nigiri uses the following RPC credentials
[bitcoind]
rpcuser = "admin1"
rpcpassword = "123"
rpchost = "http://localhost:18443/wallet/receiver"

# For v2, payjoin directories and OHTTP relays. These are the defaults, the
# operators listed at https://payjoin.org/mailroom, so this section is optional.
[v2]
pj_directories = ["https://pj.pow.plan-b.foundation", "https://payjoin.lab.vinteum.org", "https://pj.bobspacebkk.com"]
ohttp_relays = ["https://pj.pow.plan-b.foundation", "https://payjoin.lab.vinteum.org", "https://pj.bobspacebkk.com"]
```

Now, the receiver must generate an address to receive the payment. The format is:

```sh
payjoin-cli receive <AMOUNT_SATS>
```

For example, to receive 10000 sats from our top-level directory:

```sh
receiver/payjoin-cli receive 10000
```

This will output a [bitcoin URI](https://github.com/bitcoin/bips/blob/master/bip-0021.mediawiki) containing the receiver's address, amount, payjoin directory, and other session information the client needs. For example:

```sh
bitcoin:tb1qfttmt4z68cfyn2z25t3dusp03rq6gxrucfxs5a?amount=0.0001&pj=HTTPS://PJ.POW.PLAN-B.FOUNDATION/EUQKYLU92GC6U%23RK1QFWVXS2LQ2VD4T6DUMQ0F4RZQ5NL9GM0EFWVHJZ9L796L20Z7SL3J+OH1QYP87E2AVMDKXDTU6R25WCPQ5ZUF02XHNPA65JMD8ZA2W4YRQN6UUWG+EX1SRKRV6C
```

Note that the session can be paused by pressing `Ctrl+C`. The receiver can come back online and resume the session by running `payjoin-cli resume` again, and the sender may do a `send` against it while the receiver is offline.

### Send a Payjoin

Now, let's send the payjoin. Here is an example format:

```sh
payjoin-cli send <BIP21> --fee-rate <FEE_SAT_PER_VB>
```

Where `<BIP21>` is the BIP21 URL containing the receiver's address, amount, payjoin directory, and OHTTP relay. Using the example from above:

```sh
sender/payjoin-cli send "bitcoin:tb1qfttmt4z68cfyn2z25t3dusp03rq6gxrucfxs5a?amount=0.0001&pj=HTTPS://PJ.POW.PLAN-B.FOUNDATION/EUQKYLU92GC6U%23RK1QFWVXS2LQ2VD4T6DUMQ0F4RZQ5NL9GM0EFWVHJZ9L796L20Z7SL3J+OH1QYP87E2AVMDKXDTU6R25WCPQ5ZUF02XHNPA65JMD8ZA2W4YRQN6UUWG+EX1SRKRV6C" --fee-rate 1
```

Congratulations! You've completed a version 2 payjoin, which can be used for cheaper, more efficient, and more private on-chain payments. Additionally, because we're using `v2`, the sender and receiver don't need to be online at the same time to do the payjoin.

## Configuration

Config options can be passed from the command line, or manually edited in a `config.toml` file within the directory you run `payjoin-cli` from.

See the
[example.config.toml](https://github.com/payjoin/rust-payjoin/blob/fde867b93ede767c9a50913432a73782a94ef40b/payjoin-cli/example.config.toml)
for inspiration.

### Asynchronous Operation

Sender and receiver state is saved to a database in the directory from which `payjoin-cli` is run, called `payjoin.sqlite`. Once a send or receive session is started, it may resume using the `resume` argument if prior payjoin sessions have not yet complete.

### OHTTP relays

Each v2 request goes to one of the configured `ohttp_relays`, picked at random. If that relay fails, `payjoin-cli` tries the others in random order. When every relay has failed, it stops the session and tells you to try again later with `payjoin-cli resume`. The database counts the successes and failures of each relay. A request succeeds when the relay returns OHTTP keys or a reply that passes OHTTP decryption, which a relay cannot forge, whether the session accepts the reply or rejects it. A request fails on a connection error, an HTTP error status, no complete answer within 60 seconds, or 10 seconds for a key fetch, an unreadable response, a response longer than an OHTTP response can be, or a reply that fails OHTTP decryption, and the next relay is tried. A reply that passes OHTTP decryption came from the directory, so when the session rejects it as transient, `payjoin-cli` stops the session the same way instead of trying the other relays. OHTTP keys from an `https` directory come through a TLS tunnel the relay cannot change, so when the directory answers with an error or keys that do not decode, the relay counts as successful and `payjoin-cli` gives up on that directory instead of trying the other relays. Run `payjoin-cli relay-stats` to see the counts, and consider removing a relay that fails much more often than the rest. When every relay fails at once, the cause is more likely your network connection or the directory than the relays. The 60 second limit leaves room for the 30 seconds BIP 77 says a directory should hold a poll on an empty mailbox.

A session never uses a relay under the same registrable domain as its directory, because an operator running both would see your IP address and your mailbox. The domain is the last two labels of the host name, so `pj.example.com` and `relay.example.com` count as one operator. Under a two-label public suffix like `co.uk` this also counts different operators as one, so `relay.a.co.uk` is never paired with `pj.b.co.uk`. A receiver only picks a directory that has a relay under another domain, and a sender whose Payjoin URI names a directory under the domain of every configured relay fails with an error naming that domain. Hosts without such a domain, like `localhost` or an IP address, are exempt.

## Usage

Get a list of commands and options:

```sh
payjoin-cli --help
```

or with a subcommand e.g.

```sh
payjoin-cli send --help
```
