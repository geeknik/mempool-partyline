# Mempool Partyline

> [!WARNING]
> **Experimental and unmaintained.** Do not use this software for sensitive
> communications or connect it to a wallet holding real funds.

Mempool Partyline explored whether two people could exchange encrypted messages
by watching Bitcoin transactions in the mempool. The repository preserves the
Python prototype, terminal interface, protocol experiments, and tests for study.

## Why development stopped

A transaction can leave the mempool because a miner included it in a block.
When that happens, the data in its `OP_RETURN` output becomes part of the public
blockchain. A local message timer cannot erase it. The design therefore cannot
promise disappearing messages or anonymity.

## Where the prototype stopped

The review of `d9ce123` found no working end-to-end messaging path.

- **Sending** failed before contacting Bitcoin Core. In an offline check, a
  one-character message produced a 297-byte envelope. The application caps it
  at 80 bytes.
- **Listening** with `--listen` printed help and exited. The polling fallback
  returns no transactions.
- **Setup** with `--setup` displayed the nickname and exited without configuring
  a node.

The unit tests passed, but the CLI send test replaces the sender with a mock.
The review did not broadcast a transaction or test a live Bitcoin node.

See the [security limitations](docs/SECURITY.md) for details on key handling
and transaction fees. The [v1 to v2 migration guide](docs/MIGRATION.md) is
retained as a historical design document.

## License

[MIT](LICENSE)
