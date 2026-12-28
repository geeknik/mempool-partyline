# Security limitations

**Experimental and unmaintained.** No version is supported for private
communication or use with real funds. These notes describe revision `d9ce123`.

## Message retention and identity

A confirmed transaction records the encrypted payload in the public blockchain.
Observers can also save unconfirmed transactions. Expiring a message in the
client cannot delete either copy. Transaction history can link activity across
messages. See [Bitcoin's privacy guide](https://bitcoin.org/en/protect-your-privacy).

## Key handling

The [CLI](../partyline/cli.py) and [terminal interface](../partyline/ui/tui.py)
derive the sending key from a nickname. A nickname is public information.
Neither send path establishes a shared secret through the handshake module.
Do not rely on confidentiality or forward secrecy.

## Wallet safety

The [sender](../partyline/transport/send.py) describes its fee rate in sat/vB
but passes it as `feeRate`, which Bitcoin Core interprets as BTC/kvB. The same
number represents a rate 100,000 times higher in those units. This is a code
review finding. No fee was paid or transaction broadcast during the review.

See the [Bitcoin Core funding RPC documentation](https://bitcoincore.org/en/doc/30.0.0/rpc/rawtransactions/fundrawtransaction/)
and the [project security policy](../.github/SECURITY.md).
