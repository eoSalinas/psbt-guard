# Regtest fixtures

PSBTs built by Bitcoin Core for single-sig P2WPKH, P2SH-P2WPKH and Taproot wallets, so the tests check
the crate against the reference implementation and not only against our own
reading of BIP174. `tests/regtest.rs` runs each one through `analyze()`.

| File | What it is | Expected result |
|---|---|---|
| `simple-send.psbt` | One input, its whole amount to an external address minus the fee; no change | One `Spend`, verified fee |
| `with-change.psbt` | Two inputs, an external payment at output 0 and change at output 1 | One `Spend`, one `Change`, verified fee |
| `fake-change.psbt` | `with-change`, with output 1 paying an attacker while keeping our change derivation path | `Violation::FakeChange { output: 1 }`, both outputs `Spend` |
| `simple-send.core-signed.psbt`, `with-change.core-signed.psbt` | The same PSBTs signed by Core with the wallet's root key, not finalized | `sign()` produces the same `partial_sigs`, byte for byte |
| `sh-wpkh-simple-send.psbt`, `sh-wpkh-with-change.psbt`, `sh-wpkh-fake-change.psbt` | The same three, for the P2SH-P2WPKH wallet | The same results |
| `sh-wpkh-simple-send.core-signed.psbt`, `sh-wpkh-with-change.core-signed.psbt` | The P2SH-P2WPKH PSBTs signed by Core, not finalized | `sign()` produces the same `partial_sigs`, byte for byte |
| `tr-simple-send.psbt`, `tr-with-change.psbt`, `tr-fake-change.psbt` | The same three, for the Taproot wallet | The same results |
| `tr-simple-send.core-signed.psbt`, `tr-with-change.core-signed.psbt` | The Taproot PSBTs signed by Core, not finalized | Core's `tap_key_sig` and `sign()`'s both verify over the sighash the test computes |
| `wallet.descriptor` | The wallet's public descriptor, in the multipath form `Wallet::new` accepts | |
| `sh-wpkh-wallet.descriptor`, `tr-wallet.descriptor` | The P2SH-P2WPKH and Taproot wallets', in the same form | |
| `wallet.tprv` | The wallet's root private key, for `sign()`. A private key everyone knows (the BIP84 test mnemonic): never send real funds to it | |

The wallet is the BIP84 test vector mnemonic (`abandon` ×11 `about`) at
`m/84'/1'/0'`, fingerprint `73c5da0a`. The P2SH-P2WPKH wallet is the same
root key at `m/49'/1'/0'` (BIP49), and the Taproot wallet at `m/86'/1'/0'`
(BIP86). Core's `listdescriptors` prints the
receive (`/0/*`) and change (`/1/*`) descriptors separately; the script joins
them into `/<0;1>/*`.

## Generating

```sh
crates/psbt-guard/tests/fixtures/regtest/generate.sh [wpkh] [sh-wpkh] [tr]
```

It needs `bitcoind`, `bitcoin-cli`, `jq` and `cargo`. It starts a throwaway
regtest node in a temporary directory, so re-running it only overwrites the
files here; their txids change on every run. CI doesn't run it: the files are
committed.

`fake-change.psbt` comes from `cargo xtask fake-change`, since Core has no RPC
to edit a PSBT. The `.core-signed.psbt` files come from `walletprocesspsbt`
with `finalize=false`, so the signatures stay in `partial_sigs` or
`tap_key_sig`, and `sighashtype=ALL` (P2WPKH and P2SH-P2WPKH) or `DEFAULT`
(Taproot).

The script also signs each clean PSBT with `sign()`, through the `summary`
example, finalizes it with `finalizepsbt` and checks that
`testmempoolaccept` allows it, so Core accepts what the crate signs.

With no arguments, a run regenerates every wallet's files; name the
wallets to regenerate only theirs. The P2WPKH files in the repository are
from the first run.

## What Core produced

Generated with Bitcoin Core v32.1.0.

- **PSBT version.** Core v32 builds version 2 PSBTs (BIP370) by default. The
  `bitcoin` crate 0.32 reads only version 0, so the script asks for
  `psbt_version=0`.
- **`non_witness_utxo`.** Core filled it on every input, along with
  `witness_utxo`, so every amount is proven by its previous transaction and
  the tests exercise the proven path, not the BIP143 single-unproven one.
- **Signatures.** Core signs with RFC 6979 nonces and grinds for a low R,
  as `sign()` does, so the signatures are deterministic and identical: the
  test compares them byte for byte instead of only verifying them.
- **P2SH-P2WPKH inputs.** Core filled `non_witness_utxo` and the
  `redeem_script` on every input, and the `redeem_script` on the change
  output, so the crate checks each against the proven key. Signatures are
  the same as for P2WPKH, over the P2WPKH script code (BIP143).
- **Taproot inputs.** Core leaves `non_witness_utxo` out of Taproot inputs
  and gives only `witness_utxo`, which is enough there: a BIP341 signature
  commits to every input's amount. The `tr-with-change` fixture exercises
  that rule with two inputs.
- **Taproot signatures.** Core signs with fresh auxiliary randomness
  (BIP340), so its signatures differ from `sign()`'s on every run. The test
  verifies both instead of comparing them.
- **Change index.** Core reserves a change address on every funding call,
  even when the transaction has no change, so the change in `with-change` is
  not at index 0. The test accepts any change index.
