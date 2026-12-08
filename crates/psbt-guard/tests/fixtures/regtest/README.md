# Regtest fixtures

PSBTs built by Bitcoin Core for a single-sig P2WPKH wallet, so the tests check
the crate against the reference implementation and not only against our own
reading of BIP174. `tests/regtest.rs` runs each one through `analyze()`.

| File | What it is | Expected result |
|---|---|---|
| `simple-send.psbt` | One input, its whole amount to an external address minus the fee; no change | One `Spend`, verified fee |
| `with-change.psbt` | Two inputs, an external payment at output 0 and change at output 1 | One `Spend`, one `Change`, verified fee |
| `fake-change.psbt` | `with-change`, with output 1 paying an attacker while keeping our change derivation path | `Violation::FakeChange { output: 1 }`, both outputs `Spend` |
| `simple-send.core-signed.psbt`, `with-change.core-signed.psbt` | The same PSBTs signed by Core with the wallet's root key, not finalized | `sign()` produces the same `partial_sigs`, byte for byte |
| `wallet.descriptor` | The wallet's public descriptor, in the multipath form `Wallet::new` accepts | |
| `wallet.tprv` | The wallet's root private key, for `sign()`. A private key everyone knows (the BIP84 test mnemonic): never send real funds to it | |

The wallet is the BIP84 test vector mnemonic (`abandon` ×11 `about`) at
`m/84'/1'/0'`, fingerprint `73c5da0a`. Core's `listdescriptors` prints the
receive (`/0/*`) and change (`/1/*`) descriptors separately; the script joins
them into `/<0;1>/*`.

## Generating

```sh
crates/psbt-guard/tests/fixtures/regtest/generate.sh
```

It needs `bitcoind`, `bitcoin-cli`, `jq` and `cargo`. It starts a throwaway
regtest node in a temporary directory, so re-running it only overwrites the
files here; their txids change on every run. CI doesn't run it: the files are
committed.

`fake-change.psbt` comes from `cargo xtask fake-change`, since Core has no RPC
to edit a PSBT. The `.core-signed.psbt` files come from `walletprocesspsbt`
with `sighashtype=ALL` and `finalize=false`, so the signatures stay in
`partial_sigs`.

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
- **Change index.** Core reserves a change address on every funding call,
  even when the transaction has no change, so the change in `with-change` is
  not at index 0. The test accepts any change index.
