# psbt-guard

Verify a PSBT against your wallet before signing it.

A `no_std` Rust library with no I/O, so every signer can share the same checks instead of reimplementing them. They are tested against the attack PSBTs of Krux and SeedSigner.

A signer signs transactions built by a computer it can't trust. That computer can mark an attacker's output as your change, or lie about input amounts to hide the fee. `psbt-guard` takes the PSBT and your wallet, works out what the transaction really does, and only signs what it has verified.

```text
Wallet::new(descriptor, network)        ─▶ Wallet
analyze(psbt bytes, &Wallet, &Policy)   ─▶ Analysis { summary, violations, concerns }
analysis.approve(&acks)                 ─▶ ApprovedPsbt, or Blocked with the findings
sign(ApprovedPsbt, &root key, aux_rand) ─▶ the PSBT with your signatures
```

Why it exists and how it works: [docs/design.md](docs/design.md).

> **Status:** early: single-sig P2WPKH, P2SH-P2WPKH and Taproot key-path on test networks. The API may change in any `0.0.x` release.

## Try it

The `summary` example prints what a PSBT does, checked against a wallet. The repository has three PSBTs made with Bitcoin Core on regtest:

```sh
git clone https://github.com/eoSalinas/psbt-guard && cd psbt-guard
f=crates/psbt-guard/tests/fixtures/regtest
cargo run --example summary -- $f/fake-change.psbt "$(cat $f/wallet.descriptor)"
```

```
Outputs
  #0         0.80000000 BTC  spend             bcrt1qqfkzfzc2cmlsurunf0tsva9kc3z82taxdhwy9s
  #1         0.29999584 BTC  spend             bcrt1qwajt0kn3w6ugkyrfp42k9p5cxwu8uc7t8c3tmx
...
Findings
  refuse  Output #1 claims to be your change, but it doesn't pay your wallet.

REFUSED: don't sign this PSBT.
```

`simple-send.psbt` and `with-change.psbt` are accepted. The example takes any PSBT, binary or base64, and a `wpkh`, `sh(wpkh)` or `tr` descriptor with a key origin, on regtest.

Add the wallet's root key and the example also signs what it approved, printing the signed PSBT in base64. The fixtures' wallet is the BIP84 test mnemonic, so its root key is a private key the whole world knows: never send real funds to it, and never put a real root key in a file or on the command line.

```sh
cargo run --example summary -- $f/with-change.psbt "$(cat $f/wallet.descriptor)" "$(cat $f/wallet.tprv)"
```

The fake change is still refused, and nothing is signed.

## Get involved

Building or auditing a signer? Tell us what you need in the [roadmap](https://github.com/eoSalinas/psbt-guard/issues/6).

Want to know when it's usable? Watch its releases.
