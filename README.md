# psbt-guard

Verify a PSBT against your wallet before signing it.

A `no_std` Rust library with no I/O, so every signer can share the same checks instead of reimplementing them. They are tested against the attack PSBTs of Krux and SeedSigner.

A signer signs transactions built by a computer it can't trust. That computer can mark an attacker's output as your change, or lie about input amounts to hide the fee. `psbt-guard` takes the PSBT and your wallet, works out what the transaction really does, and only signs what it has verified.

```text
Wallet::new(descriptor, network) ─▶ Wallet
analyze(psbt bytes, &Wallet)     ─▶ Analysis { summary, violations, concerns }
```

Why it exists and how it works: [docs/design.md](docs/design.md).

> **Status:** early: single-sig P2WPKH on test networks, no signing yet. The API may change in any `0.0.x` release.

## Try it

The `summary` example prints what a PSBT does, checked against a wallet. The repository has three PSBTs made with Bitcoin Core on regtest:

```sh
git clone https://github.com/eoSalinas/psbt-guard && cd psbt-guard
f=crates/psbt-guard/tests/fixtures/regtest
cargo run --example summary -- $f/fake-change.psbt "$(cat $f/wallet.descriptor)"
```

```
Outputs
  #0         0.80000000 BTC  spend             bcrt1qnj5y2ntu7k0wt6yxv6fw50hl9s9z2md0qjd0yk
  #1         0.29999584 BTC  spend             bcrt1qxakn0uurjrn3zv5zd03asgelgm9delvldpd006
...
Findings
  refuse  Output #1 claims to be your change, but it doesn't pay your wallet.

REFUSED: don't sign this PSBT.
```

`simple-send.psbt` and `with-change.psbt` are accepted. The example takes any PSBT, binary or base64, and a `wpkh` descriptor with a key origin, on regtest.

## Get involved

Building or auditing a signer? Tell us what you need in the [roadmap](https://github.com/eoSalinas/psbt-guard/issues/6).

Want to know when it's usable? Watch its releases.
