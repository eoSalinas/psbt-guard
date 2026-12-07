# psbt-guard

Verify a PSBT against your wallet before signing it.

A signer can't trust the computer that builds its transactions. `psbt-guard` works out what a PSBT really does and only signs what it has verified: a `no_std` Rust library, so every signer can share the same checks instead of reimplementing them.

> **Status:** early. On `main`, `analyze()` verifies single-sig P2WPKH PSBTs on test networks: it proves which inputs are yours, refuses change that isn't yours and computes the fee. It doesn't sign yet, and the API may change in any `0.0.x` release. Version 0.0.1 on crates.io only reserves the name; 0.0.2 will be the first release with these checks.

Why it exists and how it works: [docs/design.md](docs/design.md).

Building or auditing a signer? Tell us what you need in the [roadmap](https://github.com/eoSalinas/psbt-guard/issues/6).

Want to know when it's usable? Watch its releases.
