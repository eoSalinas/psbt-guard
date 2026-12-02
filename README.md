# psbt-guard

Verify a PSBT against your wallet before signing it.

A signer can't trust the computer that builds its transactions. `psbt-guard` works out what a PSBT really does and only signs what it has verified: a `no_std` Rust library, so every signer can share the same checks instead of reimplementing them.

> **Status:** early design. Nothing is usable yet. Version 0.0.1 on crates.io is a placeholder that reserves the name; the first usable release will be 0.1.0.

Why it exists and how it will work: [docs/design.md](docs/design.md).

Like the idea? Give it a star. Want to know when it's usable? Watch its releases.

Building or auditing a signer? Tell us what you need in the [roadmap](https://github.com/eoSalinas/psbt-guard/issues/6).
