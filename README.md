# psbt-guard

Verify a PSBT against your wallet before signing it.

A signer can't trust the computer that builds its transactions. `psbt-guard` works out what a PSBT really does and only signs what it has verified: a `no_std` Rust library, so every signer can share the same checks instead of reimplementing them.

> **Status:** early design. Nothing is usable yet. Version 0.0.1 on crates.io is a placeholder that reserves the name; the first usable release will be 0.1.0.

Why it exists and how it will work: [docs/design.md](docs/design.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this crate by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
