# psbt-guard

Verify a PSBT against your wallet before signing it.

A signer receives transactions built by a computer it cannot trust. That computer can mark an attacker's output as change, hide an absurd fee, or request a dangerous sighash. `psbt-guard` takes the PSBT and the wallet, works out what the transaction really does, and only signs what it has verified.

Every air-gapped signer reimplements this logic today. `psbt-guard` is a reusable, `no_std` Rust library for it, so any signer can use the same audited checks.

> **Status:** early design. Nothing is usable yet. Version 0.0.1 on crates.io is a placeholder that reserves the name; the first usable release will be 0.1.0.

## Goals

- **Verify before signing.** Prove which inputs are ours, which outputs are change, what the fee is, and refuse what can't be proven.
- **`no_std` from day one.** Runs on bare-metal microcontrollers. CI builds for a target without `std`.
- **Pure.** No I/O, no randomness, no clock. Transport, storage and UI belong to the signer using it.

If it doesn't protect a PSBT, it doesn't belong in `psbt-guard`.

## Design

The decisions behind `psbt-guard`, and why they were made: [docs/design.md](docs/design.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this crate by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
