//! Verify a PSBT against your wallet before signing it.
//!
//! A signer receives transactions built by a computer it cannot trust. That
//! computer can mark an attacker's output as change, hide an absurd fee, or
//! request a dangerous sighash. `psbt-guard` takes the PSBT and the wallet,
//! works out what the transaction really does, and only signs what it has
//! verified.
//!
//! The crate is `no_std` and has no I/O, randomness or clock: bytes and data
//! go in, a decision and data come out.
//!
//! Status: early design. Nothing is usable yet.

#![no_std]
#![forbid(unsafe_code)]
