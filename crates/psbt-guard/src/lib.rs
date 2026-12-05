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
//! ```text
//! Wallet::new(descriptor, network) ─▶ Wallet
//! analyze(psbt bytes, &Wallet)     ─▶ Analysis { summary, violations, concerns }
//! ```
//!
//! Status: early design. The types are defined; the analysis is not
//! implemented yet.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

/// The `bitcoin` crate this API is built on, re-exported so callers use the
/// same version for [`Amount`](bitcoin::Amount), [`ScriptBuf`](bitcoin::ScriptBuf)
/// and [`Network`](bitcoin::Network).
pub use bitcoin;

mod analysis;
mod finding;
mod wallet;

pub use analysis::{AmountStatus, Analysis, Input, Output, OutputKind, Summary};
pub use finding::{Concern, Severity, Violation};
pub use wallet::{Wallet, WalletError};

/// Analyses a PSBT against a wallet and reports what it really does.
///
/// Takes the raw PSBT bytes, not a parsed `Psbt`: parsing is the first
/// defence against hostile input, so it happens inside the crate, covered by
/// its tests and fuzzing. A PSBT that doesn't parse is reported as
/// [`Violation::Malformed`], not as an error.
///
/// Never stops at the first problem: every finding is returned, so the
/// signer can show all of them.
///
/// # Panics
///
/// Not implemented yet: always panics. Once implemented, it never panics on
/// any input.
pub fn analyze(psbt: &[u8], wallet: &Wallet) -> Analysis {
    let _ = (psbt, wallet);
    todo!("verify inputs (#12), classify outputs (#13), compute the fee (#14)")
}
