//! Verify a PSBT against your wallet before signing it.
//!
//! A signer signs transactions built by a computer it can't trust. That
//! computer can mark an attacker's output as your change, or lie about input
//! amounts to hide the fee. `psbt-guard` takes the PSBT and your wallet,
//! works out what the transaction really does, and only signs what it has
//! verified.
//!
//! The crate is `no_std` and has no I/O, randomness or clock: bytes and data
//! go in, a decision and data come out.
//!
//! ```text
//! Wallet::new(descriptor, network)      ─▶ Wallet
//! analyze(psbt bytes, &Wallet, &Policy) ─▶ Analysis { summary, violations, concerns }
//! analysis.approve(&acks)               ─▶ ApprovedPsbt, or Blocked with the findings
//! sign(ApprovedPsbt, &master, aux_rand) ─▶ the PSBT with our signatures
//! ```
//!
//! Status: early. [`analyze`] verifies single-sig P2WPKH, P2SH-P2WPKH and
//! Taproot key-path PSBTs on test networks; the API may change in any
//! `0.0.x` release.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

/// The `bitcoin` crate this API is built on, re-exported so callers use the
/// same version for [`Amount`](bitcoin::Amount), [`ScriptBuf`](bitcoin::ScriptBuf)
/// and [`Network`](bitcoin::Network).
pub use bitcoin;

mod analysis;
mod approval;
mod fee;
mod finding;
mod inputs;
mod outputs;
mod policy;
mod sign;
mod wallet;

#[cfg(test)]
mod testing;

pub use analysis::{AmountCheck, Analysis, Input, Output, OutputKind, Summary};
pub use approval::{ApprovedPsbt, Blocked};
pub use finding::{Concern, FeeBasis, Severity, Violation};
pub use policy::Policy;
pub use sign::{SignError, sign};
pub use wallet::{Wallet, WalletError};

use analysis::Verified;
use bitcoin::secp256k1::Secp256k1;
use finding::Findings;

/// Analyses a PSBT against a wallet and reports what it really does.
///
/// Each concern found gets the severity `policy` gives it; violations
/// always refuse.
///
/// Takes the raw PSBT bytes, not a parsed `Psbt`: parsing is the first
/// defence against hostile input, so it happens inside the crate, covered by
/// its tests and fuzzing. A PSBT that doesn't parse is reported as
/// [`Violation::Malformed`], not as an error.
///
/// Never stops at the first problem: every finding is returned, so the
/// signer can show all of them.
///
/// # Example
///
/// ```no_run
/// use psbt_guard::bitcoin::Network;
/// use psbt_guard::{analyze, AmountCheck, Policy, Violation, Wallet};
///
/// let wallet = Wallet::new("wpkh([d34db33f/84'/1'/0']tpub.../<0;1>/*)", Network::Regtest)?;
/// let psbt: &[u8] = &[/* bytes from the host */];
/// let analysis = analyze(psbt, &wallet, &Policy::strict());
///
/// for violation in analysis.violations() {
///     match violation {
///         Violation::FakeChange { output } => { /* "output {output} is not your change" */ }
///         Violation::Malformed => { /* "not a valid PSBT" */ }
///         _ => { /* new findings may be added: refuse anything unknown */ }
///     }
/// }
///
/// if let Some(summary) = analysis.summary() {
///     match summary.fee {
///         Some(AmountCheck::Verified(fee)) => { /* show the fee */ }
///         Some(AmountCheck::Unverified(fee)) => { /* show it as unproven */ }
///         None => { /* outputs exceed inputs */ }
///     }
/// }
/// # Ok::<(), psbt_guard::WalletError>(())
/// ```
///
/// Never panics, whatever the bytes: a hostile PSBT becomes findings.
pub fn analyze(psbt: &[u8], wallet: &Wallet, policy: &Policy) -> Analysis {
    let mut findings = Findings::new(policy.clone());
    let psbt = match inputs::parse(psbt) {
        Ok(psbt) => psbt,
        Err(violation) => {
            findings.violation(violation);
            return Analysis::new(None, findings);
        }
    };
    // From here on, `psbt` is what `analyze` checked and the only PSBT an
    // approved `Analysis` will sign.

    let secp = Secp256k1::verification_only();
    let Some(inputs) = inputs::verify_inputs(&psbt, wallet, &secp, &mut findings) else {
        return Analysis::new(None, findings);
    };
    let outputs = outputs::verify_outputs(inputs, &psbt, wallet, &secp, &mut findings);
    let verified = fee::summarize(outputs, &psbt, wallet.script_type(), &mut findings)
        .map(|(summary, proven)| Verified::new(summary, psbt, wallet.clone(), proven));
    Analysis::new(verified, findings)
}
