//! Turning a clean analysis into the only thing signing accepts.
//!
//! [`ApprovedPsbt`] has no public constructor: the only way to get one is
//! [`Analysis::approve`](crate::Analysis::approve), so a PSBT that wasn't
//! analysed, or whose analysis found something blocking, can't be signed.

use alloc::vec::Vec;

use bitcoin::{Psbt, TxOut};

use crate::finding::{Concern, Violation};
use crate::wallet::{OurKey, Wallet};

/// A PSBT whose analysis found nothing blocking, and whose warnings the user
/// acknowledged.
///
/// Built only by [`Analysis::approve`](crate::Analysis::approve). It holds
/// the PSBT that was analysed and the wallet key each input was proven to
/// spend, and nothing can change either.
///
/// It can't be built by hand:
///
/// ```compile_fail,E0451
/// use psbt_guard::ApprovedPsbt;
/// use psbt_guard::bitcoin::Psbt;
///
/// fn forge(psbt: Psbt) -> ApprovedPsbt {
///     ApprovedPsbt { psbt, inputs: Vec::new() }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedPsbt {
    psbt: Psbt,
    wallet: Wallet,
    /// For each input, in the PSBT's order, what signing it needs.
    inputs: Vec<SigningInput>,
}

/// What the analysis proved about an input of an approved PSBT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SigningInput {
    /// The wallet key it spends.
    pub(crate) key: OurKey,
    /// The output it spends.
    pub(crate) spent: TxOut,
}

impl ApprovedPsbt {
    pub(crate) fn new(psbt: Psbt, wallet: Wallet, inputs: Vec<SigningInput>) -> ApprovedPsbt {
        ApprovedPsbt {
            psbt,
            wallet,
            inputs,
        }
    }

    /// The PSBT, the wallet and what each input needs, for signing.
    pub(crate) fn into_parts(self) -> (Psbt, Wallet, Vec<SigningInput>) {
        (self.psbt, self.wallet, self.inputs)
    }
}

/// Why [`Analysis::approve`](crate::Analysis::approve) refused.
///
/// Data, not text: the signer's UI explains each finding.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Blocked {
    /// Every violation found. Any one blocks approval.
    pub violations: Vec<Violation>,
    /// Concerns at [`Severity::Refuse`](crate::Severity::Refuse).
    pub refused: Vec<Concern>,
    /// Concerns at [`Severity::Warn`](crate::Severity::Warn) missing from the
    /// acknowledgements.
    pub unacknowledged: Vec<Concern>,
}

impl Blocked {
    pub(crate) fn is_empty(&self) -> bool {
        self.violations.is_empty() && self.refused.is_empty() && self.unacknowledged.is_empty()
    }
}
