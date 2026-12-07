//! The result of analysing a PSBT.

use alloc::vec::Vec;

use bitcoin::{Amount, ScriptBuf};

use crate::finding::{Concern, Findings, Severity, Violation};

/// Everything [`analyze`](crate::analyze) found out about a PSBT.
///
/// Only the crate builds an `Analysis`, so its fields can't be forged: the
/// signing step will accept an `Analysis` as proof that the PSBT was
/// checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Analysis {
    summary: Option<Summary>,
    violations: Vec<Violation>,
    concerns: Vec<(Concern, Severity)>,
}

impl Analysis {
    /// What the transaction does, if it could be worked out.
    ///
    /// `None` when the PSBT doesn't parse ([`Violation::Malformed`]) or an
    /// input's amount is unknown: it has no UTXO
    /// ([`Violation::MissingInputUtxo`]), or its only UTXO contradicts the
    /// input ([`Violation::InconsistentInput`]). The crate only shows a
    /// complete picture.
    pub fn summary(&self) -> Option<&Summary> {
        self.summary.as_ref()
    }

    /// Problems that always refuse the PSBT.
    pub fn violations(&self) -> &[Violation] {
        &self.violations
    }

    /// Problems whose handling depends on context, each with its severity.
    pub fn concerns(&self) -> &[(Concern, Severity)] {
        &self.concerns
    }

    /// Builds the result from what the stages found.
    pub(crate) fn new(summary: Option<Summary>, findings: Findings) -> Analysis {
        Analysis {
            summary,
            violations: findings.violations,
            concerns: findings.concerns,
        }
    }
}

/// What a PSBT does with the wallet's money.
///
/// Inputs and outputs are listed in the PSBT's order, so a finding's index
/// is a position in these lists.
///
/// The fields are public for reading and destructuring. [`Analysis::summary`]
/// hands out a shared reference, so the analysis itself can't be changed;
/// only the crate builds a `Summary`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Summary {
    /// The inputs. All belong to the wallet; otherwise
    /// [`Violation::MixedInputPolicies`] is reported.
    pub inputs: Vec<Input>,
    /// The outputs, classified.
    pub outputs: Vec<Output>,
    /// Inputs minus outputs.
    ///
    /// [`AmountCheck::Verified`] only if every input amount is verified.
    /// `None` when the outputs exceed the inputs
    /// ([`Violation::OutputsExceedInputs`]).
    pub fee: Option<AmountCheck>,
}

/// An input being spent.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Input {
    /// How much it spends, and whether that is proven.
    pub amount: AmountCheck,
}

impl Summary {
    pub(crate) fn new(
        inputs: Vec<Input>,
        outputs: Vec<Output>,
        fee: Option<AmountCheck>,
    ) -> Summary {
        Summary {
            inputs,
            outputs,
            fee,
        }
    }
}

impl Input {
    pub(crate) fn new(amount: AmountCheck) -> Input {
        Input { amount }
    }
}

impl Output {
    pub(crate) fn new(script_pubkey: ScriptBuf, amount: Amount, kind: OutputKind) -> Output {
        Output {
            script_pubkey,
            amount,
            kind,
        }
    }
}

/// An output of the transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Output {
    /// Where the money goes. Turn it into an address with the wallet's
    /// network; scripts like `OP_RETURN` have no address.
    pub script_pubkey: ScriptBuf,
    /// How much goes there.
    ///
    /// Always a fact: output amounts are part of the transaction, and every
    /// signature commits to them. Input amounts are not, which is why
    /// [`Input::amount`] is an [`AmountCheck`].
    pub amount: Amount,
    /// Whose it is.
    pub kind: OutputKind,
}

/// Whose an output is, as proven against the wallet's descriptor.
///
/// An output counts as ours only when deriving its claimed path from the
/// wallet produces its script. Anything not proven ours is a
/// [`Spend`](OutputKind::Spend).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OutputKind {
    /// Leaves the wallet.
    Spend,
    /// Comes back to the wallet on the change branch (`/1/*`).
    Change {
        /// The derivation index on the change branch.
        index: u32,
    },
    /// Comes back to the wallet on the receive branch (`/0/*`).
    ///
    /// Unusual: wallets send change to the change branch. The UI should
    /// show it rather than hide it like change.
    SelfTransfer {
        /// The derivation index on the receive branch.
        index: u32,
    },
}

/// The result of checking an amount: proven, or only stated by the PSBT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AmountCheck {
    /// Proven, one of two ways:
    ///
    /// - the full previous transaction was given and its hash matches the
    ///   input's txid;
    /// - it is the only input without that proof: its signature commits to
    ///   its amount (BIP143), so a false amount only makes the signature
    ///   invalid, and the attack needs a second unproven amount to combine
    ///   signatures from different sessions. This covers a transaction with
    ///   a single input.
    ///
    /// A fee is `Verified` when every input amount is.
    Verified(Amount),
    /// Stated by the PSBT (`witness_utxo` only); nothing proves it. See
    /// [`Concern::UnverifiedInputAmounts`].
    Unverified(Amount),
}
