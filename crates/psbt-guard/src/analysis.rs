//! The result of analysing a PSBT.

use alloc::vec::Vec;

use bitcoin::{Amount, ScriptBuf};

use crate::finding::{Concern, Severity, Violation};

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
    /// input has no UTXO ([`Violation::MissingInputUtxo`]): the crate only
    /// shows a complete, verified picture.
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
}

/// What a PSBT does with the wallet's money.
///
/// Inputs and outputs are listed in the PSBT's order, so a finding's index
/// is a position in these lists.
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
    /// [`AmountStatus::Verified`] only if every input amount is verified.
    /// `None` when the outputs exceed the inputs
    /// ([`Violation::OutputsExceedInputs`]).
    pub fee: Option<AmountStatus>,
}

/// An input being spent.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Input {
    /// How much it spends, and whether that is proven.
    pub amount: AmountStatus,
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
    /// [`Input::amount`] is an [`AmountStatus`].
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

/// How the crate knows an amount.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AmountStatus {
    /// Proven: the full previous transaction was given and its hash matches
    /// the input's txid.
    Verified(Amount),
    /// Stated by the PSBT (`witness_utxo` only); nothing proves it. See
    /// [`Concern::UnverifiedInputAmounts`].
    Unverified(Amount),
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    /// A PSBT that pays an attacker through fake change, with an unproven
    /// input amount. Shows how tests match on exact findings.
    #[test]
    fn matches_findings_of_a_hand_built_analysis() {
        let analysis = Analysis {
            summary: Some(Summary {
                inputs: vec![Input {
                    amount: AmountStatus::Unverified(Amount::from_sat(100_000)),
                }],
                outputs: vec![
                    Output {
                        script_pubkey: ScriptBuf::new(),
                        amount: Amount::from_sat(60_000),
                        kind: OutputKind::Spend,
                    },
                    Output {
                        script_pubkey: ScriptBuf::new(),
                        amount: Amount::from_sat(39_000),
                        kind: OutputKind::Spend,
                    },
                ],
                fee: Some(AmountStatus::Unverified(Amount::from_sat(1_000))),
            }),
            violations: vec![Violation::FakeChange { output: 1 }],
            concerns: vec![(Concern::UnverifiedInputAmounts, Severity::Refuse)],
        };

        assert_eq!(analysis.violations(), [Violation::FakeChange { output: 1 }]);
        assert!(
            analysis.concerns().iter().any(
                |(c, s)| matches!(c, Concern::UnverifiedInputAmounts) && *s == Severity::Refuse
            )
        );
        let summary = analysis.summary().expect("the PSBT parsed");
        assert!(matches!(summary.outputs[1].kind, OutputKind::Spend));
        assert!(
            matches!(summary.fee, Some(AmountStatus::Unverified(fee)) if fee == Amount::from_sat(1_000))
        );
    }
}
