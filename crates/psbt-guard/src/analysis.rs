//! The result of analysing a PSBT.

use alloc::vec::Vec;

use bitcoin::{Amount, Psbt, ScriptBuf};

use crate::approval::SigningInput;
use crate::approval::{ApprovedPsbt, Blocked};
use crate::finding::{Concern, Findings, Severity, Violation};
use crate::inputs::ProvenInput;
use crate::wallet::Wallet;

/// Everything [`analyze`](crate::analyze) found out about a PSBT.
///
/// Only the crate builds an `Analysis`, so its fields can't be forged: the
/// signing step will accept an `Analysis` as proof that the PSBT was
/// checked. It holds the PSBT it analysed, so what gets signed is exactly
/// what was checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Analysis {
    verified: Option<Verified>,
    violations: Vec<Violation>,
    concerns: Vec<(Concern, Severity)>,
}

/// What a complete analysis proved: the summary, the PSBT it describes, the
/// wallet it was checked against, and what each input spends.
///
/// Signing reads keys and amounts from here, never from the PSBT's own
/// claims, which only count once the wallet has proven them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Verified {
    summary: Summary,
    psbt: Psbt,
    wallet: Wallet,
    /// What was proven about each input, in the PSBT's order.
    inputs: Vec<ProvenInput>,
}

impl Verified {
    pub(crate) fn new(
        summary: Summary,
        psbt: Psbt,
        wallet: Wallet,
        inputs: Vec<ProvenInput>,
    ) -> Verified {
        Verified {
            summary,
            psbt,
            wallet,
            inputs,
        }
    }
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
        self.verified.as_ref().map(|verified| &verified.summary)
    }

    /// Problems that always refuse the PSBT.
    pub fn violations(&self) -> &[Violation] {
        &self.violations
    }

    /// Problems whose handling depends on context, each with its severity.
    pub fn concerns(&self) -> &[(Concern, Severity)] {
        &self.concerns
    }

    /// Approves the PSBT for signing, if nothing blocks it.
    ///
    /// Approval needs no [`Violation`], no concern at [`Severity::Refuse`],
    /// and every concern at [`Severity::Warn`] in `acks`: the signer passes
    /// the warnings the user confirmed after seeing them. Concerns at
    /// [`Severity::Info`] need nothing, and extra entries in `acks` are
    /// ignored.
    ///
    /// The [`ApprovedPsbt`] holds the PSBT this analysis checked, so what
    /// gets signed is exactly what was analysed.
    ///
    /// The analysis is kept: after [`Blocked::unacknowledged`] warnings, the
    /// signer shows them and calls `approve` again with the user's acks.
    ///
    /// # Errors
    ///
    /// [`Blocked`], listing every finding that stands in the way.
    pub fn approve(&self, acks: &[Concern]) -> Result<ApprovedPsbt, Blocked> {
        let mut blocked = Blocked {
            violations: self.violations.clone(),
            ..Blocked::default()
        };
        for (concern, severity) in &self.concerns {
            match severity {
                Severity::Refuse => blocked.refused.push(concern.clone()),
                Severity::Warn if !acks.contains(concern) => {
                    blocked.unacknowledged.push(concern.clone());
                }
                Severity::Warn | Severity::Info => {}
            }
        }
        if !blocked.is_empty() {
            return Err(blocked);
        }

        // With no violation, the analysis is complete and every input was
        // proven ours: a missing summary or key always comes with one. If
        // that ever broke, refusing is the safe answer.
        self.verified
            .as_ref()
            .and_then(|verified| {
                let inputs = verified
                    .inputs
                    .iter()
                    .map(|input| {
                        Some(SigningInput {
                            key: input.key?,
                            spent: input.spent.clone(),
                        })
                    })
                    .collect::<Option<Vec<_>>>()?;
                Some(ApprovedPsbt::new(
                    verified.psbt.clone(),
                    verified.wallet.clone(),
                    inputs,
                ))
            })
            .ok_or(blocked)
    }

    /// Builds the result from what the stages found.
    pub(crate) fn new(verified: Option<Verified>, findings: Findings) -> Analysis {
        Analysis {
            verified,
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
    ///
    /// An `OP_RETURN` output is a `Spend` too, usually of zero: it stores
    /// data and pays no one. Tell it apart with
    /// [`Script::is_op_return`](bitcoin::Script::is_op_return) on its
    /// `script_pubkey`, to show it as data rather than as a payment. One
    /// that carries an amount raises
    /// [`Concern::OpReturnBurn`](crate::Concern::OpReturnBurn).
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
    /// Proven, one of three ways:
    ///
    /// - the full previous transaction was given and its hash matches the
    ///   input's txid;
    /// - it is the only input without that proof: its signature commits to
    ///   its amount (BIP143), so a false amount only makes the signature
    ///   invalid, and the attack needs a second unproven amount to combine
    ///   signatures from different sessions. This covers a transaction with
    ///   a single input.
    /// - the wallet is Taproot: every signature commits to the amounts and
    ///   scripts of all inputs (BIP341), so a false amount in any input
    ///   makes every signature invalid, and `witness_utxo` is enough.
    ///
    ///   The last two cases rely on every input asking for `SIGHASH_ALL`
    ///   (or, for Taproot, `SIGHASH_DEFAULT`): with `ANYONECANPAY` a
    ///   signature commits to its own input's amount only, and with `NONE`
    ///   or `SINGLE` it doesn't commit to every output. When any input asks
    ///   for another type ([`Concern::NonStandardSighash`]), only the first
    ///   case proves an amount.
    ///
    /// A fee is `Verified` when every input amount is.
    Verified(Amount),
    /// Stated by the PSBT (`witness_utxo` only); nothing proves it. See
    /// [`Concern::UnverifiedInputAmounts`].
    Unverified(Amount),
}

#[cfg(test)]
mod tests {
    use bitcoin::Psbt;

    use super::*;
    use crate::Policy;
    use crate::testing::{claim, our_key, previous_tx, psbt_spending, their_key, wallet};

    /// A PSBT spending one of our coins, with nothing to find.
    fn clean_psbt() -> Psbt {
        let key = our_key(0, 0);
        let prev = previous_tx(&key.script, 50_000, 1);
        let mut psbt = psbt_spending(&[&prev]);
        psbt.inputs[0].non_witness_utxo = Some(prev.clone());
        claim(&mut psbt, 0, &key);
        psbt
    }

    /// The analysis, under a policy giving it `severity`, of a PSBT whose
    /// only finding is `UnverifiedInputAmounts`: two of our inputs with only
    /// `witness_utxo`.
    fn with_concern(severity: Severity) -> Analysis {
        let keys = [our_key(0, 0), our_key(0, 1)];
        let prevs = [
            previous_tx(&keys[0].script, 50_000, 1),
            previous_tx(&keys[1].script, 20_000, 2),
        ];
        let mut psbt = psbt_spending(&[&prevs[0], &prevs[1]]);
        for (index, (prev, key)) in prevs.iter().zip(&keys).enumerate() {
            psbt.inputs[index].witness_utxo = Some(prev.output[0].clone());
            claim(&mut psbt, index, key);
        }
        let mut policy = Policy::strict();
        policy.unverified_input_amounts = severity;

        let analysis = crate::analyze(&psbt.serialize(), &wallet(), &policy);
        assert!(analysis.violations.is_empty());
        assert_eq!(
            analysis.concerns,
            [(Concern::UnverifiedInputAmounts, severity)]
        );
        analysis
    }

    #[test]
    fn a_clean_analysis_approves_the_psbt_it_analysed() {
        let psbt = clean_psbt();
        let approved = crate::analyze(&psbt.serialize(), &wallet(), &Policy::strict())
            .approve(&[])
            .unwrap();
        let (signed, _, inputs) = approved.into_parts();
        assert_eq!(signed, psbt);
        assert_eq!(inputs.len(), 1);
    }

    #[test]
    fn a_warning_needs_its_ack() {
        let concern = Concern::UnverifiedInputAmounts;
        let analysis = with_concern(Severity::Warn);

        let blocked = analysis.approve(&[]).unwrap_err();
        assert_eq!(blocked.unacknowledged, core::slice::from_ref(&concern));
        assert!(blocked.violations.is_empty() && blocked.refused.is_empty());

        assert!(analysis.approve(&[concern]).is_ok());
    }

    #[test]
    fn a_refusal_cant_be_acknowledged() {
        let concern = Concern::UnverifiedInputAmounts;
        let blocked = with_concern(Severity::Refuse)
            .approve(core::slice::from_ref(&concern))
            .unwrap_err();
        assert_eq!(blocked.refused, [concern]);
    }

    #[test]
    fn information_needs_nothing() {
        let analysis = with_concern(Severity::Info);
        assert!(analysis.approve(&[]).is_ok());
    }

    #[test]
    fn a_foreign_input_blocks_approval() {
        let (ours, theirs) = (our_key(0, 0), their_key(0, 0));
        let prevs = [
            previous_tx(&ours.script, 50_000, 1),
            previous_tx(&theirs.script, 20_000, 2),
        ];
        let mut psbt = psbt_spending(&[&prevs[0], &prevs[1]]);
        for (index, (prev, key)) in prevs.iter().zip([&ours, &theirs]).enumerate() {
            psbt.inputs[index].non_witness_utxo = Some(prev.clone());
            claim(&mut psbt, index, key);
        }

        let blocked = crate::analyze(&psbt.serialize(), &wallet(), &Policy::strict())
            .approve(&[])
            .unwrap_err();
        assert_eq!(blocked.violations, [Violation::MixedInputPolicies]);
    }

    #[test]
    fn what_doesnt_parse_is_blocked() {
        let blocked = crate::analyze(b"not a psbt", &wallet(), &Policy::strict())
            .approve(&[])
            .unwrap_err();
        assert_eq!(blocked.violations, [Violation::Malformed]);
    }

    #[test]
    fn keeps_the_psbt_it_analysed() {
        let key = our_key(0, 0);
        let prev = previous_tx(&key.script, 50_000, 1);
        let mut psbt = psbt_spending(&[&prev]);
        psbt.inputs[0].non_witness_utxo = Some(prev.clone());
        claim(&mut psbt, 0, &key);

        let analysis = crate::analyze(&psbt.serialize(), &wallet(), &Policy::strict());
        let verified = analysis.verified.expect("a complete analysis");
        assert_eq!(verified.psbt, psbt);
        assert_eq!(verified.inputs.len(), 1);
    }

    #[test]
    fn keeps_nothing_without_a_summary() {
        let analysis = crate::analyze(b"not a psbt", &wallet(), &Policy::strict());
        assert!(analysis.verified.is_none());
    }
}
