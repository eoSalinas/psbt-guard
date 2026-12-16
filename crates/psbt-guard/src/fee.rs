//! Last stage: compute the fee from verified amounts and build the summary.
//!
//! The fee is never written in a transaction: it is whatever the inputs hold
//! that the outputs don't spend. It only reads amounts the earlier stages
//! verified, and says whether all of them were proven.

use alloc::vec::Vec;

use bitcoin::Amount;

use crate::analysis::{AmountCheck, Summary};
use crate::finding::{Findings, Violation};
use crate::inputs::ProvenInput;
use crate::outputs::VerifiedOutputs;

/// Computes the fee and builds the summary, handing on what was proven about
/// each input for signing.
///
/// Returns `None`, with [`Violation::Malformed`], when the inputs or the
/// outputs add up to more than can exist: a hostile PSBT can be built to
/// overflow, and no valid transaction moves more than 21 million bitcoin.
pub(crate) fn summarize(
    verified: VerifiedOutputs,
    findings: &mut Findings,
) -> Option<(Summary, Vec<ProvenInput>)> {
    let (inputs, outputs) = verified.into_parts();
    let (inputs, proven) = inputs.into_parts();

    let amount = |check: &AmountCheck| match *check {
        AmountCheck::Verified(amount) | AmountCheck::Unverified(amount) => amount,
    };
    let total_in = total(inputs.iter().map(|input| amount(&input.amount)));
    let total_out = total(outputs.iter().map(|output| output.amount));
    let (Some(total_in), Some(total_out)) = (total_in, total_out) else {
        findings.violation(Violation::Malformed);
        return None;
    };

    let all_verified = inputs
        .iter()
        .all(|input| matches!(input.amount, AmountCheck::Verified(_)));
    let fee = match total_in.checked_sub(total_out) {
        Some(fee) if all_verified => Some(AmountCheck::Verified(fee)),
        Some(fee) => Some(AmountCheck::Unverified(fee)),
        None => {
            findings.violation(Violation::OutputsExceedInputs);
            None
        }
    };
    Some((Summary::new(inputs, outputs, fee), proven))
}

/// The sum of the amounts, or `None` if it overflows or exceeds the 21
/// million bitcoin that can exist.
fn total(mut amounts: impl Iterator<Item = Amount>) -> Option<Amount> {
    amounts
        .try_fold(Amount::ZERO, Amount::checked_add)
        .filter(|sum| *sum <= Amount::MAX_MONEY)
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use bitcoin::{Psbt, ScriptBuf, Transaction};

    use super::*;
    use crate::Policy;
    use crate::analysis::{Analysis, OutputKind};
    use crate::finding::{Concern, Severity};
    use crate::testing::{
        claim, claim_output, our_key, previous_tx, psbt_paying, their_key, wallet,
    };

    fn sats(n: u64) -> Amount {
        Amount::from_sat(n)
    }

    /// A PSBT spending one output of ours per amount in `inputs` (proven by
    /// the previous transaction when `proven`) to `outputs`.
    fn psbt(inputs: &[u64], proven: bool, outputs: &[(&ScriptBuf, u64)]) -> Psbt {
        let keys = (0..inputs.len())
            .map(|i| our_key(0, i as u32))
            .collect::<Vec<_>>();
        let prevs = keys
            .iter()
            .zip(inputs)
            .enumerate()
            .map(|(i, (key, sats))| previous_tx(&key.script, *sats, i as u32))
            .collect::<Vec<Transaction>>();
        let mut psbt = psbt_paying(&prevs.iter().collect::<Vec<_>>(), outputs);
        for (i, (key, prev)) in keys.iter().zip(&prevs).enumerate() {
            if proven {
                psbt.inputs[i].non_witness_utxo = Some(prev.clone());
            } else {
                psbt.inputs[i].witness_utxo = Some(prev.output[0].clone());
            }
            claim(&mut psbt, i, key);
        }
        psbt
    }

    fn analyze(psbt: &Psbt) -> Analysis {
        crate::analyze(&psbt.serialize(), &wallet(), &Policy::strict())
    }

    #[test]
    fn a_send_with_change_has_a_verified_fee() {
        let (payee, change) = (their_key(0, 0), our_key(1, 0));
        let mut psbt = psbt(
            &[50_000],
            true,
            &[(&payee.script, 30_000), (&change.script, 19_000)],
        );
        claim_output(&mut psbt, 1, &change);

        let analysis = analyze(&psbt);
        assert!(analysis.violations().is_empty());
        assert!(analysis.concerns().is_empty());
        let summary = analysis.summary().unwrap();
        assert_eq!(summary.fee, Some(AmountCheck::Verified(sats(1_000))));
        let kinds = summary
            .outputs
            .iter()
            .map(|o| o.kind.clone())
            .collect::<Vec<_>>();
        assert_eq!(kinds, [OutputKind::Spend, OutputKind::Change { index: 0 }]);
    }

    #[test]
    fn spending_everything_is_a_zero_fee() {
        let psbt = psbt(&[50_000], true, &[(&their_key(0, 0).script, 50_000)]);

        let analysis = analyze(&psbt);
        assert!(analysis.violations().is_empty());
        assert_eq!(
            analysis.summary().unwrap().fee,
            Some(AmountCheck::Verified(Amount::ZERO))
        );
    }

    #[test]
    fn an_unproven_input_makes_the_fee_unproven() {
        let psbt = psbt(
            &[50_000, 20_000],
            false,
            &[(&their_key(0, 0).script, 69_000)],
        );

        let analysis = analyze(&psbt);
        assert_eq!(
            analysis.summary().unwrap().fee,
            Some(AmountCheck::Unverified(sats(1_000)))
        );
        assert_eq!(
            analysis.concerns(),
            [(Concern::UnverifiedInputAmounts, Severity::Refuse)]
        );
    }

    #[test]
    fn outputs_exceeding_inputs_have_no_fee() {
        let psbt = psbt(&[50_000], true, &[(&their_key(0, 0).script, 60_000)]);

        let analysis = analyze(&psbt);
        assert_eq!(analysis.violations(), [Violation::OutputsExceedInputs]);
        let summary = analysis
            .summary()
            .expect("the summary still shows the outputs");
        assert_eq!(summary.fee, None);
    }

    #[test]
    fn amounts_beyond_what_can_exist_are_malformed() {
        let payee = their_key(0, 0).script;
        let cases = [
            (
                "inputs overflow",
                psbt(&[u64::MAX, u64::MAX], false, &[(&payee, 1_000)]),
            ),
            (
                "outputs overflow",
                psbt(&[50_000], true, &[(&payee, u64::MAX), (&payee, u64::MAX)]),
            ),
            // Wrapped around, these would add up to 1 sat and pass any cap.
            (
                "inputs wrap to a small sum",
                psbt(&[u64::MAX, 2], false, &[(&payee, 1)]),
            ),
            (
                "outputs wrap to a small sum",
                psbt(&[50_000], true, &[(&payee, u64::MAX), (&payee, 2)]),
            ),
            (
                "inputs above 21 million bitcoin",
                psbt(&[Amount::MAX_MONEY.to_sat() + 1], true, &[(&payee, 1_000)]),
            ),
            (
                "outputs above 21 million bitcoin",
                psbt(&[50_000], true, &[(&payee, Amount::MAX_MONEY.to_sat() + 1)]),
            ),
        ];
        for (case, psbt) in cases {
            let analysis = analyze(&psbt);
            assert!(analysis.summary().is_none(), "{case}");
            assert!(
                analysis.violations().contains(&Violation::Malformed),
                "{case}"
            );
        }
    }

    #[test]
    fn fake_change_is_refused_and_shown_as_a_spend() {
        let (payee, attacker) = (their_key(0, 0), their_key(0, 1));
        let mut psbt = psbt(
            &[50_000],
            true,
            &[(&payee.script, 30_000), (&attacker.script, 19_000)],
        );
        let mut fake = our_key(1, 0);
        fake.script = attacker.script.clone();
        claim_output(&mut psbt, 1, &fake);

        let analysis = analyze(&psbt);
        assert_eq!(analysis.violations(), [Violation::FakeChange { output: 1 }]);
        let summary = analysis.summary().unwrap();
        assert_eq!(summary.outputs[1].kind, OutputKind::Spend);
        assert_eq!(summary.fee, Some(AmountCheck::Verified(sats(1_000))));
    }

    #[test]
    fn what_cant_be_analysed_has_no_summary() {
        let mut no_utxo = psbt(&[50_000], true, &[(&their_key(0, 0).script, 49_000)]);
        no_utxo.inputs[0].non_witness_utxo = None;

        let malformed = crate::analyze(b"not a psbt", &wallet(), &Policy::strict());
        assert_eq!(malformed.violations(), [Violation::Malformed]);
        assert!(malformed.summary().is_none());

        let missing = analyze(&no_utxo);
        assert_eq!(
            missing.violations(),
            [Violation::MissingInputUtxo { input: 0 }]
        );
        assert!(missing.summary().is_none());
    }
}
