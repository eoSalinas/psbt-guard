//! Last stage: compute the fee from verified amounts and build the summary.
//!
//! The fee is never written in a transaction: it is whatever the inputs hold
//! that the outputs don't spend. It only reads amounts the earlier stages
//! verified, and says whether all of them were proven. Then it checks the
//! fee against the policy's limits.

use alloc::vec::Vec;

use bitcoin::{Amount, Psbt};

use crate::analysis::{AmountCheck, Output, OutputKind, Summary};
use crate::finding::{Concern, FeeBasis, Findings, Violation};
use crate::inputs::ProvenInput;
use crate::outputs::VerifiedOutputs;
use crate::wallet::ScriptType;

/// Computes the fee and builds the summary, handing on what was proven about
/// each input for signing.
///
/// Returns `None`, with [`Violation::Malformed`], when the inputs or the
/// outputs add up to more than can exist: a hostile PSBT can be built to
/// overflow, and no valid transaction moves more than 21 million bitcoin.
pub(crate) fn summarize(
    verified: VerifiedOutputs,
    psbt: &Psbt,
    script_type: ScriptType,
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
        Some(fee) => {
            check_fee(fee, total_in, &outputs, psbt, script_type, findings);
            Some(if all_verified {
                AmountCheck::Verified(fee)
            } else {
                AmountCheck::Unverified(fee)
            })
        }
        None => {
            findings.violation(Violation::OutputsExceedInputs);
            None
        }
    };
    Some((Summary::new(inputs, outputs, fee), proven))
}

/// Raises [`Concern::HighFee`] when `fee` is above either of the policy's
/// limits. An unproven fee is checked as stated: its own concern says it is
/// unproven.
fn check_fee(
    fee: Amount,
    total_in: Amount,
    outputs: &[Output],
    psbt: &Psbt,
    script_type: ScriptType,
    findings: &mut Findings,
) {
    let policy = findings.policy();
    // At most 4 million weight units fit in a block, so the size can't be
    // zero or overflow; checked anyway, since the PSBT is hostile.
    let rate_sat_vb = vsize(psbt, script_type)
        .and_then(|vsize| fee.to_sat().checked_div(vsize))
        .unwrap_or(u64::MAX);

    // Sums of outputs within `total_out`, which is at most 21 million
    // bitcoin: no overflow.
    let sent = total(
        outputs
            .iter()
            .filter(|output| output.kind == OutputKind::Spend)
            .map(|output| output.amount),
    )
    .unwrap_or(Amount::MAX_MONEY);
    let basis = if sent > Amount::ZERO {
        FeeBasis::Sent(sent)
    } else {
        FeeBasis::Inputs(total_in)
    };
    let (FeeBasis::Sent(of) | FeeBasis::Inputs(of)) = basis;
    // fee × 100 > percent × basis, in u128: both sides fit.
    let above_percent = policy.max_fee_percent.is_some_and(|percent| {
        u128::from(fee.to_sat()) * 100 > u128::from(percent) * u128::from(of.to_sat())
    });
    let above_rate = policy
        .max_fee_rate_sat_vb
        .is_some_and(|max| rate_sat_vb > max);

    if above_rate || above_percent {
        findings.concern(Concern::HighFee {
            fee,
            rate_sat_vb,
            basis,
        });
    }
}

/// The size, in vbytes, the transaction will have once every input is
/// signed by the wallet, assuming the largest signature.
///
/// The PSBT's unsigned transaction has no witness: add the segwit marker
/// and flag, and each input's witness. A P2WPKH witness is a 72-byte
/// signature (71 for DER at its largest, plus the sighash byte) and a
/// 33-byte key; a Taproot key-path witness is a 64-byte signature, plus a
/// sighash byte unless it is `SIGHASH_DEFAULT`. Each comes with its length
/// prefixes and item count.
///
/// A P2SH-P2WPKH input also has a `scriptSig` the unsigned transaction
/// lacks: one push of the 22-byte redeem script, 23 bytes that count four
/// times, as all non-witness data does.
fn vsize(psbt: &Psbt, script_type: ScriptType) -> Option<u64> {
    const P2WPKH_WITNESS: u64 = 1 + (1 + 72) + (1 + 33);
    let mut witnesses = psbt.inputs.iter().map(|input| match script_type {
        ScriptType::Wpkh => P2WPKH_WITNESS,
        ScriptType::ShWpkh => P2WPKH_WITNESS + 23 * 4,
        ScriptType::Tr => {
            let sighash_byte = input
                .sighash_type
                .is_some_and(|sighash| sighash.to_u32() != 0);
            1 + 1 + 64 + u64::from(sighash_byte)
        }
    });
    let base = u64::try_from(psbt.unsigned_tx.base_size()).ok()?;
    let weight = witnesses.try_fold(base.checked_mul(4)?.checked_add(2)?, u64::checked_add)?;
    Some(weight.div_ceil(4)).filter(|vsize| *vsize > 0)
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
    use crate::wallet::ScriptType;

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

    /// The analysis of `psbt` under the strict policy with `edit` applied.
    fn analyze_with(psbt: &Psbt, edit: impl FnOnce(&mut Policy)) -> Analysis {
        let mut policy = Policy::strict();
        edit(&mut policy);
        crate::analyze(&psbt.serialize(), &wallet(), &policy)
    }

    #[test]
    fn a_fee_rate_above_the_limit_is_high() {
        let payee = their_key(0, 0).script;
        let vsize = vsize(&psbt(&[1_000_000], true, &[(&payee, 1)]), ScriptType::Wpkh).unwrap();
        let paying = |fee: u64| psbt(&[1_000_000], true, &[(&payee, 1_000_000 - fee)]);
        let no_percent_limit = |policy: &mut Policy| policy.max_fee_percent = None;

        // Rounded down, the rate is still at the limit.
        let at_limit = analyze_with(&paying(100 * vsize + vsize - 1), no_percent_limit);
        assert!(at_limit.concerns().is_empty());

        let fee = 101 * vsize;
        let above = analyze_with(&paying(fee), no_percent_limit);
        assert_eq!(
            above.concerns(),
            [(
                Concern::HighFee {
                    fee: sats(fee),
                    rate_sat_vb: 101,
                    basis: FeeBasis::Sent(sats(1_000_000 - fee)),
                },
                Severity::Refuse
            )]
        );
    }

    #[test]
    fn a_fee_above_the_percentage_of_what_is_sent_is_high() {
        let payee = their_key(0, 0).script;
        let no_rate_limit = |policy: &mut Policy| policy.max_fee_rate_sat_vb = None;

        // 10% of 1,000,000 sent.
        let at_limit = psbt(&[1_100_000], true, &[(&payee, 1_000_000)]);
        assert!(analyze_with(&at_limit, no_rate_limit).concerns().is_empty());

        let above = psbt(&[1_100_001], true, &[(&payee, 1_000_000)]);
        let analysis = analyze_with(&above, no_rate_limit);
        let [(Concern::HighFee { fee, basis, .. }, Severity::Refuse)] = analysis.concerns() else {
            panic!("{:?}", analysis.concerns());
        };
        assert_eq!(*fee, sats(100_001));
        assert_eq!(*basis, FeeBasis::Sent(sats(1_000_000)));
    }

    #[test]
    fn with_nothing_sent_the_fee_is_compared_to_the_inputs() {
        let change = our_key(1, 0);
        let no_rate_limit = |policy: &mut Policy| policy.max_fee_rate_sat_vb = None;
        let consolidating = |fee: u64| {
            let mut psbt = psbt(
                &[600_000, 400_000],
                true,
                &[(&change.script, 1_000_000 - fee)],
            );
            claim_output(&mut psbt, 0, &change);
            psbt
        };

        let at_limit = analyze_with(&consolidating(100_000), no_rate_limit);
        assert!(at_limit.concerns().is_empty());

        let analysis = analyze_with(&consolidating(100_001), no_rate_limit);
        let [(Concern::HighFee { basis, .. }, _)] = analysis.concerns() else {
            panic!("{:?}", analysis.concerns());
        };
        assert_eq!(*basis, FeeBasis::Inputs(sats(1_000_000)));
    }

    #[test]
    fn a_high_fee_takes_the_policys_severity() {
        let psbt = psbt(&[50_000], true, &[(&their_key(0, 0).script, 1_000)]);
        let analysis = analyze_with(&psbt, |policy| policy.high_fee = Severity::Warn);
        assert!(matches!(
            analysis.concerns(),
            [(Concern::HighFee { .. }, Severity::Warn)]
        ));
    }

    /// The estimate is the size of the signed transaction, or at most one
    /// vbyte per input more: ECDSA signatures vary in length.
    #[test]
    fn the_estimated_size_matches_the_signed_transaction() {
        use bitcoin::{TapSighashType, Witness};

        use crate::sign;
        use crate::testing::{
            claim_tap, our_master, p2sh_p2wpkh, p2tr, psbt_spending, sh_wpkh_wallet, tr_wallet,
        };

        let keys = [our_key(0, 0), our_key(1, 1), our_key(0, 2)];
        for (script_type, sighash) in [
            (ScriptType::Wpkh, None),
            (ScriptType::ShWpkh, None),
            (ScriptType::Tr, None),
            (ScriptType::Tr, Some(TapSighashType::All)),
        ] {
            for count in 1..=keys.len() {
                let prevs = keys[..count]
                    .iter()
                    .enumerate()
                    .map(|(tag, key)| {
                        let script = match script_type {
                            ScriptType::Wpkh => key.script.clone(),
                            ScriptType::ShWpkh => p2sh_p2wpkh(key),
                            ScriptType::Tr => p2tr(key),
                        };
                        previous_tx(&script, 50_000, tag as u32)
                    })
                    .collect::<Vec<_>>();
                let mut psbt = psbt_spending(&prevs.iter().collect::<Vec<_>>());
                for (index, (prev, key)) in prevs.iter().zip(&keys).enumerate() {
                    psbt.inputs[index].non_witness_utxo = Some(prev.clone());
                    psbt.inputs[index].sighash_type = sighash.map(Into::into);
                    match script_type {
                        ScriptType::Wpkh | ScriptType::ShWpkh => claim(&mut psbt, index, key),
                        ScriptType::Tr => claim_tap(&mut psbt, index, key),
                    }
                }
                let wallet = match script_type {
                    ScriptType::Wpkh => wallet(),
                    ScriptType::ShWpkh => sh_wpkh_wallet(),
                    ScriptType::Tr => tr_wallet(),
                };
                let estimate = vsize(&psbt, script_type).unwrap();

                let approved = crate::analyze(&psbt.serialize(), &wallet, &Policy::strict())
                    .approve(&[])
                    .unwrap();
                let signed = sign(approved, &our_master(), [0; 32]).unwrap();
                let mut tx = signed.unsigned_tx.clone();
                for ((txin, input), key) in tx.input.iter_mut().zip(&signed.inputs).zip(&keys) {
                    txin.witness = match script_type {
                        ScriptType::Wpkh | ScriptType::ShWpkh => {
                            if script_type == ScriptType::ShWpkh {
                                txin.script_sig = bitcoin::script::Builder::new()
                                    .push_slice(
                                        <&bitcoin::script::PushBytes>::try_from(
                                            key.script.as_bytes(),
                                        )
                                        .unwrap(),
                                    )
                                    .into_script();
                            }
                            let (key, signature) = input.partial_sigs.iter().next().unwrap();
                            Witness::p2wpkh(signature, &key.inner)
                        }
                        ScriptType::Tr => Witness::p2tr_key_spend(&input.tap_key_sig.unwrap()),
                    };
                }
                let real = tx.vsize() as u64;
                assert!(
                    (real..=real + count as u64).contains(&estimate),
                    "{script_type:?} {sighash:?} {count} inputs: estimated {estimate}, real {real}"
                );
            }
        }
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
