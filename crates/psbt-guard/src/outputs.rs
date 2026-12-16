//! Second stage: classify every output, proving which ones come back to the
//! wallet.
//!
//! The host decides what to label as change. An output is only ours when
//! deriving the key source the PSBT claims for it, from the wallet's public
//! key, produces its script. Anything not proven ours is a
//! [`Spend`](OutputKind::Spend).

use alloc::vec::Vec;

use bitcoin::secp256k1::{Secp256k1, Verification};
use bitcoin::{Amount, Psbt, TxOut, psbt};

use crate::analysis::{Output, OutputKind};
use crate::finding::{Concern, Findings, Violation};
use crate::inputs::VerifiedInputs;
use crate::wallet::{Branch, Claim, OurKey, Wallet};

/// The verified inputs and the classified outputs. Only this stage builds
/// it, from the inputs stage's result.
#[derive(Debug)]
pub(crate) struct VerifiedOutputs {
    inputs: VerifiedInputs,
    outputs: Vec<Output>,
}

impl VerifiedOutputs {
    /// The verified inputs and the classified outputs, in the PSBT's order.
    pub(crate) fn into_parts(self) -> (VerifiedInputs, Vec<Output>) {
        (self.inputs, self.outputs)
    }
}

/// Classifies every output and records what it finds.
pub(crate) fn verify_outputs<C: Verification>(
    inputs: VerifiedInputs,
    psbt: &Psbt,
    wallet: &Wallet,
    secp: &Secp256k1<C>,
    findings: &mut Findings,
) -> VerifiedOutputs {
    // Past this index, a wallet scanning from the inputs' addresses may
    // never find an output of ours.
    let window = findings.policy().change_index_window;
    let last_in_window = inputs.highest_index().saturating_add(window);

    let txouts = psbt.unsigned_tx.output.iter();
    let outputs = txouts
        .zip(&psbt.outputs)
        .enumerate()
        .map(|(index, (txout, output))| {
            let kind = classify(index, txout, output, wallet, secp, findings);
            if txout.script_pubkey.is_op_return() && txout.value > Amount::ZERO {
                findings.concern(Concern::OpReturnBurn {
                    output: index,
                    amount: txout.value,
                });
            }
            if let OutputKind::Change { index: derived }
            | OutputKind::SelfTransfer { index: derived } = kind
                && derived > last_in_window
            {
                findings.concern(Concern::ChangeIndexBeyondWindow {
                    output: index,
                    index: derived,
                });
            }
            Output::new(txout.script_pubkey.clone(), txout.value, kind)
        })
        .collect();
    VerifiedOutputs { inputs, outputs }
}

/// Proves whose an output is.
///
/// Every key source naming this wallet under its origin is checked, from
/// `bip32_derivation` and from `tap_key_origins` without leaf hashes (the
/// wallet has no script tree). If any is
/// false, the PSBT is lying about the wallet: [`Violation::FakeChange`], and
/// the output is a `Spend`. So is a P2SH-P2WPKH wallet's output whose
/// `redeem_script` isn't the P2WPKH script of the proven key. Otherwise a genuine source makes it `Change` or
/// `SelfTransfer`. Sources about other wallets, even of the same seed, prove
/// nothing: the output is a `Spend`, shown with its amount leaving, so nothing
/// is hidden. An output with no source is a `Spend` even if its script happens
/// to be ours: the crate doesn't search the wallet for it.
fn classify<C: Verification>(
    index: usize,
    txout: &TxOut,
    output: &psbt::Output,
    wallet: &Wallet,
    secp: &Secp256k1<C>,
    findings: &mut Findings,
) -> OutputKind {
    let ecdsa = (output.bip32_derivation.iter())
        .map(|(key, source)| wallet.check(secp, key, source, &txout.script_pubkey));
    let taproot = (output.tap_key_origins.iter())
        .filter(|(_, (leaves, _))| leaves.is_empty())
        .map(|(key, (_, source))| wallet.check_x_only(secp, key, source, &txout.script_pubkey));
    let mut kind = OutputKind::Spend;
    for claim in ecdsa.chain(taproot) {
        match claim {
            Claim::Unrelated => {}
            Claim::False => {
                findings.violation(Violation::FakeChange { output: index });
                return OutputKind::Spend;
            }
            Claim::Genuine(OurKey {
                key,
                branch,
                index: derived,
            }) => {
                if let Some(given) = &output.redeem_script
                    && wallet
                        .redeem_script(&key)
                        .is_some_and(|expected| expected != *given)
                {
                    findings.violation(Violation::FakeChange { output: index });
                    return OutputKind::Spend;
                }
                kind = match branch {
                    Branch::Change => OutputKind::Change { index: derived },
                    Branch::Receive => OutputKind::SelfTransfer { index: derived },
                };
            }
        }
    }
    kind
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use bitcoin::Amount;

    use super::*;
    use crate::Policy;
    use crate::finding::{Concern, Severity};
    use crate::inputs::{parse, verify_inputs};
    use crate::testing::{
        Key, claim, claim_output, claim_tap, claim_tap_output, our_key, p2sh_p2wpkh, p2tr,
        previous_tx, psbt_paying, sh_wpkh_wallet, their_key, tr_wallet, wallet,
    };

    /// A PSBT with one proven input of ours paying 1,000 sats to each script.
    fn paying(scripts: &[&bitcoin::ScriptBuf]) -> Psbt {
        let key = our_key(0, 0);
        let prev = previous_tx(&key.script, 50_000, 1);
        let outputs = scripts
            .iter()
            .map(|script| (*script, 1_000))
            .collect::<Vec<_>>();
        let mut psbt = psbt_paying(&[&prev], &outputs);
        psbt.inputs[0].non_witness_utxo = Some(prev.clone());
        claim(&mut psbt, 0, &key);
        psbt
    }

    /// Serialises the PSBT, parses it back, and runs both stages.
    fn run(psbt: &Psbt) -> (Vec<Output>, Findings) {
        let psbt = parse(&psbt.serialize()).expect("a test PSBT parses");
        let wallet = wallet();
        let secp = Secp256k1::verification_only();
        let mut findings = Findings::default();
        let inputs = verify_inputs(&psbt, &wallet, &secp, &mut findings).expect("inputs are known");
        let verified = verify_outputs(inputs, &psbt, &wallet, &secp, &mut findings);
        (verified.outputs, findings)
    }

    fn kinds(outputs: &[Output]) -> Vec<OutputKind> {
        outputs.iter().map(|output| output.kind.clone()).collect()
    }

    /// A key whose claimed source is `claimed`, but whose script is `script`.
    fn claiming(claimed: Key, script: &Key) -> Key {
        Key {
            script: script.script.clone(),
            ..claimed
        }
    }

    #[test]
    fn our_change_branch_is_change() {
        let change = our_key(1, 4);
        let mut psbt = paying(&[&their_key(0, 0).script, &change.script]);
        claim_output(&mut psbt, 1, &change);

        let (outputs, findings) = run(&psbt);
        assert_eq!(
            kinds(&outputs),
            [OutputKind::Spend, OutputKind::Change { index: 4 }]
        );
        assert!(findings.violations.is_empty());
    }

    #[test]
    fn our_receive_branch_is_a_self_transfer() {
        let receive = our_key(0, 2);
        let mut psbt = paying(&[&receive.script]);
        claim_output(&mut psbt, 0, &receive);

        let (outputs, findings) = run(&psbt);
        assert_eq!(kinds(&outputs), [OutputKind::SelfTransfer { index: 2 }]);
        assert!(findings.violations.is_empty());
    }

    #[test]
    fn an_output_with_no_claim_of_ours_is_a_spend() {
        let theirs = their_key(1, 0);
        let mut psbt = paying(&[&theirs.script, &their_key(0, 0).script]);
        // Their own wallet's derivation says nothing about ours.
        claim_output(&mut psbt, 0, &theirs);

        let (outputs, findings) = run(&psbt);
        assert_eq!(kinds(&outputs), [OutputKind::Spend, OutputKind::Spend]);
        assert!(findings.violations.is_empty());
    }

    #[test]
    fn our_script_without_a_claim_is_a_spend() {
        let psbt = paying(&[&our_key(1, 0).script]);

        let (outputs, findings) = run(&psbt);
        assert_eq!(kinds(&outputs), [OutputKind::Spend]);
        assert!(findings.violations.is_empty());
    }

    /// Each case claims our wallet for an output whose script our wallet
    /// doesn't produce at that path.
    #[test]
    fn a_false_claim_of_ours_is_fake_change_and_a_spend() {
        let attacker = their_key(0, 0);
        let cases = [
            ("an attacker's script", claiming(our_key(1, 0), &attacker)),
            (
                "our key at another index",
                claiming(our_key(1, 0), &our_key(1, 1)),
            ),
            (
                "our receive key claimed as change",
                claiming(our_key(1, 0), &our_key(0, 0)),
            ),
            ("our seed, outside the branches", our_key(2, 0)),
        ];
        for (case, key) in cases {
            let mut psbt = paying(&[&their_key(0, 1).script, &key.script]);
            claim_output(&mut psbt, 1, &key);

            let (outputs, findings) = run(&psbt);
            assert_eq!(
                kinds(&outputs),
                [OutputKind::Spend, OutputKind::Spend],
                "{case}"
            );
            assert_eq!(
                findings.violations,
                [Violation::FakeChange { output: 1 }],
                "{case}"
            );
        }
    }

    #[test]
    fn a_false_claim_next_to_a_true_one_is_fake_change() {
        let change = our_key(1, 4);
        let mut psbt = paying(&[&change.script]);
        claim_output(&mut psbt, 0, &claiming(our_key(1, 9), &change));
        claim_output(&mut psbt, 0, &change);

        let (outputs, findings) = run(&psbt);
        assert_eq!(kinds(&outputs), [OutputKind::Spend]);
        assert_eq!(findings.violations, [Violation::FakeChange { output: 0 }]);
    }

    #[test]
    fn a_key_that_doesnt_match_its_path_is_fake_change() {
        let change = our_key(1, 4);
        let mut psbt = paying(&[&change.script]);
        claim_output(&mut psbt, 0, &change);
        let forged = Key {
            source: our_key(1, 5).source,
            ..their_key(0, 0)
        };
        claim_output(&mut psbt, 0, &claiming(forged, &change));

        let (outputs, findings) = run(&psbt);
        assert_eq!(kinds(&outputs), [OutputKind::Spend]);
        assert_eq!(findings.violations, [Violation::FakeChange { output: 0 }]);
    }

    #[test]
    fn another_account_of_our_seed_is_a_spend() {
        let mut other_account = our_key(1, 0);
        other_account.source.1 = "m/84'/1'/1'/1/0".parse().unwrap();
        let mut psbt = paying(&[&other_account.script]);
        claim_output(&mut psbt, 0, &other_account);

        let (outputs, findings) = run(&psbt);
        assert_eq!(kinds(&outputs), [OutputKind::Spend]);
        assert!(findings.violations.is_empty());
    }

    #[test]
    fn outputs_keep_their_script_amount_and_order() {
        let (theirs, change) = (their_key(0, 0), our_key(1, 0));
        let mut psbt = paying(&[&theirs.script, &change.script]);
        psbt.unsigned_tx.output[0].value = Amount::from_sat(30_000);
        psbt.unsigned_tx.output[1].value = Amount::from_sat(19_000);
        claim_output(&mut psbt, 1, &change);

        let (outputs, _) = run(&psbt);
        assert_eq!(
            outputs,
            vec![
                Output::new(theirs.script, Amount::from_sat(30_000), OutputKind::Spend),
                Output::new(
                    change.script,
                    Amount::from_sat(19_000),
                    OutputKind::Change { index: 0 }
                ),
            ]
        );
    }

    /// A PSBT with one proven P2TR input of the Taproot wallet paying 1,000
    /// sats to each script, run through both stages against that wallet.
    fn run_taproot(
        scripts: &[&bitcoin::ScriptBuf],
        claims: &[(usize, Key)],
    ) -> (Vec<Output>, Findings) {
        let key = our_key(0, 0);
        let prev = previous_tx(&p2tr(&key), 50_000, 1);
        let outputs = scripts
            .iter()
            .map(|script| (*script, 1_000))
            .collect::<Vec<_>>();
        let mut psbt = psbt_paying(&[&prev], &outputs);
        psbt.inputs[0].non_witness_utxo = Some(prev.clone());
        claim_tap(&mut psbt, 0, &key);
        for (index, key) in claims {
            claim_tap_output(&mut psbt, *index, key);
        }

        let psbt = parse(&psbt.serialize()).expect("a test PSBT parses");
        let wallet = tr_wallet();
        let secp = Secp256k1::verification_only();
        let mut findings = Findings::default();
        let inputs = verify_inputs(&psbt, &wallet, &secp, &mut findings).expect("inputs are known");
        let verified = verify_outputs(inputs, &psbt, &wallet, &secp, &mut findings);
        (verified.outputs, findings)
    }

    #[test]
    fn taproot_change_is_proven_from_tap_key_origins() {
        let change = our_key(1, 4);
        let payee = their_key(0, 0).script;
        let (outputs, findings) = run_taproot(&[&payee, &p2tr(&change)], &[(1, change)]);
        assert_eq!(
            kinds(&outputs),
            [OutputKind::Spend, OutputKind::Change { index: 4 }]
        );
        assert!(findings.violations.is_empty());
    }

    #[test]
    fn fake_taproot_change_is_refused() {
        // Our change source, on an output paying another wallet's P2TR key.
        let change = our_key(1, 4);
        let theirs = p2tr(&their_key(1, 4));
        let (outputs, findings) = run_taproot(&[&theirs], &[(0, change)]);
        assert_eq!(kinds(&outputs), [OutputKind::Spend]);
        assert_eq!(findings.violations, [Violation::FakeChange { output: 0 }]);
    }

    /// A PSBT with one P2SH-P2WPKH input of the nested segwit wallet paying
    /// 1,000 sats to each script, with `redeem` as each output's redeem
    /// script, run through both stages against that wallet.
    fn run_nested(
        scripts: &[&bitcoin::ScriptBuf],
        claims: &[(usize, Key, Option<bitcoin::ScriptBuf>)],
    ) -> (Vec<Output>, Findings) {
        let key = our_key(0, 0);
        let prev = previous_tx(&p2sh_p2wpkh(&key), 50_000, 1);
        let outputs = scripts
            .iter()
            .map(|script| (*script, 1_000))
            .collect::<Vec<_>>();
        let mut psbt = psbt_paying(&[&prev], &outputs);
        psbt.inputs[0].non_witness_utxo = Some(prev.clone());
        claim(&mut psbt, 0, &key);
        for (index, key, redeem) in claims {
            claim_output(&mut psbt, *index, key);
            psbt.outputs[*index].redeem_script = redeem.clone();
        }

        let psbt = parse(&psbt.serialize()).expect("a test PSBT parses");
        let wallet = sh_wpkh_wallet();
        let secp = Secp256k1::verification_only();
        let mut findings = Findings::default();
        let inputs = verify_inputs(&psbt, &wallet, &secp, &mut findings).expect("inputs are known");
        let verified = verify_outputs(inputs, &psbt, &wallet, &secp, &mut findings);
        (verified.outputs, findings)
    }

    #[test]
    fn nested_segwit_change_is_proven() {
        let change = our_key(1, 4);
        let payee = their_key(0, 0).script;
        let redeem = Some(change.script.clone());
        for redeem in [redeem, None] {
            let claims = [(1, our_key(1, 4), redeem)];
            let (outputs, findings) = run_nested(&[&payee, &p2sh_p2wpkh(&change)], &claims);
            assert_eq!(
                kinds(&outputs),
                [OutputKind::Spend, OutputKind::Change { index: 4 }]
            );
            assert!(findings.violations.is_empty());
        }
    }

    #[test]
    fn nested_segwit_change_with_another_redeem_script_is_fake() {
        let change = our_key(1, 4);
        let claims = [(0, our_key(1, 4), Some(our_key(1, 5).script))];
        let (outputs, findings) = run_nested(&[&p2sh_p2wpkh(&change)], &claims);
        assert_eq!(kinds(&outputs), [OutputKind::Spend]);
        assert_eq!(findings.violations, [Violation::FakeChange { output: 0 }]);
    }

    #[test]
    fn fake_nested_segwit_change_is_refused() {
        // Our change source, on an output paying another wallet's key.
        let theirs = p2sh_p2wpkh(&their_key(1, 4));
        let (outputs, findings) = run_nested(&[&theirs], &[(0, our_key(1, 4), None)]);
        assert_eq!(kinds(&outputs), [OutputKind::Spend]);
        assert_eq!(findings.violations, [Violation::FakeChange { output: 0 }]);
    }

    /// `OP_RETURN` with `data`.
    fn op_return(data: &[u8; 4]) -> bitcoin::ScriptBuf {
        bitcoin::ScriptBuf::new_op_return(data)
    }

    #[test]
    fn an_op_return_with_an_amount_is_a_burn() {
        let mut psbt = paying(&[&their_key(0, 0).script, &op_return(b"burn")]);
        psbt.unsigned_tx.output[1].value = Amount::from_sat(2_500);

        let (outputs, findings) = run(&psbt);
        assert_eq!(kinds(&outputs), [OutputKind::Spend, OutputKind::Spend]);
        assert_eq!(
            findings.concerns,
            [(
                Concern::OpReturnBurn {
                    output: 1,
                    amount: Amount::from_sat(2_500)
                },
                Severity::Refuse
            )]
        );
    }

    #[test]
    fn an_op_return_without_an_amount_raises_nothing() {
        let mut psbt = paying(&[&their_key(0, 0).script, &op_return(b"data")]);
        psbt.unsigned_tx.output[1].value = Amount::ZERO;

        let (outputs, findings) = run(&psbt);
        assert_eq!(kinds(&outputs), [OutputKind::Spend, OutputKind::Spend]);
        assert!(outputs[1].script_pubkey.is_op_return());
        assert!(findings.concerns.is_empty());
        assert!(findings.violations.is_empty());
    }

    #[test]
    fn the_burn_severity_comes_from_the_policy() {
        // The input's 50,000 sats, all burned but a 1,000-sat fee.
        let mut psbt = paying(&[&op_return(b"burn")]);
        psbt.unsigned_tx.output[0].value = Amount::from_sat(49_000);
        let mut policy = Policy::strict();
        policy.op_return_burn = Severity::Warn;

        let analysis = crate::analyze(&psbt.serialize(), &wallet(), &policy);
        assert!(matches!(
            analysis.concerns(),
            [(Concern::OpReturnBurn { output: 0, .. }, Severity::Warn)]
        ));
    }

    /// Runs both stages under `policy` on a PSBT spending our coin at
    /// `(branch, index)` to one output of ours at each key.
    fn run_window(input: (u32, u32), ours: &[Key], policy: Policy) -> Findings {
        let key = our_key(input.0, input.1);
        let prev = previous_tx(&key.script, 50_000, 1);
        let outputs = ours
            .iter()
            .map(|key| (&key.script, 1_000))
            .collect::<Vec<_>>();
        let mut psbt = psbt_paying(&[&prev], &outputs);
        psbt.inputs[0].non_witness_utxo = Some(prev.clone());
        claim(&mut psbt, 0, &key);
        for (index, key) in ours.iter().enumerate() {
            claim_output(&mut psbt, index, key);
        }

        let psbt = parse(&psbt.serialize()).expect("a test PSBT parses");
        let wallet = wallet();
        let secp = Secp256k1::verification_only();
        let mut findings = Findings::new(policy);
        let inputs = verify_inputs(&psbt, &wallet, &secp, &mut findings).expect("inputs are known");
        verify_outputs(inputs, &psbt, &wallet, &secp, &mut findings);
        findings
    }

    #[test]
    fn the_window_starts_from_the_inputs_highest_index() {
        // The input is on the receive branch at 500: change at 1,500 is in
        // the window, at 1,501 it isn't, and so is a self-transfer.
        let findings = run_window(
            (0, 500),
            &[our_key(1, 1_500), our_key(1, 1_501), our_key(0, 1_502)],
            Policy::strict(),
        );
        assert!(findings.violations.is_empty());
        assert_eq!(
            findings.concerns,
            [
                (
                    Concern::ChangeIndexBeyondWindow {
                        output: 1,
                        index: 1_501
                    },
                    Severity::Refuse
                ),
                (
                    Concern::ChangeIndexBeyondWindow {
                        output: 2,
                        index: 1_502
                    },
                    Severity::Refuse
                ),
            ]
        );
    }

    #[test]
    fn the_window_and_its_severity_come_from_the_policy() {
        let mut policy = Policy::strict();
        policy.change_index_window = 10;
        policy.change_index_beyond_window = Severity::Warn;

        let findings = run_window((0, 0), &[our_key(1, 10), our_key(1, 11)], policy);
        assert_eq!(
            findings.concerns,
            [(
                Concern::ChangeIndexBeyondWindow {
                    output: 1,
                    index: 11
                },
                Severity::Warn
            )]
        );
    }

    #[test]
    fn the_window_never_overflows() {
        let mut policy = Policy::strict();
        policy.change_index_window = u32::MAX;
        let highest = (1 << 31) - 1;
        let findings = run_window((0, highest), &[our_key(1, highest)], policy);
        assert!(findings.concerns.is_empty());
    }
}
