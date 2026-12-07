//! Second stage: classify every output, proving which ones come back to the
//! wallet.
//!
//! The host decides what to label as change. An output is only ours when
//! deriving the key source the PSBT claims for it, from the wallet's public
//! key, produces its script. Anything not proven ours is a
//! [`Spend`](OutputKind::Spend).

use alloc::vec::Vec;

use bitcoin::secp256k1::{Secp256k1, Verification};
use bitcoin::{Psbt, TxOut, psbt};

use crate::analysis::{Output, OutputKind};
use crate::finding::{Findings, Violation};
use crate::inputs::VerifiedInputs;
use crate::wallet::{Branch, Claim, Wallet};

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
    let txouts = psbt.unsigned_tx.output.iter();
    let outputs = txouts
        .zip(&psbt.outputs)
        .enumerate()
        .map(|(index, (txout, output))| {
            let kind = classify(index, txout, output, wallet, secp, findings);
            Output::new(txout.script_pubkey.clone(), txout.value, kind)
        })
        .collect();
    VerifiedOutputs { inputs, outputs }
}

/// Proves whose an output is.
///
/// Every key source naming this wallet under its origin is checked. If any is
/// false, the PSBT is lying about the wallet: [`Violation::FakeChange`], and
/// the output is a `Spend`. Otherwise a genuine source makes it `Change` or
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
    let mut kind = OutputKind::Spend;
    for (key, source) in &output.bip32_derivation {
        match wallet.check(secp, key, source, &txout.script_pubkey) {
            Claim::Unrelated => {}
            Claim::False => {
                findings.violation(Violation::FakeChange { output: index });
                return OutputKind::Spend;
            }
            Claim::Genuine { branch, index } => {
                kind = match branch {
                    Branch::Change => OutputKind::Change { index },
                    Branch::Receive => OutputKind::SelfTransfer { index },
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
    use crate::inputs::{parse, verify_inputs};
    use crate::testing::{
        Key, claim, claim_output, our_key, previous_tx, psbt_paying, their_key, wallet,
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
}
