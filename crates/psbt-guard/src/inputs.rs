//! First stage: parse the PSBT and prove what each input spends.
//!
//! Later stages reach input data only through [`VerifiedInputs`], which only
//! this module builds, so nothing downstream can use an amount the PSBT
//! merely claims as if it were proven.

use alloc::vec::Vec;

use bitcoin::secp256k1::{Secp256k1, Verification};
use bitcoin::sighash::{EcdsaSighashType, TapSighashType};
use bitcoin::{OutPoint, Psbt, ScriptBuf, TxOut, XOnlyPublicKey, psbt};

use crate::analysis::{AmountCheck, Input};
use crate::finding::{Concern, Findings, Violation};
use crate::wallet::{Claim, OurKey, ScriptType, Wallet};

/// Parses the PSBT bytes. Anything `rust-bitcoin` refuses, including
/// BIP174 rule breaks it checks while parsing, is [`Violation::Malformed`].
pub(crate) fn parse(bytes: &[u8]) -> Result<Psbt, Violation> {
    Psbt::deserialize(bytes).map_err(|_| Violation::Malformed)
}

/// The inputs, each proven to belong to the wallet or reported, with an
/// amount whose proof is recorded.
#[derive(Debug)]
pub(crate) struct VerifiedInputs {
    inputs: Vec<Input>,
    /// What was proven about each input, in the same order, for signing.
    proven: Vec<ProvenInput>,
}

impl VerifiedInputs {
    /// The inputs and what was proven about each, in the PSBT's order.
    pub(crate) fn into_parts(self) -> (Vec<Input>, Vec<ProvenInput>) {
        (self.inputs, self.proven)
    }

    /// The highest derivation index an input was proven to spend from, on
    /// either branch; 0 if none was.
    pub(crate) fn highest_index(&self) -> u32 {
        (self.proven.iter())
            .filter_map(|input| input.key.map(|key| key.index))
            .max()
            .unwrap_or(0)
    }
}

/// What the inputs stage proved about one input, kept for signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProvenInput {
    /// The wallet key a genuine claim proved the input spends; `None` when
    /// nothing proved it ours.
    pub(crate) key: Option<OurKey>,
    /// The output it spends, as this stage established it: what a signature
    /// for it commits to.
    pub(crate) spent: TxOut,
}

/// Checks every input and records what it finds.
///
/// Returns `None` when there are no inputs or an input's amount is unknown,
/// since nothing after this stage can be computed without them.
pub(crate) fn verify_inputs<C: Verification>(
    psbt: &Psbt,
    wallet: &Wallet,
    secp: &Secp256k1<C>,
    findings: &mut Findings,
) -> Option<VerifiedInputs> {
    // With no inputs, "every input is ours" holds vacuously: refuse instead.
    if psbt.inputs.is_empty() {
        findings.violation(Violation::NoInputs);
        return None;
    }

    let mut spent = Vec::new();
    let mut proven = Vec::new();
    let mut complete = true;
    let mut all_ours = true;
    let mut all_standard = true;

    let txins = psbt
        .unsigned_tx
        .input
        .iter()
        .map(|txin| txin.previous_output);
    for (index, (outpoint, input)) in txins.zip(&psbt.inputs).enumerate() {
        all_standard &= check_sighash(
            index,
            input,
            wallet.script_type() == ScriptType::Tr,
            findings,
        );
        let Some(output) = spent_output(index, outpoint, input, findings) else {
            complete = false;
            continue;
        };
        let key = our_key(
            index,
            wallet,
            secp,
            input,
            &output.txout.script_pubkey,
            findings,
        );
        all_ours &= key.is_some();
        proven.push(ProvenInput {
            key,
            spent: output.txout.clone(),
        });
        spent.push(output);
    }

    // Each input's signature commits to its own amount (BIP143), so a false
    // amount only makes that signature invalid. The attack needs two
    // unproven inputs: the host lies about each in a different session and
    // combines the signatures. With at most one, the only session that
    // signs it validly shows every amount truthfully.
    //
    // A Taproot signature (BIP341) commits to every input's amount and
    // script, so a false amount anywhere makes every signature invalid: no
    // amount needs the previous transaction.
    //
    // Both rules hold only if every signature commits to the whole
    // transaction. With `ANYONECANPAY`, a Taproot signature commits to its
    // own input's amount only, and with `NONE` or `SINGLE` the summary's
    // outputs aren't what the signatures commit to. A policy that lets a
    // non-standard sighash through doesn't make amounts look proven: only
    // the previous transaction proves them.
    let unproven = spent.iter().filter(|output| !output.proven).count();
    let any_unverified = if all_standard {
        unproven >= 2 && wallet.script_type() != ScriptType::Tr
    } else {
        unproven >= 1
    };
    let inputs = spent
        .into_iter()
        .map(|output| {
            let amount = if output.proven || !any_unverified {
                AmountCheck::Verified(output.txout.value)
            } else {
                AmountCheck::Unverified(output.txout.value)
            };
            Input::new(amount)
        })
        .collect();

    if !all_ours {
        findings.violation(Violation::MixedInputPolicies);
    }
    if any_unverified {
        findings.concern(Concern::UnverifiedInputAmounts);
    }
    complete.then_some(VerifiedInputs { inputs, proven })
}

/// Reports an input that asks for any sighash type but `SIGHASH_ALL`, plus
/// `SIGHASH_DEFAULT` (0) when the wallet's script type is not Taproot, and
/// returns whether it asks for a standard one.
///
/// Absent means `SIGHASH_ALL` (BIP174) for ECDSA and `SIGHASH_DEFAULT` for
/// Taproot (BIP341), both of which commit to the same data. `SIGHASH_DEFAULT`
/// exists only for Taproot, so it is non-standard for a segwit v0 wallet
/// even if an input happens to spend a P2TR script. `taproot` is the
/// wallet's script type, from which the input's sighash rules follow.
fn check_sighash(
    index: usize,
    input: &psbt::Input,
    taproot: bool,
    findings: &mut Findings,
) -> bool {
    let Some(sighash) = input.sighash_type else {
        return true;
    };
    let sighash = sighash.to_u32();
    let standard = sighash == EcdsaSighashType::All.to_u32()
        || (taproot && sighash == TapSighashType::Default as u32);
    if !standard {
        findings.concern(Concern::NonStandardSighash {
            input: index,
            sighash,
        });
    }
    standard
}

/// The output an input spends, and whether the previous transaction proves it.
struct Spent {
    txout: TxOut,
    proven: bool,
}

/// Works out the output an input spends, from `non_witness_utxo` when it is
/// consistent and from `witness_utxo` otherwise.
fn spent_output(
    index: usize,
    outpoint: OutPoint,
    input: &psbt::Input,
    findings: &mut Findings,
) -> Option<Spent> {
    let claimed = input.witness_utxo.as_ref();
    let Some(previous) = &input.non_witness_utxo else {
        return match claimed {
            Some(txout) => Some(Spent {
                txout: txout.clone(),
                proven: false,
            }),
            None => {
                findings.violation(Violation::MissingInputUtxo { input: index });
                None
            }
        };
    };

    // The previous transaction proves the amount only if it is the one the
    // input spends, and has the output the input names.
    let proven = (previous.compute_txid() == outpoint.txid)
        .then(|| previous.output.get(usize::try_from(outpoint.vout).ok()?))
        .flatten();
    match proven {
        Some(txout) => {
            if claimed.is_some_and(|claimed| claimed != txout) {
                findings.violation(Violation::InconsistentInput { input: index });
            }
            Some(Spent {
                txout: txout.clone(),
                proven: true,
            })
        }
        None => {
            findings.violation(Violation::InconsistentInput { input: index });
            claimed.map(|txout| Spent {
                txout: txout.clone(),
                proven: false,
            })
        }
    }
}

/// The wallet key a key source the input gives proves it spends, if any.
/// Every source is checked, from `bip32_derivation` and `tap_key_origins`:
/// one about this wallet that its keys refute is
/// [`Violation::FalseInputClaim`], even next to a genuine one.
///
/// Taproot sources with leaf hashes are for script-path spends, and the
/// wallet has no script tree, so they are about another wallet. A
/// `tap_internal_key` is a claim too: once a source proves the key, an
/// internal key other than it is false. So is a `redeem_script` for a
/// P2SH-P2WPKH wallet: it must be the P2WPKH script of the proven key.
fn our_key<C: Verification>(
    index: usize,
    wallet: &Wallet,
    secp: &Secp256k1<C>,
    input: &psbt::Input,
    script: &ScriptBuf,
    findings: &mut Findings,
) -> Option<OurKey> {
    let ecdsa = (input.bip32_derivation.iter())
        .map(|(key, source)| wallet.check(secp, key, source, script));
    let taproot = (input.tap_key_origins.iter())
        .filter(|(_, (leaves, _))| leaves.is_empty())
        .map(|(key, (_, source))| wallet.check_x_only(secp, key, source, script));
    let mut ours = None;
    for claim in ecdsa.chain(taproot) {
        match claim {
            Claim::Unrelated => {}
            Claim::False => findings.violation(Violation::FalseInputClaim { input: index }),
            // The wallet's script pays one key, so every genuine source
            // names the same one: keep the first.
            Claim::Genuine(key) => {
                ours.get_or_insert(key);
            }
        }
    }
    if let (Some(ours), Some(internal)) = (ours, input.tap_internal_key)
        && XOnlyPublicKey::from(ours.key) != internal
    {
        findings.violation(Violation::FalseInputClaim { input: index });
    }
    if let (Some(ours), Some(given)) = (ours, &input.redeem_script)
        && wallet
            .redeem_script(&ours.key)
            .is_some_and(|expected| expected != *given)
    {
        findings.violation(Violation::FalseInputClaim { input: index });
    }
    ours
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use bitcoin::Amount;

    use super::*;
    use crate::finding::Severity;
    use crate::testing::{
        Key, claim, claim_tap, our_key, p2sh_p2wpkh, p2tr, previous_tx, psbt_paying, psbt_spending,
        sh_wpkh_wallet, their_key, tr_wallet, wallet,
    };
    use crate::wallet::Branch;

    /// Serialises the PSBT, parses it back as a signer would receive it, and
    /// runs the stage.
    fn run(psbt: &Psbt) -> (Option<VerifiedInputs>, Findings) {
        let psbt = parse(&psbt.serialize()).expect("a test PSBT parses");
        let mut findings = Findings::default();
        let secp = Secp256k1::verification_only();
        let verified = verify_inputs(&psbt, &wallet(), &secp, &mut findings);
        (verified, findings)
    }

    fn amounts(verified: &VerifiedInputs) -> Vec<AmountCheck> {
        verified.inputs.iter().map(|input| input.amount).collect()
    }

    fn sats(n: u64) -> Amount {
        Amount::from_sat(n)
    }

    #[test]
    fn refuses_what_doesnt_parse() {
        let valid = {
            let prev = previous_tx(&our_key(0, 0).script, 50_000, 1);
            psbt_spending(&[&prev]).serialize()
        };
        for bytes in [
            &b""[..],
            b"psbt",
            b"not a psbt at all",
            &valid[..valid.len() - 1],
        ] {
            assert_eq!(parse(bytes).unwrap_err(), Violation::Malformed);
        }
    }

    #[test]
    fn a_psbt_with_no_inputs_is_refused() {
        let payee = their_key(0, 0).script;
        for outputs in [&[][..], &[(&payee, 1_000)][..]] {
            let (verified, findings) = run(&psbt_paying(&[], outputs));
            assert!(verified.is_none());
            assert_eq!(findings.violations, [Violation::NoInputs]);
        }
    }

    #[test]
    fn a_single_input_with_only_witness_utxo_is_verified() {
        let key = our_key(0, 0);
        let prev = previous_tx(&key.script, 50_000, 1);
        let mut psbt = psbt_spending(&[&prev]);
        psbt.inputs[0].witness_utxo = Some(prev.output[0].clone());
        claim(&mut psbt, 0, &key);

        let (verified, findings) = run(&psbt);
        assert_eq!(
            amounts(&verified.unwrap()),
            [AmountCheck::Verified(sats(50_000))]
        );
        assert!(findings.violations.is_empty());
        assert!(findings.concerns.is_empty());
    }

    #[test]
    fn several_inputs_with_only_witness_utxo_are_unverified() {
        let (a, b) = (our_key(0, 0), our_key(1, 3));
        let (prev_a, prev_b) = (
            previous_tx(&a.script, 50_000, 1),
            previous_tx(&b.script, 20_000, 2),
        );
        let mut psbt = psbt_spending(&[&prev_a, &prev_b]);
        psbt.inputs[0].witness_utxo = Some(prev_a.output[0].clone());
        psbt.inputs[1].witness_utxo = Some(prev_b.output[0].clone());
        claim(&mut psbt, 0, &a);
        claim(&mut psbt, 1, &b);

        let (verified, findings) = run(&psbt);
        assert_eq!(
            amounts(&verified.unwrap()),
            [
                AmountCheck::Unverified(sats(50_000)),
                AmountCheck::Unverified(sats(20_000))
            ]
        );
        assert!(findings.violations.is_empty());
        assert_eq!(
            findings.concerns,
            [(Concern::UnverifiedInputAmounts, Severity::Refuse)]
        );
    }

    #[test]
    fn non_witness_utxo_proves_the_amounts() {
        let (a, b) = (our_key(0, 0), our_key(1, 3));
        let (prev_a, prev_b) = (
            previous_tx(&a.script, 50_000, 1),
            previous_tx(&b.script, 20_000, 2),
        );
        let mut psbt = psbt_spending(&[&prev_a, &prev_b]);
        psbt.inputs[0].non_witness_utxo = Some(prev_a.clone());
        psbt.inputs[1].non_witness_utxo = Some(prev_b.clone());
        psbt.inputs[1].witness_utxo = Some(prev_b.output[0].clone());
        claim(&mut psbt, 0, &a);
        claim(&mut psbt, 1, &b);

        let (verified, findings) = run(&psbt);
        assert_eq!(
            amounts(&verified.unwrap()),
            [
                AmountCheck::Verified(sats(50_000)),
                AmountCheck::Verified(sats(20_000))
            ]
        );
        assert!(findings.violations.is_empty());
        assert!(findings.concerns.is_empty());
    }

    #[test]
    fn one_unproven_input_among_proven_ones_is_verified() {
        let (a, b) = (our_key(0, 0), our_key(0, 1));
        let (prev_a, prev_b) = (
            previous_tx(&a.script, 50_000, 1),
            previous_tx(&b.script, 20_000, 2),
        );
        let mut psbt = psbt_spending(&[&prev_a, &prev_b]);
        psbt.inputs[0].non_witness_utxo = Some(prev_a.clone());
        psbt.inputs[1].witness_utxo = Some(prev_b.output[0].clone());
        claim(&mut psbt, 0, &a);
        claim(&mut psbt, 1, &b);

        let (verified, findings) = run(&psbt);
        // A lie about the only unproven amount breaks its own signature, and
        // there is no second one to combine it with.
        assert_eq!(
            amounts(&verified.unwrap()),
            [
                AmountCheck::Verified(sats(50_000)),
                AmountCheck::Verified(sats(20_000))
            ]
        );
        assert!(findings.violations.is_empty());
        assert!(findings.concerns.is_empty());
    }

    #[test]
    fn two_unproven_inputs_among_proven_ones_are_a_concern() {
        let keys = [our_key(0, 0), our_key(0, 1), our_key(0, 2)];
        let prevs = [
            previous_tx(&keys[0].script, 50_000, 1),
            previous_tx(&keys[1].script, 20_000, 2),
            previous_tx(&keys[2].script, 10_000, 3),
        ];
        let mut psbt = psbt_spending(&[&prevs[0], &prevs[1], &prevs[2]]);
        psbt.inputs[0].non_witness_utxo = Some(prevs[0].clone());
        psbt.inputs[1].witness_utxo = Some(prevs[1].output[0].clone());
        psbt.inputs[2].witness_utxo = Some(prevs[2].output[0].clone());
        for (i, key) in keys.iter().enumerate() {
            claim(&mut psbt, i, key);
        }

        let (verified, findings) = run(&psbt);
        assert_eq!(
            amounts(&verified.unwrap()),
            [
                AmountCheck::Verified(sats(50_000)),
                AmountCheck::Unverified(sats(20_000)),
                AmountCheck::Unverified(sats(10_000))
            ]
        );
        assert_eq!(
            findings.concerns,
            [(Concern::UnverifiedInputAmounts, Severity::Refuse)]
        );
    }

    #[test]
    fn a_previous_transaction_with_another_txid_is_inconsistent() {
        let (a, b) = (our_key(0, 0), our_key(0, 1));
        let (prev_a, prev_b) = (
            previous_tx(&a.script, 50_000, 1),
            previous_tx(&b.script, 20_000, 2),
        );
        let impostor = previous_tx(&a.script, 90_000, 3);
        let mut psbt = psbt_spending(&[&prev_a, &prev_b]);
        psbt.inputs[0].non_witness_utxo = Some(impostor);
        psbt.inputs[0].witness_utxo = Some(prev_a.output[0].clone());
        psbt.inputs[1].non_witness_utxo = Some(prev_b.clone());
        claim(&mut psbt, 0, &a);
        claim(&mut psbt, 1, &b);

        let (verified, findings) = run(&psbt);
        // The impostor proves nothing; the claimed witness_utxo is all that's
        // left. It is the only unproven amount, so its signature still pins it.
        assert_eq!(
            amounts(&verified.unwrap()),
            [
                AmountCheck::Verified(sats(50_000)),
                AmountCheck::Verified(sats(20_000))
            ]
        );
        assert_eq!(
            findings.violations,
            [Violation::InconsistentInput { input: 0 }]
        );
    }

    #[test]
    fn an_unknown_amount_leaves_no_inputs() {
        let key = our_key(0, 0);
        let prev = previous_tx(&key.script, 50_000, 1);
        let mut psbt = psbt_spending(&[&prev]);
        psbt.inputs[0].non_witness_utxo = Some(previous_tx(&key.script, 50_000, 9));
        claim(&mut psbt, 0, &key);

        let (verified, findings) = run(&psbt);
        assert!(verified.is_none());
        assert_eq!(
            findings.violations,
            [Violation::InconsistentInput { input: 0 }]
        );
    }

    #[test]
    fn witness_utxo_contradicting_the_previous_transaction_is_inconsistent() {
        let key = our_key(0, 0);
        let prev = previous_tx(&key.script, 50_000, 1);
        let mut psbt = psbt_spending(&[&prev]);
        psbt.inputs[0].non_witness_utxo = Some(prev.clone());
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: sats(5_000),
            script_pubkey: key.script.clone(),
        });
        claim(&mut psbt, 0, &key);

        let (verified, findings) = run(&psbt);
        // The proven amount wins over the claimed one.
        assert_eq!(
            amounts(&verified.unwrap()),
            [AmountCheck::Verified(sats(50_000))]
        );
        assert_eq!(
            findings.violations,
            [Violation::InconsistentInput { input: 0 }]
        );
    }

    #[test]
    fn an_input_with_no_utxo_leaves_no_inputs() {
        let (a, b) = (our_key(0, 0), our_key(0, 1));
        let (prev_a, prev_b) = (
            previous_tx(&a.script, 50_000, 1),
            previous_tx(&b.script, 20_000, 2),
        );
        let mut psbt = psbt_spending(&[&prev_a, &prev_b]);
        psbt.inputs[0].non_witness_utxo = Some(prev_a.clone());
        claim(&mut psbt, 0, &a);
        claim(&mut psbt, 1, &b);

        let (verified, findings) = run(&psbt);
        assert!(verified.is_none());
        assert_eq!(
            findings.violations,
            [Violation::MissingInputUtxo { input: 1 }]
        );
    }

    /// Each case spends a script and claims a key source for it; none is
    /// proven to be ours. A source under our origin that our keys refute is
    /// also a false claim.
    #[test]
    fn inputs_not_proven_ours_are_mixed_policies() {
        let mixed = [Violation::MixedInputPolicies].as_slice();
        let refuted = [
            Violation::FalseInputClaim { input: 0 },
            Violation::MixedInputPolicies,
        ]
        .as_slice();
        let cases = [
            (
                "another wallet's key",
                their_key(0, 0).script,
                Some(their_key(0, 0)),
                mixed,
            ),
            (
                "our key claimed for their script",
                their_key(0, 0).script,
                Some(our_key(0, 0)),
                refuted,
            ),
            (
                "our key at another index",
                our_key(0, 1).script,
                Some(our_key(0, 0)),
                refuted,
            ),
            (
                "our seed, outside the branches",
                our_key(2, 0).script,
                Some(our_key(2, 0)),
                refuted,
            ),
            ("no key source", our_key(0, 0).script, None, mixed),
            (
                "our path under another fingerprint",
                our_key(0, 0).script,
                {
                    let mut key = our_key(0, 0);
                    key.source.0 = their_key(0, 0).source.0;
                    Some(key)
                },
                mixed,
            ),
            (
                "another account of our seed",
                our_key(0, 0).script,
                {
                    let mut key = our_key(0, 0);
                    key.source.1 = "m/84'/1'/1'/0/0".parse().unwrap();
                    Some(key)
                },
                mixed,
            ),
        ];
        for (case, script, claimed, expected) in cases {
            let prev = previous_tx(&script, 50_000, 1);
            let mut psbt = psbt_spending(&[&prev]);
            psbt.inputs[0].non_witness_utxo = Some(prev.clone());
            if let Some(key) = &claimed {
                claim(&mut psbt, 0, key);
            }

            let (verified, findings) = run(&psbt);
            assert!(verified.is_some(), "{case}");
            assert_eq!(findings.violations, expected, "{case}");
        }
    }

    #[test]
    fn a_false_claim_next_to_a_true_one_is_refused() {
        let ours = our_key(0, 3);
        let prev = previous_tx(&ours.script, 50_000, 1);
        let mut psbt = psbt_spending(&[&prev]);
        psbt.inputs[0].non_witness_utxo = Some(prev.clone());
        claim(&mut psbt, 0, &ours);
        let forged = Key {
            source: our_key(0, 0).source,
            ..their_key(0, 0)
        };
        claim(&mut psbt, 0, &forged);

        let (verified, findings) = run(&psbt);
        assert!(verified.is_some());
        assert_eq!(
            findings.violations,
            [Violation::FalseInputClaim { input: 0 }]
        );
    }

    /// Signing reads each input's key from what the wallet proved, so a
    /// false claim next to a genuine one must not replace it, and an input
    /// nothing proved ours has no key.
    #[test]
    fn records_the_key_each_input_proves() {
        let (receive, change, theirs) = (our_key(0, 3), our_key(1, 7), their_key(0, 0));
        let prevs = [
            previous_tx(&receive.script, 50_000, 1),
            previous_tx(&change.script, 20_000, 2),
            previous_tx(&theirs.script, 30_000, 3),
        ];
        let mut psbt = psbt_spending(&[&prevs[0], &prevs[1], &prevs[2]]);
        for (index, (prev, key)) in prevs.iter().zip([&receive, &change, &theirs]).enumerate() {
            psbt.inputs[index].non_witness_utxo = Some(prev.clone());
            claim(&mut psbt, index, key);
        }
        let forged = Key {
            source: our_key(0, 0).source,
            ..their_key(0, 1)
        };
        claim(&mut psbt, 0, &forged);

        let (verified, findings) = run(&psbt);
        let (_, proven) = verified.unwrap().into_parts();
        let keys = proven
            .into_iter()
            .map(|input| input.key)
            .collect::<Vec<_>>();
        assert_eq!(
            keys,
            [
                Some(OurKey {
                    key: receive.public_key,
                    branch: Branch::Receive,
                    index: 3,
                }),
                Some(OurKey {
                    key: change.public_key,
                    branch: Branch::Change,
                    index: 7,
                }),
                None,
            ]
        );
        assert_eq!(
            findings.violations,
            [
                Violation::FalseInputClaim { input: 0 },
                Violation::MixedInputPolicies
            ]
        );
    }

    #[test]
    fn foreign_inputs_are_reported_once() {
        let (ours, theirs) = (our_key(1, 0), their_key(0, 0));
        let prevs = [
            previous_tx(&ours.script, 50_000, 1),
            previous_tx(&theirs.script, 20_000, 2),
            previous_tx(&theirs.script, 30_000, 3),
        ];
        let mut psbt = psbt_spending(&[&prevs[0], &prevs[1], &prevs[2]]);
        for (index, (prev, key)) in prevs.iter().zip([&ours, &theirs, &theirs]).enumerate() {
            psbt.inputs[index].non_witness_utxo = Some(prev.clone());
            claim(&mut psbt, index, key);
        }

        let (_, findings) = run(&psbt);
        assert_eq!(findings.violations, vec![Violation::MixedInputPolicies]);
    }

    /// A PSBT spending one of our coins with the given sighash requested.
    fn asking_for(sighash: Option<EcdsaSighashType>) -> Psbt {
        let key = our_key(0, 0);
        let prev = previous_tx(&key.script, 50_000, 1);
        let mut psbt = psbt_spending(&[&prev]);
        psbt.inputs[0].non_witness_utxo = Some(prev);
        psbt.inputs[0].sighash_type = sighash.map(Into::into);
        claim(&mut psbt, 0, &key);
        psbt
    }

    #[test]
    fn no_sighash_or_sighash_all_is_fine() {
        for sighash in [None, Some(EcdsaSighashType::All)] {
            let (verified, findings) = run(&asking_for(sighash));
            assert!(verified.is_some(), "{sighash:?}");
            assert!(findings.concerns.is_empty(), "{sighash:?}");
        }
    }

    #[test]
    fn any_other_sighash_is_refused() {
        use EcdsaSighashType::*;
        for sighash in [
            None,
            Single,
            AllPlusAnyoneCanPay,
            NonePlusAnyoneCanPay,
            SinglePlusAnyoneCanPay,
        ] {
            let (_, findings) = run(&asking_for(Some(sighash)));
            let concern = Concern::NonStandardSighash {
                input: 0,
                sighash: sighash.to_u32(),
            };
            assert_eq!(
                findings.concerns,
                [(concern, Severity::Refuse)],
                "{sighash:?}"
            );
        }
    }

    /// A single input with only `witness_utxo` is verified, but not when it
    /// asks for a sighash that commits to less than the whole transaction.
    #[test]
    fn a_non_standard_sighash_drops_the_single_input_rule() {
        let mut psbt = asking_for(Some(EcdsaSighashType::AllPlusAnyoneCanPay));
        let prev = psbt.inputs[0].non_witness_utxo.take().unwrap();
        psbt.inputs[0].witness_utxo = Some(prev.output[0].clone());

        let (verified, findings) = run(&psbt);
        assert_eq!(
            amounts(&verified.unwrap()),
            [AmountCheck::Unverified(sats(50_000))]
        );
        assert_eq!(
            findings.concerns,
            [
                (
                    Concern::NonStandardSighash {
                        input: 0,
                        sighash: EcdsaSighashType::AllPlusAnyoneCanPay.to_u32(),
                    },
                    Severity::Refuse
                ),
                (Concern::UnverifiedInputAmounts, Severity::Refuse),
            ]
        );
    }

    /// A proven amount stays proven whatever the sighash.
    #[test]
    fn a_non_standard_sighash_keeps_proven_amounts() {
        let (verified, findings) = run(&asking_for(Some(EcdsaSighashType::None)));
        assert_eq!(
            amounts(&verified.unwrap()),
            [AmountCheck::Verified(sats(50_000))]
        );
        assert!(
            !findings
                .concerns
                .iter()
                .any(|(concern, _)| *concern == Concern::UnverifiedInputAmounts)
        );
    }

    /// The sighash concerns `check_sighash` raises for one input asking for
    /// `sighash`, given whether the wallet is Taproot, as `verify_inputs`
    /// passes it. Called directly, so a test needs no input the wallet can
    /// prove.
    fn sighash_concerns(
        sighash: Option<psbt::PsbtSighashType>,
        taproot: bool,
    ) -> Vec<(Concern, Severity)> {
        let input = psbt::Input {
            sighash_type: sighash,
            ..Default::default()
        };
        let mut findings = Findings::default();
        check_sighash(0, &input, taproot, &mut findings);
        findings.concerns
    }

    #[test]
    fn taproot_no_sighash_default_or_all_is_fine() {
        for sighash in [
            None,
            Some(TapSighashType::Default.into()),
            Some(TapSighashType::All.into()),
        ] {
            assert!(sighash_concerns(sighash, true).is_empty(), "{sighash:?}");
        }
    }

    #[test]
    fn taproot_any_other_sighash_is_refused() {
        for sighash in [
            TapSighashType::None,
            TapSighashType::Single,
            TapSighashType::AllPlusAnyoneCanPay,
        ] {
            let concern = Concern::NonStandardSighash {
                input: 0,
                sighash: sighash as u32,
            };
            assert_eq!(
                sighash_concerns(Some(sighash.into()), true),
                [(concern, Severity::Refuse)],
                "{sighash:?}"
            );
        }
    }

    #[test]
    fn sighash_default_is_refused_on_segwit_v0() {
        let mut psbt = asking_for(None);
        psbt.inputs[0].sighash_type = Some(TapSighashType::Default.into());
        let (_, findings) = run(&psbt);
        let concern = Concern::NonStandardSighash {
            input: 0,
            sighash: TapSighashType::Default as u32,
        };
        assert_eq!(findings.concerns, [(concern, Severity::Refuse)]);
    }

    #[test]
    fn an_undefined_sighash_is_refused_on_taproot_too() {
        let concern = Concern::NonStandardSighash {
            input: 0,
            sighash: 0x42,
        };
        assert_eq!(
            sighash_concerns(Some(psbt::PsbtSighashType::from_u32(0x42)), true),
            [(concern, Severity::Refuse)]
        );
    }

    #[test]
    fn a_sighash_type_bitcoin_doesnt_define_is_refused() {
        let mut psbt = asking_for(None);
        psbt.inputs[0].sighash_type = Some(psbt::PsbtSighashType::from_u32(0x42));
        let (_, findings) = run(&psbt);
        let concern = Concern::NonStandardSighash {
            input: 0,
            sighash: 0x42,
        };
        assert_eq!(findings.concerns, [(concern, Severity::Refuse)]);
    }

    /// A PSBT spending one P2TR coin of [`tr_wallet`] at `key`, proven by
    /// its previous transaction, with nothing claimed yet.
    fn taproot_spending(key: &Key) -> Psbt {
        let prev = previous_tx(&p2tr(key), 50_000, 1);
        let mut psbt = psbt_spending(&[&prev]);
        psbt.inputs[0].non_witness_utxo = Some(prev);
        psbt
    }

    /// [`run`] against the Taproot wallet.
    fn run_taproot(psbt: &Psbt) -> (Option<VerifiedInputs>, Findings) {
        let psbt = parse(&psbt.serialize()).expect("a test PSBT parses");
        let mut findings = Findings::default();
        let secp = Secp256k1::verification_only();
        let verified = verify_inputs(&psbt, &tr_wallet(), &secp, &mut findings);
        (verified, findings)
    }

    #[test]
    fn a_taproot_input_is_proven_ours_from_tap_key_origins() {
        let key = our_key(0, 3);
        let mut psbt = taproot_spending(&key);
        claim_tap(&mut psbt, 0, &key);
        psbt.inputs[0].tap_internal_key = Some(key.public_key.into());

        let (verified, findings) = run_taproot(&psbt);
        assert!(findings.violations.is_empty());
        let proven = verified.unwrap().proven;
        let ours = proven[0].key.unwrap();
        assert_eq!(ours.key, key.public_key);
        assert_eq!((ours.branch, ours.index), (Branch::Receive, 3));
    }

    #[test]
    fn a_false_taproot_claim_is_refused() {
        // Our source for index 3, but the x-only key of index 4.
        let key = our_key(0, 3);
        let mut psbt = taproot_spending(&key);
        let lie = Key {
            source: key.source.clone(),
            ..our_key(0, 4)
        };
        claim_tap(&mut psbt, 0, &lie);

        let (_, findings) = run_taproot(&psbt);
        assert!(
            findings
                .violations
                .contains(&Violation::FalseInputClaim { input: 0 })
        );
    }

    #[test]
    fn a_taproot_claim_for_a_wpkh_script_is_false() {
        // Taproot source for a key of ours, on the P2WPKH script.
        let key = our_key(0, 3);
        let prev = previous_tx(&key.script, 50_000, 1);
        let mut psbt = psbt_spending(&[&prev]);
        psbt.inputs[0].non_witness_utxo = Some(prev);
        claim_tap(&mut psbt, 0, &key);

        let (_, findings) = run_taproot(&psbt);
        assert!(
            findings
                .violations
                .contains(&Violation::FalseInputClaim { input: 0 })
        );
    }

    #[test]
    fn a_script_path_source_proves_nothing() {
        use bitcoin::TapLeafHash;
        use bitcoin::hashes::Hash;

        let key = our_key(0, 3);
        let mut psbt = taproot_spending(&key);
        let leaf = TapLeafHash::from_byte_array([1; 32]);
        psbt.inputs[0]
            .tap_key_origins
            .insert(key.public_key.into(), (vec![leaf], key.source.clone()));

        let (_, findings) = run_taproot(&psbt);
        assert_eq!(findings.violations, [Violation::MixedInputPolicies]);
    }

    #[test]
    fn an_internal_key_other_than_the_proven_one_is_false() {
        let key = our_key(0, 3);
        let mut psbt = taproot_spending(&key);
        claim_tap(&mut psbt, 0, &key);
        psbt.inputs[0].tap_internal_key = Some(their_key(0, 3).public_key.into());

        let (_, findings) = run_taproot(&psbt);
        assert_eq!(
            findings.violations,
            [Violation::FalseInputClaim { input: 0 }]
        );
    }

    #[test]
    fn taproot_amounts_from_witness_utxo_are_verified() {
        // Two P2TR coins with only `witness_utxo`: for a segwit v0 wallet
        // this is the BIP143 attack. A BIP341 signature commits to both
        // amounts, so a lie about either one invalidates every signature,
        // and there is nothing to refuse.
        let (a, b) = (our_key(0, 0), our_key(1, 3));
        let prevs = [
            previous_tx(&p2tr(&a), 50_000, 1),
            previous_tx(&p2tr(&b), 20_000, 2),
        ];
        let mut psbt = psbt_spending(&[&prevs[0], &prevs[1]]);
        for (index, (prev, key)) in prevs.iter().zip([&a, &b]).enumerate() {
            psbt.inputs[index].witness_utxo = Some(prev.output[0].clone());
            claim_tap(&mut psbt, index, key);
        }

        let (verified, findings) = run_taproot(&psbt);
        assert_eq!(
            amounts(&verified.unwrap()),
            [
                AmountCheck::Verified(sats(50_000)),
                AmountCheck::Verified(sats(20_000))
            ]
        );
        assert!(findings.violations.is_empty());
        assert!(findings.concerns.is_empty());
    }

    #[test]
    fn taproot_amounts_need_proof_with_anyonecanpay() {
        // With `ANYONECANPAY`, a BIP341 signature commits to its own input's
        // amount only: the BIP143 attack is back.
        let key = our_key(0, 0);
        let prev = previous_tx(&p2tr(&key), 50_000, 1);
        let mut psbt = psbt_spending(&[&prev]);
        psbt.inputs[0].witness_utxo = Some(prev.output[0].clone());
        psbt.inputs[0].sighash_type = Some(TapSighashType::AllPlusAnyoneCanPay.into());
        claim_tap(&mut psbt, 0, &key);

        let (verified, findings) = run_taproot(&psbt);
        assert_eq!(
            amounts(&verified.unwrap()),
            [AmountCheck::Unverified(sats(50_000))]
        );
        assert_eq!(
            findings.concerns,
            [
                (
                    Concern::NonStandardSighash {
                        input: 0,
                        sighash: TapSighashType::AllPlusAnyoneCanPay as u32,
                    },
                    Severity::Refuse
                ),
                (Concern::UnverifiedInputAmounts, Severity::Refuse),
            ]
        );
    }

    #[test]
    fn a_taproot_previous_tx_is_still_checked() {
        let key = our_key(0, 3);
        let mut psbt = taproot_spending(&key);
        claim_tap(&mut psbt, 0, &key);
        let mut lie = psbt.inputs[0].non_witness_utxo.as_ref().unwrap().output[0].clone();
        lie.value = sats(1);
        psbt.inputs[0].witness_utxo = Some(lie);

        let (_, findings) = run_taproot(&psbt);
        assert_eq!(
            findings.violations,
            [Violation::InconsistentInput { input: 0 }]
        );
    }

    /// [`run`] against the P2SH-P2WPKH wallet.
    fn run_nested(psbt: &Psbt) -> (Option<VerifiedInputs>, Findings) {
        let psbt = parse(&psbt.serialize()).expect("a test PSBT parses");
        let mut findings = Findings::default();
        let secp = Secp256k1::verification_only();
        let verified = verify_inputs(&psbt, &sh_wpkh_wallet(), &secp, &mut findings);
        (verified, findings)
    }

    /// A PSBT spending one P2SH-P2WPKH coin of [`sh_wpkh_wallet`] per key,
    /// each with only `witness_utxo`, claimed with its redeem script.
    fn nested_spending(keys: &[Key]) -> Psbt {
        let prevs = (keys.iter().enumerate())
            .map(|(tag, key)| previous_tx(&p2sh_p2wpkh(key), 50_000, tag as u32))
            .collect::<Vec<_>>();
        let mut psbt = psbt_spending(&prevs.iter().collect::<Vec<_>>());
        for (index, (prev, key)) in prevs.iter().zip(keys).enumerate() {
            psbt.inputs[index].witness_utxo = Some(prev.output[0].clone());
            psbt.inputs[index].redeem_script = Some(key.script.clone());
            claim(&mut psbt, index, key);
        }
        psbt
    }

    #[test]
    fn a_nested_segwit_input_is_proven_ours() {
        let key = our_key(0, 3);
        let (verified, findings) = run_nested(&nested_spending(&[key]));
        assert!(findings.violations.is_empty());
        assert!(findings.concerns.is_empty());
        let ours = verified.unwrap().proven[0].key.unwrap();
        assert_eq!((ours.branch, ours.index), (Branch::Receive, 3));
    }

    #[test]
    fn a_redeem_script_other_than_the_proven_keys_is_false() {
        let mut psbt = nested_spending(&[our_key(0, 3)]);
        psbt.inputs[0].redeem_script = Some(our_key(0, 4).script);

        let (_, findings) = run_nested(&psbt);
        assert_eq!(
            findings.violations,
            [Violation::FalseInputClaim { input: 0 }]
        );
    }

    #[test]
    fn a_nested_segwit_input_needs_no_redeem_script() {
        let mut psbt = nested_spending(&[our_key(0, 3)]);
        psbt.inputs[0].redeem_script = None;

        let (_, findings) = run_nested(&psbt);
        assert!(findings.violations.is_empty());
    }

    #[test]
    fn nested_segwit_amounts_follow_the_bip143_rules() {
        // As for P2WPKH, two inputs with only `witness_utxo` are unproven.
        let (verified, findings) = run_nested(&nested_spending(&[our_key(0, 3), our_key(0, 4)]));
        assert_eq!(
            amounts(&verified.unwrap()),
            [
                AmountCheck::Unverified(sats(50_000)),
                AmountCheck::Unverified(sats(50_000))
            ]
        );
        assert_eq!(
            findings.concerns,
            [(Concern::UnverifiedInputAmounts, Severity::Refuse)]
        );
    }

    #[test]
    fn a_bare_p2wpkh_coin_isnt_a_nested_segwit_wallets() {
        let key = our_key(0, 3);
        let prev = previous_tx(&key.script, 50_000, 1);
        let mut psbt = psbt_spending(&[&prev]);
        psbt.inputs[0].non_witness_utxo = Some(prev);
        claim(&mut psbt, 0, &key);

        let (_, findings) = run_nested(&psbt);
        assert!(
            findings
                .violations
                .contains(&Violation::FalseInputClaim { input: 0 })
        );
    }
}
