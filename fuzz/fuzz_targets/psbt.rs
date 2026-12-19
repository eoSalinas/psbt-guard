//! `analyze`, `approve` and `sign` on arbitrary bytes.
//!
//! Each input is analysed against every wallet, under a strict and a lenient
//! policy. Beyond never panicking, the target checks that:
//!
//! - a summary adds up: inputs = outputs + fee, and the fee is verified only
//!   when every input amount is;
//! - `sign` changes nothing in the PSBT but signatures, and removes none.

#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use psbt_guard::bitcoin::bip32::Xpriv;
use psbt_guard::bitcoin::{Amount, Network, Psbt};
use psbt_guard::{
    AmountCheck, Analysis, Concern, Policy, Severity, Summary, Wallet, analyze, sign,
};

/// The regtest fixtures' wallets, one per script type, all of `MASTER`.
const OURS: [&str; 3] = [
    include_str!("../../crates/psbt-guard/tests/fixtures/regtest/wallet.descriptor"),
    include_str!("../../crates/psbt-guard/tests/fixtures/regtest/sh-wpkh-wallet.descriptor"),
    include_str!("../../crates/psbt-guard/tests/fixtures/regtest/tr-wallet.descriptor"),
];

/// SeedSigner's wallets, whose private key the fixtures don't have: their
/// PSBTs are analysed, never signed.
const THEIRS: [&str; 3] = [
    include_str!("../../crates/psbt-guard/tests/vectors/seedsigner/wallet-0fb882ff.descriptor"),
    include_str!(
        "../../crates/psbt-guard/tests/vectors/seedsigner/wallet-0fb882ff-sh-wpkh.descriptor"
    ),
    include_str!("../../crates/psbt-guard/tests/vectors/seedsigner/wallet-0fb882ff-tr.descriptor"),
];

static MASTER: LazyLock<Xpriv> = LazyLock::new(|| {
    include_str!("../../crates/psbt-guard/tests/fixtures/regtest/wallet.tprv")
        .trim()
        .parse()
        .unwrap()
});

static WALLETS: LazyLock<Vec<(Wallet, bool)>> = LazyLock::new(|| {
    let wallet = |descriptor: &str| Wallet::new(descriptor.trim(), Network::Regtest).unwrap();
    OURS.iter()
        .map(|descriptor| (wallet(descriptor), true))
        .chain(THEIRS.iter().map(|descriptor| (wallet(descriptor), false)))
        .collect()
});

/// Every concern a warning, with no fee limit, so more PSBTs reach `sign`.
fn lenient() -> Policy {
    let mut policy = Policy::strict();
    policy.unverified_input_amounts = Severity::Warn;
    policy.nonstandard_sighash = Severity::Warn;
    policy.high_fee = Severity::Warn;
    policy.max_fee_rate_sat_vb = None;
    policy.max_fee_percent = None;
    policy.change_index_beyond_window = Severity::Warn;
    policy.op_return_burn = Severity::Warn;
    policy
}

fuzz_target!(|data: &[u8]| {
    let policies = [Policy::strict(), lenient()];
    for (wallet, ours) in WALLETS.iter() {
        for policy in &policies {
            let analysis = analyze(data, wallet, policy);
            if let Some(summary) = analysis.summary() {
                check_summary(summary);
            }
            if *ours {
                check_signing(data, &analysis);
            }
        }
    }
});

fn amount(check: AmountCheck) -> Amount {
    match check {
        AmountCheck::Verified(amount) | AmountCheck::Unverified(amount) => amount,
    }
}

fn check_summary(summary: &Summary) {
    let Some(fee) = summary.fee else {
        return;
    };
    let inputs = summary
        .inputs
        .iter()
        .try_fold(Amount::ZERO, |sum, input| {
            sum.checked_add(amount(input.amount))
        })
        .expect("a fee with inputs that overflow");
    let outputs = summary
        .outputs
        .iter()
        .try_fold(Amount::ZERO, |sum, output| sum.checked_add(output.amount))
        .expect("a fee with outputs that overflow");
    assert_eq!(inputs, outputs + amount(fee), "inputs != outputs + fee");

    let all_verified = summary
        .inputs
        .iter()
        .all(|input| matches!(input.amount, AmountCheck::Verified(_)));
    assert_eq!(
        matches!(fee, AmountCheck::Verified(_)),
        all_verified,
        "the fee is verified iff every input amount is"
    );
}

fn check_signing(data: &[u8], analysis: &Analysis) {
    let acks: Vec<Concern> = analysis
        .concerns()
        .iter()
        .map(|(concern, _)| concern.clone())
        .collect();
    let Ok(approved) = analysis.approve(&acks) else {
        return;
    };
    let original = Psbt::deserialize(data).expect("approved a PSBT that doesn't parse");
    let Ok(mut signed) = sign(approved, &MASTER, [1; 32]) else {
        return;
    };

    assert_eq!(signed.inputs.len(), original.inputs.len());
    for (signed, original) in signed.inputs.iter_mut().zip(&original.inputs) {
        for (key, signature) in &original.partial_sigs {
            assert!(
                signed.partial_sigs.contains_key(key),
                "sign removed a signature: {signature:?}"
            );
        }
        if original.tap_key_sig.is_some() {
            assert!(signed.tap_key_sig.is_some(), "sign removed a signature");
        }
        signed.partial_sigs = original.partial_sigs.clone();
        signed.tap_key_sig = original.tap_key_sig;
    }
    assert_eq!(signed, original, "sign changed more than signatures");
}
