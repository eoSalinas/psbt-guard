//! The Krux attack corpus, in `tests/vectors/krux/`. See its README for the
//! source of each case.

use std::fs;
use std::path::PathBuf;

use psbt_guard::bitcoin::base64::Engine;
use psbt_guard::bitcoin::base64::engine::general_purpose::STANDARD;
use psbt_guard::bitcoin::{Amount, Network};
use psbt_guard::{
    Analysis, Concern, FeeBasis, OutputKind, Policy, Severity, Violation, Wallet, analyze,
};

/// The Krux test wallet as P2WPKH, the wallet type 0.0.2 supports.
const WPKH: &str = "wpkh([73c5da0a/84h/1h/0h]tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M/<0;1>/*)";

fn vectors() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/krux")
}

fn analyze_case(file: &str, descriptor: &str) -> Analysis {
    let text = fs::read_to_string(vectors().join(file)).unwrap();
    let psbt = STANDARD.decode(text.trim()).unwrap();
    let wallet = Wallet::new(descriptor, Network::Regtest).unwrap();
    analyze(&psbt, &wallet, &Policy::strict())
}

fn concerns(analysis: &Analysis) -> Vec<Concern> {
    analysis
        .concerns()
        .iter()
        .map(|(concern, _)| concern.clone())
        .collect()
}

/// Whether a signer with the default severities refuses the PSBT.
fn is_refused(analysis: &Analysis) -> bool {
    !analysis.violations().is_empty()
        || (analysis.concerns().iter()).any(|(_, severity)| *severity == Severity::Refuse)
}

/// The descriptor file is the wallet the test uses.
#[test]
fn the_descriptor_file_is_the_test_wallet() {
    let file = fs::read_to_string(vectors().join("wallet.descriptor")).unwrap();
    assert_eq!(file.trim(), WPKH);
}

/// Every case in scope for 0.0.2, with the findings it must produce.
#[test]
fn cases_in_scope() {
    use Violation::*;
    let unverified: &[Concern] = &[Concern::UnverifiedInputAmounts];
    let high_fee = |fee, rate_sat_vb, sent| Concern::HighFee {
        fee: Amount::from_sat(fee),
        rate_sat_vb,
        basis: FeeBasis::Sent(Amount::from_sat(sent)),
    };
    let cases: &[(&str, &[Violation], &[Concern])] = &[
        (
            "01-forged-change-keeps-our-key.psbt",
            &[FakeChange { output: 0 }],
            &[],
        ),
        (
            "02-forged-change-lists-other-key.psbt",
            &[FakeChange { output: 0 }],
            &[],
        ),
        (
            "03-forged-change-paying-key-first.psbt",
            &[FakeChange { output: 0 }],
            &[],
        ),
        (
            "04-forged-change-paying-key-last.psbt",
            &[FakeChange { output: 0 }],
            &[],
        ),
        (
            "05-forged-change-receive-path.psbt",
            &[FakeChange { output: 0 }],
            &[],
        ),
        (
            "06-fabricated-non-witness-utxo.psbt",
            &[InconsistentInput { input: 0 }],
            &[],
        ),
        // The input holds 10 BTC: all of it but the payment would be fee.
        (
            "07-witness-utxo-contradicting-previous-tx.psbt",
            &[InconsistentInput { input: 0 }],
            &[high_fee(999_900_000, 9_090_000, 100_000)],
        ),
        ("08-outputs-exceed-inputs.psbt", &[OutputsExceedInputs], &[]),
        ("09-no-inputs-no-outputs.psbt", &[NoInputs], &[]),
        ("10-no-inputs-op-return-output.psbt", &[NoInputs], &[]),
        ("11-two-unproven-amounts.psbt", &[], unverified),
        // The lie the attack relies on shows as a fee of 1 BTC.
        (
            "12-unproven-amounts-a.psbt",
            &[],
            &[
                Concern::UnverifiedInputAmounts,
                high_fee(100_010_000, 561_853, 99_990_000),
            ],
        ),
        ("13-unproven-amounts-b.psbt", &[], unverified),
        ("14-unproven-amounts-c.psbt", &[], unverified),
        ("15-two-inputs-with-previous-txs.psbt", &[], &[]),
        // An 11% fee, above the strict policy's 10%.
        (
            "16-single-unproven-input.psbt",
            &[],
            &[high_fee(10_000, 90, 90_000)],
        ),
        ("17-zero-fee.psbt", &[], &[]),
        // Refused for spending a P2PKH input, which isn't this wallet's.
        (
            "18-legacy-input-without-previous-tx.psbt",
            &[MixedInputPolicies],
            &[],
        ),
        ("19-change-at-index-window.psbt", &[], &[]),
        ("20-self-transfer-at-index-window.psbt", &[], &[]),
        // Krux refuses any OP_RETURN; one that burns nothing is a plain output here.
        ("21-op-return-zero-value.psbt", &[], &[]),
        ("22-sighash-all.psbt", &[], &[]),
    ];
    for (file, violations, expected_concerns) in cases {
        let analysis = analyze_case(file, WPKH);
        assert_eq!(analysis.violations(), *violations, "{file}");
        assert_eq!(concerns(&analysis), *expected_concerns, "{file}");
    }
}

/// Own outputs at index 1000, the edge of Krux's window, are still ours.
#[test]
fn own_outputs_at_the_index_window() {
    let kinds = |file| {
        let analysis = analyze_case(file, WPKH);
        let summary = analysis.summary().expect("a summary");
        summary
            .outputs
            .iter()
            .map(|o| o.kind.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        kinds("19-change-at-index-window.psbt")[0],
        OutputKind::Change { index: 1000 }
    );
    assert_eq!(
        kinds("20-self-transfer-at-index-window.psbt")[0],
        OutputKind::SelfTransfer { index: 1000 }
    );
}

#[test]
fn non_standard_sighash_is_refused() {
    for (file, sighash) in [
        ("23-sighash-none.psbt", 0x02),
        ("24-sighash-single.psbt", 0x03),
        ("25-sighash-all-anyonecanpay.psbt", 0x81),
    ] {
        // The cases carry only `witness_utxo`: without `SIGHASH_ALL`, even a
        // single input's amount needs the previous transaction.
        let analysis = analyze_case(file, WPKH);
        assert_eq!(
            concerns(&analysis),
            [
                Concern::NonStandardSighash { input: 0, sighash },
                Concern::UnverifiedInputAmounts
            ],
            "{file}"
        );
        assert!(is_refused(&analysis), "{file}");
    }
}

/// Our outputs more than 1000 indexes above the inputs' (all at index 0).
/// The fake input entries claim a high index to widen the window: they are
/// refuted, and a refuted claim doesn't widen it.
#[test]
fn own_outputs_beyond_the_index_window_are_flagged() {
    use Violation::*;
    for (file, violations, index) in [
        ("26-change-beyond-index-window.psbt", &[][..], 1001),
        ("27-change-at-huge-index.psbt", &[], 123_456_789),
        (
            "28-change-at-huge-index-fake-input-entry.psbt",
            &[FalseInputClaim { input: 0 }],
            123_456_789,
        ),
        ("29-self-transfer-beyond-index-window.psbt", &[], 1001),
        ("30-self-transfer-at-huge-index.psbt", &[], 123_456_789),
        (
            "31-self-transfer-at-huge-index-fake-input-entry.psbt",
            &[FalseInputClaim { input: 0 }],
            123_456_789,
        ),
    ] {
        let analysis = analyze_case(file, WPKH);
        assert_eq!(analysis.violations(), violations, "{file}");
        assert_eq!(
            concerns(&analysis),
            [Concern::ChangeIndexBeyondWindow { output: 0, index }],
            "{file}"
        );
        assert!(is_refused(&analysis), "{file}");
    }
}

#[test]
fn op_return_burning_funds_is_reported() {
    let analysis = analyze_case("32-op-return-with-value.psbt", WPKH);
    assert!(analysis.violations().is_empty());
    assert_eq!(
        concerns(&analysis),
        [Concern::OpReturnBurn {
            output: 2,
            amount: Amount::from_sat(1_000)
        }]
    );
    assert!(is_refused(&analysis));
}

#[test]
#[ignore = "version 2 PSBTs: #31 (0.1.0)"]
fn version_2_psbts_with_no_inputs_are_refused() {
    for file in [
        "33-no-inputs-no-outputs-psbt-v2.psbt",
        "34-no-inputs-op-return-output-psbt-v2.psbt",
    ] {
        let analysis = analyze_case(file, WPKH);
        assert_eq!(analysis.violations(), [Violation::NoInputs], "{file}");
    }
}

/// Each case's forged change is refused, and its inputs are the wallet's.
fn assert_forged_change_refused(descriptor: &str, files: [&str; 2]) {
    for file in files {
        let analysis = analyze_case(file, descriptor);
        let violations = analysis.violations();
        assert!(
            !violations.contains(&Violation::MixedInputPolicies),
            "{file}"
        );
        assert!(
            violations
                .iter()
                .any(|v| matches!(v, Violation::FakeChange { .. })),
            "{file}"
        );
    }
}

#[test]
fn forged_nested_segwit_change_is_refused() {
    assert_forged_change_refused(
        "sh(wpkh([73c5da0a/49h/1h/0h]tpubDD7tXK8KeQ3YY83yWq755fHY2JW8Ha8Q765tknUM5rSvjPcGWfUppDFMpQ1ScziKfW3ZNtZvAD7M3u7bSs7HofjTD3KP3YxPK7X6hwV8Rk2/<0;1>/*))",
        [
            "35-p2sh-p2wpkh-forged-change-keeps-our-key.psbt",
            "36-p2sh-p2wpkh-forged-change-lists-other-key.psbt",
        ],
    );
}

#[test]
#[ignore = "P2PKH wallets: #92"]
fn forged_legacy_change_is_refused() {
    assert_forged_change_refused(
        "pkh([73c5da0a/44h/1h/0h]tpubDC5FSnBiZDMmhiuCmWAYsLwgLYrrT9rAqvTySfuCCrgsWz8wxMXUS9Tb9iVMvcRbvFcAHGkMD5Kx8koh4GquNGNTfohfk7pgjhaPCdXpoba/<0;1>/*)",
        [
            "37-p2pkh-forged-change-keeps-our-key.psbt",
            "38-p2pkh-forged-change-lists-other-key.psbt",
        ],
    );
}

/// The Krux test wallet as Taproot key-path (BIP86).
const TR: &str = "tr([73c5da0a/86h/1h/0h]tpubDDfvzhdVV4unsoKt5aE6dcsNsfeWbTgmLZPi8LQDYU2xixrYemMfWJ3BaVneH3u7DBQePdTwhpybaKRU95pi6PMUtLPBJLVQRpzEnjfjZzX/<0;1>/*)";

#[test]
fn forged_taproot_change_is_refused() {
    for file in [
        "39-p2tr-forged-change-keeps-our-key.psbt",
        "40-p2tr-forged-change-lists-other-key.psbt",
    ] {
        let analysis = analyze_case(file, TR);
        let violations = analysis.violations();
        assert!(
            !violations.contains(&Violation::MixedInputPolicies),
            "{file}: {violations:?}"
        );
        assert!(
            violations
                .iter()
                .any(|v| matches!(v, Violation::FakeChange { .. })),
            "{file}: {violations:?}"
        );
    }
}
