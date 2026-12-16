//! The BIP174 test vectors, in `tests/vectors/bip174/`.

use std::fs;
use std::path::PathBuf;

use psbt_guard::bitcoin::Network;
use psbt_guard::bitcoin::base64::Engine;
use psbt_guard::bitcoin::base64::engine::general_purpose::STANDARD;
use psbt_guard::{Analysis, Policy, Violation, Wallet, analyze};

/// Every vector in a group, by file name, analysed against the regtest wallet.
/// None of them belongs to it: the vectors test parsing, not the wallet.
fn analyze_group(group: &str, expected: usize) -> Vec<(String, Analysis)> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests");
    let descriptor = fs::read_to_string(root.join("fixtures/regtest/wallet.descriptor")).unwrap();
    let wallet = Wallet::new(descriptor.trim(), Network::Regtest).unwrap();

    let mut files = fs::read_dir(root.join("vectors/bip174").join(group))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "psbt"))
        .collect::<Vec<_>>();
    files.sort();
    assert_eq!(files.len(), expected, "vectors in {group}/");

    files
        .into_iter()
        .map(|path| {
            let psbt = STANDARD
                .decode(fs::read_to_string(&path).unwrap().trim())
                .unwrap();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            (name, analyze(&psbt, &wallet, &Policy::strict()))
        })
        .collect()
}

fn is_malformed(analysis: &Analysis) -> bool {
    analysis.violations().contains(&Violation::Malformed)
}

#[test]
fn invalid_psbts_are_malformed() {
    for (name, analysis) in analyze_group("invalid", 20) {
        assert_eq!(analysis.violations(), [Violation::Malformed], "{name}");
        assert!(analysis.summary().is_none(), "{name}");
    }
}

#[test]
fn valid_psbts_parse() {
    for (name, analysis) in analyze_group("valid", 10) {
        assert!(
            !is_malformed(&analysis),
            "{name}: {:?}",
            analysis.violations()
        );
    }
}

/// Valid for BIP174, but there is nothing to verify or sign.
#[test]
fn valid_psbts_with_no_inputs_are_refused() {
    let no_inputs = analyze_group("valid", 10)
        .into_iter()
        .filter(|(name, _)| name.contains("0-inputs"))
        .collect::<Vec<_>>();
    assert_eq!(no_inputs.len(), 2);
    for (name, analysis) in no_inputs {
        assert_eq!(analysis.violations(), [Violation::NoInputs], "{name}");
        assert!(analysis.summary().is_none(), "{name}");
    }
}

/// BIP174 expects a signer to refuse these. They parse, so the refusal must
/// come from another check.
#[test]
fn psbts_failing_signer_checks_are_refused() {
    for (name, analysis) in analyze_group("signer", 4) {
        assert!(!is_malformed(&analysis), "{name}");
        assert!(!analysis.violations().is_empty(), "{name}");
    }
}
