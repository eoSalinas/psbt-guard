//! The SeedSigner attack corpus, in `tests/vectors/seedsigner/`. Each case
//! and its expected findings are listed in `cases.txt`; see the README for
//! where they come from.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use psbt_guard::bitcoin::Network;
use psbt_guard::bitcoin::base64::Engine;
use psbt_guard::bitcoin::base64::engine::general_purpose::STANDARD;
use psbt_guard::{Analysis, Concern, Policy, Wallet, analyze};

fn vectors() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/seedsigner")
}

/// A line of `cases.txt`.
struct Case {
    file: String,
    wallet: String,
    violations: String,
    concerns: String,
}

/// The `|`-separated lines of a manifest, without comments.
fn manifest(path: &Path) -> Vec<Vec<String>> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .map(|line| {
            line.split(" | ")
                .map(|field| field.trim().to_owned())
                .collect()
        })
        .collect()
}

fn cases() -> Vec<Case> {
    manifest(&vectors().join("cases.txt"))
        .into_iter()
        .map(|fields| {
            let [file, wallet, violations, concerns] = <[String; 4]>::try_from(fields)
                .unwrap_or_else(|fields| panic!("bad line in cases.txt: {fields:?}"));
            Case {
                file,
                wallet,
                violations,
                concerns,
            }
        })
        .collect()
}

fn analyze_case(case: &Case) -> Analysis {
    let dir = vectors();
    let descriptor =
        fs::read_to_string(dir.join(format!("wallet-{}.descriptor", case.wallet))).unwrap();
    let wallet = Wallet::new(descriptor.trim(), Network::Regtest).unwrap();
    let psbt = STANDARD
        .decode(fs::read_to_string(dir.join(&case.file)).unwrap().trim())
        .unwrap();
    // The cases check proofs, and their fees are arbitrary: most would be
    // `HighFee` under any limit. Only the fee limits are lifted.
    let mut policy = Policy::strict();
    policy.max_fee_rate_sat_vb = None;
    policy.max_fee_percent = None;
    analyze(&psbt, &wallet, &policy)
}

fn check(case: &Case) {
    let analysis = analyze_case(case);
    let concerns = analysis
        .concerns()
        .iter()
        .map(|(c, _)| c.clone())
        .collect::<Vec<Concern>>();
    assert_eq!(
        format!("{:?}", analysis.violations()),
        case.violations,
        "{}",
        case.file
    );
    assert_eq!(format!("{concerns:?}"), case.concerns, "{}", case.file);
}

/// The `.psbt` files in a folder, by name.
fn psbt_files(dir: &Path) -> BTreeSet<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".psbt"))
        .collect()
}

#[test]
fn every_file_is_listed_once() {
    let listed = cases()
        .into_iter()
        .map(|case| case.file)
        .collect::<Vec<_>>();
    assert_eq!(listed.len(), 76);
    assert_eq!(
        listed.iter().cloned().collect::<BTreeSet<_>>(),
        psbt_files(&vectors())
    );

    let later = manifest(&vectors().join("later/cases.txt"))
        .into_iter()
        .map(|fields| fields[0].clone())
        .collect::<Vec<_>>();
    assert_eq!(later.len(), 101);
    assert_eq!(
        later.into_iter().collect::<BTreeSet<_>>(),
        psbt_files(&vectors().join("later"))
    );
}

#[test]
fn every_case() {
    cases().iter().for_each(check);
}
