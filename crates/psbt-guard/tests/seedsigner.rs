//! The SeedSigner attack corpus, in `tests/vectors/seedsigner/`. Each case
//! and its expected findings are listed in `cases.txt`; see the README for
//! where they come from.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use psbt_guard::bitcoin::Network;
use psbt_guard::bitcoin::base64::Engine;
use psbt_guard::bitcoin::base64::engine::general_purpose::STANDARD;
use psbt_guard::{Analysis, Concern, Severity, Wallet, analyze};

fn vectors() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/seedsigner")
}

/// A line of `cases.txt`.
struct Case {
    file: String,
    wallet: String,
    status: String,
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
            let [file, wallet, status, violations, concerns] = <[String; 5]>::try_from(fields)
                .unwrap_or_else(|fields| panic!("bad line in cases.txt: {fields:?}"));
            Case {
                file,
                wallet,
                status,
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
    analyze(&psbt, &wallet)
}

fn is_refused(analysis: &Analysis) -> bool {
    !analysis.violations().is_empty()
        || (analysis.concerns().iter()).any(|(_, severity)| *severity == Severity::Refuse)
}

fn check(case: &Case) {
    let analysis = analyze_case(case);
    if case.violations == "refused" {
        assert!(is_refused(&analysis), "{}: not refused", case.file);
        return;
    }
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
    assert_eq!(listed.len(), 59);
    assert_eq!(
        listed.iter().cloned().collect::<BTreeSet<_>>(),
        psbt_files(&vectors())
    );

    let later = manifest(&vectors().join("later/cases.txt"))
        .into_iter()
        .map(|fields| fields[0].clone())
        .collect::<Vec<_>>();
    assert_eq!(later.len(), 118);
    assert_eq!(
        later.into_iter().collect::<BTreeSet<_>>(),
        psbt_files(&vectors().join("later"))
    );
}

#[test]
fn cases_in_scope() {
    let run = cases()
        .into_iter()
        .filter(|case| case.status == "run")
        .collect::<Vec<_>>();
    assert_eq!(run.len(), 47);
    run.iter().for_each(check);
}

#[test]
#[ignore = "claim rule: #39 (0.0.2)"]
fn cases_waiting_for_the_claim_rule() {
    let waiting = cases()
        .into_iter()
        .filter(|case| case.status == "ignore #39")
        .collect::<Vec<_>>();
    assert_eq!(waiting.len(), 12);
    waiting.iter().for_each(check);
}
