//! Prints what a PSBT really does, as a signer would show it before signing,
//! and signs it if nothing blocks it.
//!
//! ```text
//! cargo run --example summary -- <psbt-file> <descriptor> [<root-key>]
//! ```
//!
//! The PSBT file may be binary or base64. The descriptor is the wallet's
//! public multipath descriptor, e.g. `wpkh([fingerprint/84'/1'/0']tpub.../<0;1>/*)` or
//! `tr([fingerprint/86'/1'/0']tpub.../<0;1>/*)`.
//! Try it with the regtest fixtures:
//!
//! ```text
//! cargo run --example summary -- \
//!     crates/psbt-guard/tests/fixtures/regtest/fake-change.psbt \
//!     "$(cat crates/psbt-guard/tests/fixtures/regtest/wallet.descriptor)"
//! ```
//!
//! With the wallet's root private key (`tprv...`) as a third argument, an
//! approved PSBT is signed and printed in base64. The fixtures' wallet uses a
//! public test key, `wallet.tprv`:
//!
//! ```text
//! cargo run --example summary -- \
//!     crates/psbt-guard/tests/fixtures/regtest/with-change.psbt \
//!     "$(cat crates/psbt-guard/tests/fixtures/regtest/wallet.descriptor)" \
//!     "$(cat crates/psbt-guard/tests/fixtures/regtest/wallet.tprv)"
//! ```
//!
//! The crate returns findings as data; translating them into words is the
//! signer's job, done here in English.

use std::process::ExitCode;
use std::{env, fs};

use psbt_guard::bitcoin::base64::Engine;
use psbt_guard::bitcoin::base64::engine::general_purpose::STANDARD;
use psbt_guard::bitcoin::bip32::Xpriv;
use psbt_guard::bitcoin::{Address, Amount, Network, Script};
use psbt_guard::{
    AmountCheck, Concern, FeeBasis, Output, OutputKind, Policy, Severity, Violation, Wallet,
    analyze, sign,
};

/// The network the example runs on: the crate supports test networks only.
const NETWORK: Network = Network::Regtest;

fn main() -> ExitCode {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let (psbt_file, descriptor, root_key) = match &args[..] {
        [psbt, descriptor] => (psbt, descriptor, None),
        [psbt, descriptor, key] => (psbt, descriptor, Some(key)),
        _ => {
            eprintln!(
                "usage: cargo run --example summary -- <psbt-file> <descriptor> [<root-key>]"
            );
            return ExitCode::FAILURE;
        }
    };
    let master = match root_key.map(|key| key.trim().parse::<Xpriv>()) {
        None => None,
        Some(Ok(master)) => Some(master),
        Some(Err(error)) => {
            eprintln!("root key: {error}");
            return ExitCode::FAILURE;
        }
    };
    let wallet = match Wallet::new(descriptor, NETWORK) {
        Ok(wallet) => wallet,
        Err(error) => {
            eprintln!("wallet: {error}");
            return ExitCode::FAILURE;
        }
    };
    let psbt = match fs::read(psbt_file) {
        Ok(bytes) => decode(bytes),
        Err(error) => {
            eprintln!("{psbt_file}: {error}");
            return ExitCode::FAILURE;
        }
    };

    let analysis = analyze(&psbt, &wallet, &Policy::strict());

    if let Some(summary) = analysis.summary() {
        println!("Inputs");
        for (index, input) in summary.inputs.iter().enumerate() {
            println!("  #{index}  {}", amount_check(input.amount));
        }
        println!("Outputs");
        for (index, output) in summary.outputs.iter().enumerate() {
            println!(
                "  #{index}  {}  {:<16}  {}",
                btc(output.amount),
                kind(output),
                address(&output.script_pubkey),
            );
        }
        match summary.fee {
            Some(fee) => println!("Fee\n      {}", amount_check(fee)),
            None => println!("Fee\n      none: the outputs exceed the inputs"),
        }
    } else {
        println!("No summary: the PSBT can't be analysed.");
    }

    println!("Findings");
    let mut refuse = !analysis.violations().is_empty();
    let mut warn = false;
    for violation in analysis.violations() {
        println!("  refuse  {}", describe_violation(violation));
    }
    for (concern, severity) in analysis.concerns() {
        let label = match severity {
            Severity::Refuse => {
                refuse = true;
                "refuse"
            }
            Severity::Warn => {
                warn = true;
                "warn  "
            }
            Severity::Info => "info  ",
        };
        println!("  {label}  {}", describe_concern(concern));
    }
    if analysis.violations().is_empty() && analysis.concerns().is_empty() {
        println!("  none");
    }

    println!();
    println!(
        "{}",
        if refuse {
            "REFUSED: don't sign this PSBT."
        } else if warn {
            "Sign only after confirming the warnings above."
        } else {
            "Verified: safe to approve if the outputs are what you meant to send."
        }
    );

    let Some(master) = master else {
        return ExitCode::SUCCESS;
    };
    // A real signer asks the user to confirm each warning and passes them as
    // acks; this example confirms none, so a warning blocks signing too.
    let Ok(approved) = analysis.approve(&[]) else {
        println!("Not signed.");
        return ExitCode::SUCCESS;
    };
    // Fresh BIP340 auxiliary randomness for Taproot signatures; the crate
    // has none of its own.
    let aux_rand = psbt_guard::bitcoin::secp256k1::rand::random();
    match sign(approved, &master, aux_rand) {
        Ok(signed) => {
            println!();
            println!("Signed PSBT");
            println!("{}", STANDARD.encode(signed.serialize()));
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("not signed: {error}");
            ExitCode::FAILURE
        }
    }
}

/// A PSBT file holds raw bytes, which start with the BIP174 magic, or base64.
fn decode(bytes: Vec<u8>) -> Vec<u8> {
    if bytes.starts_with(b"psbt\xff") {
        return bytes;
    }
    let text = String::from_utf8_lossy(&bytes);
    // Not base64 either: hand the bytes over, and the crate reports them.
    STANDARD.decode(text.trim()).unwrap_or(bytes)
}

/// In whole bitcoin with 8 decimals, from integer satoshis: a float can't
/// hold every amount up to 21 million bitcoin exactly.
fn btc(amount: Amount) -> String {
    let sats = amount.to_sat();
    let whole = format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000);
    format!("{whole:>17} BTC")
}

fn amount_check(check: AmountCheck) -> String {
    match check {
        AmountCheck::Verified(amount) => format!("{}  verified", btc(amount)),
        AmountCheck::Unverified(amount) => format!("{}  NOT verified", btc(amount)),
    }
}

fn kind(output: &Output) -> String {
    match output.kind {
        // Data, not a payment: the amount, if any, is burned.
        OutputKind::Spend if output.script_pubkey.is_op_return() => "data (OP_RETURN)".into(),
        OutputKind::Spend => "spend".into(),
        OutputKind::Change { index } => format!("change #{index}"),
        OutputKind::SelfTransfer { index } => format!("to yourself #{index}"),
        _ => "unknown".into(),
    }
}

fn address(script: &Script) -> String {
    match Address::from_script(script, NETWORK) {
        Ok(address) => address.to_string(),
        Err(_) => format!("script {script}"),
    }
}

fn describe_violation(violation: &Violation) -> String {
    match violation {
        Violation::Malformed => "Not a valid PSBT.".into(),
        Violation::NoInputs => "The PSBT spends nothing: there is nothing to sign.".into(),
        Violation::OutputsExceedInputs => {
            "The outputs add up to more than the inputs: no node would accept it.".into()
        }
        Violation::MixedInputPolicies => "Some inputs don't belong to this wallet.".into(),
        Violation::MissingInputUtxo { input } => {
            format!("Input #{input} doesn't say what it spends: its amount is unknown.")
        }
        Violation::FakeChange { output } => {
            format!("Output #{output} claims to be your change, but it doesn't pay your wallet.")
        }
        Violation::FalseInputClaim { input } => {
            format!("Input #{input} claims a key of your wallet that isn't yours.")
        }
        Violation::InconsistentInput { input } => {
            format!("The PSBT contradicts itself about input #{input}.")
        }
        // New findings may come in any 0.0.x release: refuse what we can't describe.
        _ => format!("Unknown problem: {violation:?}"),
    }
}

fn describe_concern(concern: &Concern) -> String {
    match concern {
        Concern::UnverifiedInputAmounts => {
            "Input amounts can't be proven: the real fee could be far higher.".into()
        }
        Concern::NonStandardSighash { input, sighash } => format!(
            "Input #{input} asks for sighash {sighash:#x}: its signature could be reused in a transaction you never saw."
        ),
        Concern::HighFee {
            fee,
            rate_sat_vb,
            basis,
        } => {
            let basis = match basis {
                FeeBasis::Sent(sent) => format!("{} sat sent", sent.to_sat()),
                FeeBasis::Inputs(inputs) => format!("{} sat spent", inputs.to_sat()),
                _ => format!("{basis:?}"),
            };
            format!(
                "The fee is {} sat ({rate_sat_vb} sat/vB) for {basis}: above your limits.",
                fee.to_sat()
            )
        }
        Concern::ChangeIndexBeyondWindow { output, index } => format!(
            "Output #{output} is yours, at index {index}: far beyond your other addresses, where your wallet may never find it."
        ),
        Concern::OpReturnBurn { output, amount } => format!(
            "Output #{output} is OP_RETURN data carrying {} sat: that amount is burned, paid to no one.",
            amount.to_sat()
        ),
        _ => format!("Unknown concern: {concern:?}"),
    }
}
