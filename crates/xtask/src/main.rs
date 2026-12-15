//! Development tasks, run with `cargo xtask <task>`.
//!
//! - `fake-change <in.psbt> <out.psbt> <script hex>`: turns a PSBT's change
//!   output into a payment to `script`, keeping the change's derivation path,
//!   so the output still claims to be ours. Used by the regtest fixtures.

use std::process::ExitCode;
use std::str::FromStr;
use std::{env, fs};

use bitcoin::{Psbt, ScriptBuf};

fn main() -> ExitCode {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let result = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["fake-change", input, output, script] => fake_change(input, output, script),
        _ => Err("usage: cargo xtask fake-change <in.psbt> <out.psbt> <script hex>".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn fake_change(input: &str, output: &str, script: &str) -> Result<(), String> {
    let text = fs::read_to_string(input).map_err(|e| format!("{input}: {e}"))?;
    let mut psbt = Psbt::from_str(text.trim()).map_err(|e| format!("{input}: {e}"))?;
    let attacker = ScriptBuf::from_hex(script).map_err(|e| format!("script: {e}"))?;

    // The change is the output that carries a derivation path, segwit v0
    // or Taproot.
    let mut change = psbt
        .outputs
        .iter()
        .enumerate()
        .filter(|(_, output)| {
            !output.bip32_derivation.is_empty() || !output.tap_key_origins.is_empty()
        })
        .map(|(index, _)| index);
    let (Some(index), None) = (change.next(), change.next()) else {
        return Err(format!("{input}: expected exactly one change output"));
    };

    psbt.unsigned_tx.output[index].script_pubkey = attacker;
    fs::write(output, format!("{psbt}\n")).map_err(|e| format!("{output}: {e}"))
}
