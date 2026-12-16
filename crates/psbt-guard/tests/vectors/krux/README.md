# Krux attack corpus

PSBTs from the test suite of [Krux](https://github.com/selfcustody/krux), at
commit [`659df8d3`](https://github.com/selfcustody/krux/tree/659df8d38f2a1f92ca1f96180a818659a2e90240)
on `develop`. Krux is by the Krux contributors, under the MIT license (its
repository is MIT or Apache-2.0). `tests/krux.rs` runs every case through
`analyze()`.

All cases use Krux's test wallet: the BIP84 test vector mnemonic
(`abandon` ×11 `about`), fingerprint `73c5da0a`, the same wallet as the regtest
fixtures. `wallet.descriptor` is its P2WPKH descriptor.

## How the files were made

Krux builds most of its test PSBTs in Python at test time. To get the exact
bytes, its PSBT tests (`tests/test_psbt.py`, `tests/test_psbt_input_amounts.py`)
were run with every PSBT handed to `PSBTSigner` recorded, and the attack cases
kept, without duplicates. No Krux code is in this repository: only the PSBTs,
re-encoded as base64.

The sighash cases are the exception: Krux sets the sighash on the parsed PSBT
inside the test, so the bytes carry none. Cases 22 to 25 are Krux's
`P2WPKH_PSBT` with the same sighash written into input 0.

## Cases

| File | Krux test | Expected here |
|---|---|---|
| 01–05 `forged-change-*` | `test_outputs_singlesig_forged_ownership` (P2WPKH variants) | `FakeChange { output: 0 }` |
| 06 `fabricated-non-witness-utxo` | `test_rejects_fabricated_non_witness_utxo` | `InconsistentInput { input: 0 }` |
| 07 `witness-utxo-contradicting-previous-tx` | `test_rejects_witness_utxo_contradicting_previous_tx` | `InconsistentInput { input: 0 }`, and `HighFee`: the input's 10 BTC would be fee |
| 08 `outputs-exceed-inputs` | `test_rejects_outputs_exceeding_inputs` | `OutputsExceedInputs` |
| 09–10 `no-inputs-*` | `test_rejects_psbt_without_inputs` (version 0) | `NoInputs` |
| 11 `two-unproven-amounts` | `test_warns_when_amounts_are_unverifiable` | `UnverifiedInputAmounts` |
| 12–14 `unproven-amounts-*` | `test_segwit_input_amounts_are_verified` (an expected failure in Krux) | `UnverifiedInputAmounts`; 12 also `HighFee`, the lie showing as a 1 BTC fee |
| 15 `two-inputs-with-previous-txs` | `test_no_warning_with_previous_transactions` | nothing |
| 16 `single-unproven-input` | `test_no_warning_for_single_input` | `HighFee`: an 11% fee, above the strict policy's 10% |
| 17 `zero-fee` | `test_accepts_zero_fee` | nothing |
| 18 `legacy-input-without-previous-tx` | `test_rejects_legacy_input_without_previous_tx` | `MixedInputPolicies` (a P2PKH input isn't this wallet's) |
| 19–20 `*-at-index-window` | `test_distant_own_index_is_flagged` (index 1000, not flagged) | nothing; change and self-transfer at index 1000 |
| 21 `op-return-zero-value` | `test_init_fails_with_op_return_output` | nothing (Krux refuses any `OP_RETURN`) |
| 22 `sighash-all` | `test_check_sighash_allows_default_and_all` | nothing |
| 23–25 `sighash-*` | `test_check_sighash_rejects_*` | `NonStandardSighash { input: 0, .. }`, and `UnverifiedInputAmounts`: without `SIGHASH_ALL`, a single input's amount needs the previous transaction |
| 26–31 `*-beyond-index-window`, `*-at-huge-index*` | `test_distant_own_index_is_flagged` | `ChangeIndexBeyondWindow`; `FalseInputClaim` too for the fake input entries |
| 39–40 `p2tr-*` | `test_outputs_singlesig_forged_ownership` | `FakeChange`, with the `tr` wallet |

Ignored until the crate supports them:

| File | Krux test | Waits for |
|---|---|---|
| 32 `op-return-with-value` | `test_init_fails_with_op_return_output` | [#37](https://github.com/eoSalinas/psbt-guard/issues/37), 0.0.5 |
| 33–34 `*-psbt-v2` | `test_rejects_psbt_without_inputs` (version 2) | [#31](https://github.com/eoSalinas/psbt-guard/issues/31), 0.1.0 |
| 35–36 `p2sh-p2wpkh-*` | `test_outputs_singlesig_forged_ownership` | [#91](https://github.com/eoSalinas/psbt-guard/issues/91), 0.0.6 |
| 37–38 `p2pkh-*` | `test_outputs_singlesig_forged_ownership` | [#92](https://github.com/eoSalinas/psbt-guard/issues/92) |

## Where we differ from Krux

- **Unproven amounts:** with two or more inputs, Krux warns when any amount
  is unproven, and signs if the user goes on. Here the strict policy refuses
  two or more unproven amounts, and accepts a single unproven input among
  proven ones, which Krux still warns about ([#21](https://github.com/eoSalinas/psbt-guard/issues/21)).
- **`OP_RETURN`:** Krux refuses any; here one that burns nothing is a plain
  output, and one that burns funds will be a `Concern` ([#37](https://github.com/eoSalinas/psbt-guard/issues/37)).
- **Index window:** none. Like Krux, own outputs more than 1000 indexes
  above the inputs are flagged (`Policy::change_index_window`), and an input
  claim that the wallet refutes doesn't widen the window.
