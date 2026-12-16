# Design

This document records the decisions behind `psbt-guard` and why they were made. Code sketches show intent and may change before `0.1.0`. Disagree with a decision? Open an issue.

## The problem

A signer receives transactions built by a computer it cannot trust. That host can mark an attacker's output as change, hide an absurd fee, lie about input amounts, or request a dangerous sighash. The signer has to prove each of these facts itself.

Every signer does this today, and each reimplements it from scratch: Krux and SeedSigner in Python, BitBox02 and Keystone in Rust but tied to their product. No reusable, `no_std` crate does it. Signing is easy: `rust-bitcoin` and `secp256k1` do it in a few lines. Verifying first is the point.

## Scope

**Promise:** given a PSBT and a wallet, say what the transaction really does, and sign only what was verified and approved.

```
PSBT + descriptor ──▶ [verify] ──▶ summary ──▶ user confirms ──▶ [sign] ──▶ signed PSBT
                      psbt-guard               signer's UI          psbt-guard
```

**In:** wallet registration (descriptor), PSBT analysis (our inputs, validated change, destinations, fee, sighash), refusal policy, verified summary, signing. Keys come in ready-made; where they came from is not the crate's concern.

**Out:** wallet creation, seed backup formats, xpub/descriptor export, message signing (BIP322), transport (QR/UR/SD), UI, storage, entropy, drivers.

**The rule:** if it doesn't protect a PSBT, it doesn't belong in `psbt-guard`. Wallet registration is in because without it a multisig signer cannot prove change. Exporting an xpub protects nothing, so it is out. Being pure and testable is not enough to get in.

## Pure

Bytes and data in, decision and data out. No I/O, no randomness, no clock, no knowledge of screens, cameras or SD cards. If something needs the outside world, it isn't library code.

This keeps the crate testable with fixtures alone, and lets the same code run in a microcontroller signer, a desktop simulator or a coordinator doing a pre-check.

## Findings model

The crate never stops at the first problem and never decides on its own. It analyses everything and returns data.

Two things are kept apart:

1. **Detecting facts** ("the fee rate is 850 sat/vB", "input 2 uses `ALL|ANYONECANPAY`"). Objective, the same for everyone. This is the crate's job.
2. **Deciding what to do** with each fact: refuse, warn, inform. This depends on context, so the signer decides, through a `Policy`.

```rust
/// Always refused. No Policy field can change this.
pub enum Violation {
    Malformed,                                 // doesn't parse, or breaks BIP174
    NoInputs,                                  // nothing to verify or sign
    OutputsExceedInputs,                       // the transaction would create money
    MixedInputPolicies,                        // inputs don't all belong to the wallet's policy
    MissingInputUtxo { input: usize },         // no UTXO: amount and script unknown, nothing to check
    FakeChange { output: usize },              // a key source in our wallet the wallet's keys refute
    FalseInputClaim { input: usize },          // same, on an input
    InconsistentInput { input: usize },        // the PSBT contradicts itself about this input's amount or origin
}

/// Severity comes from the Policy.
pub enum Concern {
    UnverifiedInputAmounts,                                        // amounts the signatures don't protect can't be proven (BIP143)
    NonStandardSighash { input: usize, sighash: u32 },             // signs less than the whole transaction
    HighFee { fee: Amount, rate_sat_vb: u64, basis: FeeBasis },    // above the Policy's limits; basis: amount sent, or inputs if nothing leaves
    ChangeIndexBeyondWindow { output: usize, index: u32 },         // real change, too far above the inputs' indexes for a coordinator to find
    OpReturnBurn { output: usize, amount: Amount },                // an OP_RETURN output carrying an amount, which is burned
}

pub enum Severity { Refuse, Warn, Info }

/// Fields are private: only the crate builds an Analysis.
pub struct Analysis {
    summary: Option<Summary>,             // None if Malformed, or an input's amount is unknown
    violations: Vec<Violation>,
    concerns: Vec<(Concern, Severity)>,
}

/// Output amounts are part of the transaction, so they are facts.
/// Input amounts are not (BIP143), so the crate says how it knows them.
pub enum AmountCheck { Verified(Amount), Unverified(Amount) }

pub struct Summary {
    pub inputs: Vec<Input>,                // PSBT order; Input { amount: AmountCheck }
    pub outputs: Vec<Output>,              // PSBT order; script, Amount, Spend | Change | SelfTransfer
    pub fee: Option<AmountCheck>,         // Verified only if every input is
}
```

- **Findings are data, never strings.** The signer's UI translates them. The crate carries no text, which also suits `no_std`.
- **The crate never panics on any PSBT.** Hostile input becomes findings: a PSBT that could crash the signer would let an attacker take it down at will. Fuzzing checks this.
- **Tests assert the exact finding**, not just "it failed".
- **`Violation` vs `Concern`.** If everything were configurable, a misconfigured signer could accept anything. A `Violation` cannot be downgraded because there is no field to do it: the compiler protects, not discipline.
- **What makes a `Violation`.** No context makes accepting it reasonable: the transaction is invalid, the PSBT claims something about our wallet that the crate proves false, or what is needed to analyse it is missing. Anything where a reasonable signer could decide differently is a `Concern`.
- **An `Analysis` can't be forged.** Its fields are private and only `analyze()` builds one, because approving an `Analysis` will be what unlocks signing. A hand-built `Analysis` with no violations would bypass the whole check.
- **No path mismatch.** Signers like Krux check that an input's derivation path matches the wallet's. Here a path isn't compared, it is proven: an input is ours only when deriving its key source from the wallet produces its script. A source under the wallet's origin that doesn't is `FalseInputClaim`; one outside it (another account) proves nothing, so the input isn't ours and the PSBT is refused with `MixedInputPolicies`. No case is left where the key is ours and the path unexpected, so there is no `DerivationPathMismatch` concern. Change at an index a wallet won't scan is `ChangeIndexBeyondWindow`.
- **A summary is complete or absent.** When the PSBT doesn't parse or an input's amount is unknown (no UTXO, or only one that contradicts the input), there is no summary: an empty or partial one would understate what the transaction does. Violations about outputs are still reported.
- **Separate from the start.** Merging or splitting these later would break the API, so `0.0.2` already returned `Analysis`, even though severities were fixed until `Policy` arrived in `0.0.5`.

Every mature signer converged on severities, each in its own way (Krux: exceptions vs booleans; SeedSigner: attacks vs held findings vs warnings; Coldcard: fatal vs warnings plus `fee_limit`). The difference here is making that typed and reusable.

### Policy

`Policy` turns the decision into input data, like the PSBT and the descriptor. The crate stays pure.

```rust
#[non_exhaustive]                          // built from strict(), so a new concern is never left unset
pub struct Policy {
    pub unverified_input_amounts: Severity,
    pub nonstandard_sighash: Severity,
    pub high_fee: Severity,
    pub max_fee_rate_sat_vb: Option<u64>,  // None: no limit
    pub max_fee_percent: Option<u8>,
    pub change_index_beyond_window: Severity,
    pub change_index_window: u32,             // above the inputs' highest index
    pub op_return_burn: Severity,
}

impl Policy {
    pub fn strict() -> Self { /* everything Refuse, low limits */ }
}
```

Different contexts make different, legitimate choices:

- **High fee:** 300 sat/vB is normal at a mempool peak and a mistake on a quiet day. A hard-coded number is wrong in one of the two.
- **Unverified input amounts (BIP143):** many coordinators don't send `non_witness_utxo` for segwit inputs. One signer warns, a paranoid one refuses. Both are reasonable.
- **Non-standard sighash:** refused by default; a signer supporting a collaborative protocol can opt in to `ANYONECANPAY` as a warning. Loosening it never loosens anything else: the amount rules that rely on `SIGHASH_ALL` stop applying, so amounts need the previous transaction again.
- **Coordinator pre-check:** doesn't sign, so everything is `Info`.

`Policy::strict()` is the default, so loosening requires explicit code that is easy to find in an audit. And because the policy is data, a signer can show or log the active one.

## Typestate

### Signing

It should be impossible, at compile time, to sign without going through analysis:

```rust
impl Analysis {
    /// Passes only with no Violation, no Concern at Refuse,
    /// and every Concern at Warn acknowledged by the user.
    pub fn approve(self, acks: &[Concern]) -> Result<ApprovedPsbt, Blocked>;
}

pub fn sign(psbt: ApprovedPsbt, key: &Xpriv) -> Psbt; // never takes a raw Psbt
```

`ApprovedPsbt` has no public constructor. The crate's promise ("sign only what was verified") is enforced by the compiler instead of by the caller's discipline.

### Check order

The same idea applies inside the crate. The rule: never use a claim from the PSBT before verifying it (for example, the fee only reads input amounts that were already checked). The pipeline is typed: `Psbt ──▶ VerifiedInputs ──▶ VerifiedOutputs ──▶ Analysis`, each built only by the previous step, so fee code has no access to an unverified amount. The order of checks follows the pipeline documented in SeedSigner's `PSBTParser.parse()`.

## `no_std`

- `#![no_std]`, and `default-features = false` on every dependency.
- CI builds for `thumbv7em-none-eabihf` from day one. Bringing a crate back to `no_std` after it started depending on `std` is painful.
- Only building for a target without `std` proves it works. Cargo unifies features: one dependency enabling `std` enables it for the whole graph. That is why `bdk_wallet` doesn't build on bare metal even with `default-features = false`.
- `bitcoin` 0.32 and `miniscript` 13 build for `thumbv7em-none-eabihf` without `std` (BitBox02 uses `miniscript` this way in production).
- **`alloc` is required.** `rust-bitcoin`'s `Psbt` is built from `Vec`s, so the signer needs an allocator anyway. Findings use `Vec` too: `heapless` would add a capacity limit, and a full list would mean dropping a finding, without removing the allocator.
- **Size limits belong to the signer.** Memory is spent on the PSBT, not on the findings. A signer refuses a PSBT too large for its RAM before calling the crate.

## Arithmetic

Amounts use `Amount` or checked arithmetic. A hostile PSBT can be crafted to overflow, and allocations are never sized from input.

## Testing

Layered, from the standards outwards:

- **BIP174 test vectors:** malformed PSBTs are refused.
- **Bitcoin Core regtest fixtures**, generated by script: simple send, send with change, fake change.
- **Attack corpus** ported from Krux and SeedSigner tests (MIT/Apache, with attribution): lied input amounts (BIP143), outputs exceeding inputs, non-standard sighash, legacy input without `non_witness_utxo`, mixed inputs, mismatched derivation path.
- **Later:** fuzzing, and differential tests against other signers' parsers, where a divergence means a bug on one side.

Coldcard's firmware is read for reference only: no code or tests are copied, because its license (MIT plus Commons Clause) is incompatible with this crate's.

## Prior art

- **[Krux](https://github.com/selfcustody/krux)** and **[SeedSigner](https://github.com/SeedSigner/seedsigner)**: DIY air-gapped signers in Python. Both implement most of this crate's scope inside the firmware.
- **[BitBox02](https://github.com/BitBoxSwiss/bitbox02-firmware)** and **[Keystone 3](https://github.com/KeystoneHQ/keystone3-firmware)**: production `no_std` Rust signing logic, tied to their products.
- **[Coldcard](https://github.com/Coldcard/firmware)**: reference for configurable policy (`fee_limit`, HSM rules).
- **[Ledger app-bitcoin-new](https://github.com/LedgerHQ/app-bitcoin-new)**: reference for BIP388 wallet registration.
- **[BDK](https://github.com/bitcoindevkit/bdk)**: a wallet for coordinators; doesn't build on bare metal.
