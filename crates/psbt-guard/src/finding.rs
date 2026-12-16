//! What the analysis finds: violations, concerns and their severity.
//!
//! Findings are data, never strings: the signer's UI translates them.

use bitcoin::Amount;

use crate::policy::Policy;

/// A problem that always refuses the PSBT.
///
/// A finding is a `Violation` when no context makes accepting it reasonable:
/// the transaction is invalid, the PSBT claims something about the wallet
/// that the crate proves false, or what is needed to analyse it is missing.
/// No setting can downgrade a `Violation`.
///
/// Indices refer to the PSBT's order of inputs or outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Violation {
    /// The PSBT doesn't parse, or breaks BIP174.
    ///
    /// Nothing else can be checked, so no [`Summary`](crate::Summary) is
    /// returned.
    Malformed,
    /// The PSBT has no inputs.
    ///
    /// BIP174 allows it, but there is nothing to verify or sign, and "every
    /// input is ours" would hold vacuously. No [`Summary`](crate::Summary)
    /// is returned.
    NoInputs,
    /// The outputs add up to more than the inputs: the transaction would
    /// create money, and no node would accept it.
    OutputsExceedInputs,
    /// Not every input belongs to the wallet's policy.
    ///
    /// A signer that signs only some inputs can be tricked into helping a
    /// transaction whose other inputs it cannot judge.
    MixedInputPolicies,
    /// An input has neither `witness_utxo` nor `non_witness_utxo`.
    ///
    /// Its amount and script are unknown: the crate can't prove it is ours,
    /// compute the fee, or sign it (the segwit sighash commits to the
    /// amount). No [`Summary`](crate::Summary) is returned.
    MissingInputUtxo {
        /// The input with no UTXO.
        input: usize,
    },
    /// An output carries a key source in this wallet that the wallet's keys
    /// refute: its path is not an address of the wallet, doesn't derive the
    /// key it is given for, or that key isn't the one the output pays.
    ///
    /// Every source under the wallet's origin is checked, so a false one is
    /// caught even next to a genuine one. Sources with another fingerprint,
    /// or outside the origin (another account of the same seed), are about
    /// other wallets: the output is then a plain `Spend`, with no finding.
    ///
    /// This is how a hostile host disguises a payment to an attacker as
    /// change. The output is classified as
    /// [`OutputKind::Spend`](crate::OutputKind::Spend).
    FakeChange {
        /// The output that claims to be change.
        output: usize,
    },
    /// An input carries a key source in this wallet that the wallet's keys
    /// refute: its path is not an address of the wallet, doesn't derive the
    /// key it is given for, or that key isn't the one the input spends.
    ///
    /// The input may still be ours through another, genuine source, but the
    /// PSBT is lying about the wallet. Sources with another fingerprint, or
    /// outside this wallet's origin, are about other wallets and aren't
    /// checked.
    FalseInputClaim {
        /// The input with the false key source.
        input: usize,
    },
    /// The PSBT contradicts itself about an input's amount or origin, for
    /// example `witness_utxo` disagrees with `non_witness_utxo`, or the
    /// previous transaction's hash doesn't match the input's txid.
    InconsistentInput {
        /// The contradictory input.
        input: usize,
    },
}

/// A problem whose handling depends on the signer's context.
///
/// Each `Concern` comes with the [`Severity`] the [`Policy`](crate::Policy)
/// gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Concern {
    /// Two or more input amounts are stated by the PSBT but not proven.
    ///
    /// A segwit v0 signature commits only to its own input's amount
    /// (BIP143). With two unproven amounts, a host can lie about each in a
    /// different signing session and combine the signatures, so the real
    /// fee is far higher than shown. A single unproven amount is safe: see
    /// [`AmountCheck::Verified`](crate::AmountCheck::Verified).
    ///
    /// Only the full previous transaction (`non_witness_utxo`) proves an
    /// amount. Many coordinators don't send it, so some signers warn instead
    /// of refusing.
    ///
    /// Not raised for a Taproot wallet: a Taproot signature commits to every
    /// input's amount (BIP341), so the attack doesn't work there.
    ///
    /// Both exceptions need every signature to commit to the whole
    /// transaction: when an input asks for a [non-standard
    /// sighash](Concern::NonStandardSighash), one unproven amount is enough
    /// to raise it, for either wallet type.
    ///
    /// Severity: [`Policy::unverified_input_amounts`](crate::Policy::unverified_input_amounts).
    UnverifiedInputAmounts,
    /// An input asks to be signed with a sighash type other than
    /// `SIGHASH_ALL` (or, for a Taproot wallet, `SIGHASH_DEFAULT`).
    ///
    /// `NONE`, `SINGLE` and `ANYONECANPAY` make a signature commit to less
    /// than the whole transaction, so a host can reuse it in a transaction
    /// the user never saw. The amount rule of
    /// [`AmountCheck::Verified`](crate::AmountCheck::Verified) also relies on
    /// `SIGHASH_ALL`. For a Taproot wallet `SIGHASH_DEFAULT` commits to the
    /// same data as `SIGHASH_ALL` (BIP341), so it is accepted there; for a
    /// segwit v0 wallet it exists only for Taproot and stays refused.
    ///
    /// A policy that lets it through has [`sign`](crate::sign) sign with the
    /// type the input asks for, as BIP174 requires, and the amounts it
    /// leaves unproven raise [`Concern::UnverifiedInputAmounts`]. A type
    /// that isn't defined for the wallet's signatures, like
    /// `SIGHASH_DEFAULT` for segwit v0, still can't be signed.
    ///
    /// Severity: [`Policy::nonstandard_sighash`](crate::Policy::nonstandard_sighash).
    NonStandardSighash {
        /// The input asking for it.
        input: usize,
        /// The sighash type it asks for, as `PSBT_IN_SIGHASH_TYPE` states it.
        sighash: u32,
    },
    /// The fee is above a limit of the policy: its rate is above
    /// [`Policy::max_fee_rate_sat_vb`](crate::Policy::max_fee_rate_sat_vb),
    /// or it is more than
    /// [`Policy::max_fee_percent`](crate::Policy::max_fee_percent) of the
    /// `basis`.
    ///
    /// A host can set a fee that eats the payment, by mistake or to burn the
    /// user's money. What is too high depends on the mempool, so the limits
    /// are the signer's.
    ///
    /// The rate is estimated from the size the transaction will have once
    /// signed, with the largest signature, and rounded down: the limits are
    /// for absurd fees, and a fee just above one may pass.
    ///
    /// Severity: [`Policy::high_fee`](crate::Policy::high_fee).
    HighFee {
        /// The fee, as in the [`Summary`](crate::Summary).
        fee: Amount,
        /// The fee rate, in sat/vB, rounded down.
        rate_sat_vb: u64,
        /// What the percentage is of.
        basis: FeeBasis,
    },
    /// An output is ours, but at an index so far above the inputs' that a
    /// wallet may never find it: more than
    /// [`Policy::change_index_window`](crate::Policy::change_index_window)
    /// above the highest index an input spends from.
    ///
    /// A wallet scans its addresses a window at a time (the gap limit) from
    /// the last one used. Change at index 2,000,000,000 is provably ours, so
    /// nothing looks wrong, yet a coordinator restoring the wallet never
    /// sees the money. The inputs show which addresses are in use, so the
    /// window starts from them; the crate has no state of its own.
    ///
    /// Raised for [`Change`](crate::OutputKind::Change) and
    /// [`SelfTransfer`](crate::OutputKind::SelfTransfer) outputs alike.
    ///
    /// Severity: [`Policy::change_index_beyond_window`](crate::Policy::change_index_beyond_window).
    ChangeIndexBeyondWindow {
        /// The output.
        output: usize,
        /// Its derivation index.
        index: u32,
    },
    /// An `OP_RETURN` output carries an amount. It pays no one: the amount
    /// is burned.
    ///
    /// An `OP_RETURN` stores data on chain, and with a zero amount, the
    /// common case, it raises nothing. Signers disagree on the rest: Krux
    /// refuses any `OP_RETURN`, SeedSigner warns about a burn.
    ///
    /// Severity: [`Policy::op_return_burn`](crate::Policy::op_return_burn).
    OpReturnBurn {
        /// The output.
        output: usize,
        /// The amount burned.
        amount: Amount,
    },
}

/// What a fee is compared to, in [`Concern::HighFee`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FeeBasis {
    /// The amount leaving the wallet: the sum of the
    /// [`Spend`](crate::OutputKind::Spend) outputs.
    Sent(Amount),
    /// The amount the inputs spend, when nothing leaves the wallet: a
    /// consolidation into change, or a payment to ourselves.
    Inputs(Amount),
}

/// What the signer does with a [`Concern`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Severity {
    /// Refuse to sign.
    Refuse,
    /// Sign only after the user acknowledges the concern.
    Warn,
    /// Show it; nothing to acknowledge.
    Info,
}

/// The findings collected while the stages run, in the order found, each
/// concern at the severity the policy gives it.
#[derive(Debug, Default)]
pub(crate) struct Findings {
    policy: Policy,
    pub(crate) violations: alloc::vec::Vec<Violation>,
    pub(crate) concerns: alloc::vec::Vec<(Concern, Severity)>,
}

impl Findings {
    /// The policy the concerns are judged by.
    pub(crate) fn policy(&self) -> &Policy {
        &self.policy
    }

    pub(crate) fn new(policy: Policy) -> Findings {
        Findings {
            policy,
            ..Findings::default()
        }
    }

    /// Records a violation once: the same finding twice says nothing new.
    pub(crate) fn violation(&mut self, violation: Violation) {
        if !self.violations.contains(&violation) {
            self.violations.push(violation);
        }
    }

    /// Records a concern once, at the severity the policy gives it.
    pub(crate) fn concern(&mut self, concern: Concern) {
        if !self.concerns.iter().any(|(c, _)| *c == concern) {
            let severity = self.policy.severity(&concern);
            self.concerns.push((concern, severity));
        }
    }
}
