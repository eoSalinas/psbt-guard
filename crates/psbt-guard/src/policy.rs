//! What the signer decides: how to handle each concern.
//!
//! The analysis finds facts, the same for every signer. What to do with them
//! depends on the signer's context, so it is input data, like the PSBT and
//! the wallet, and the crate stays pure.

use crate::finding::{Concern, Severity};

/// How a signer handles each [`Concern`].
///
/// Start from [`Policy::strict`] and loosen only what your context needs:
///
/// ```
/// use psbt_guard::{Policy, Severity};
///
/// // Coordinators that never send `non_witness_utxo`: warn instead of refusing.
/// let mut policy = Policy::strict();
/// policy.unverified_input_amounts = Severity::Warn;
/// ```
///
/// New concerns add fields, set to refuse in [`Policy::strict`], so a policy
/// built from it never leaves a new concern unhandled. That is also why a
/// `Policy` can't be written as a struct literal outside the crate.
///
/// A [`Violation`](crate::Violation) has no field here: nothing makes
/// accepting one reasonable, so no policy can.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Policy {
    /// The severity of [`Concern::UnverifiedInputAmounts`].
    pub unverified_input_amounts: Severity,
    /// The severity of [`Concern::NonStandardSighash`].
    pub nonstandard_sighash: Severity,
}

impl Policy {
    /// Refuses every concern.
    ///
    /// The default, so that any loosening is explicit code an audit can find.
    pub const fn strict() -> Policy {
        Policy {
            unverified_input_amounts: Severity::Refuse,
            nonstandard_sighash: Severity::Refuse,
        }
    }

    /// The severity this policy gives `concern`.
    pub(crate) fn severity(&self, concern: &Concern) -> Severity {
        match concern {
            Concern::UnverifiedInputAmounts => self.unverified_input_amounts,
            Concern::NonStandardSighash { .. } => self.nonstandard_sighash,
        }
    }
}

impl Default for Policy {
    /// [`Policy::strict`].
    fn default() -> Policy {
        Policy::strict()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{claim, our_key, previous_tx, psbt_spending, wallet};

    #[test]
    fn strict_refuses_every_concern() {
        let policy = Policy::strict();
        for concern in [
            Concern::UnverifiedInputAmounts,
            Concern::NonStandardSighash {
                input: 0,
                sighash: 2,
            },
        ] {
            assert_eq!(policy.severity(&concern), Severity::Refuse, "{concern:?}");
        }
        assert_eq!(Policy::default(), policy);
    }

    /// Picks one severity field out of a policy.
    type Field = fn(&mut Policy) -> &mut Severity;

    /// Each field sets its own concern's severity, and only that one.
    #[test]
    fn each_field_sets_its_concern() {
        let set: [(Field, Concern); 2] = [
            (
                |policy| &mut policy.unverified_input_amounts,
                Concern::UnverifiedInputAmounts,
            ),
            (
                |policy| &mut policy.nonstandard_sighash,
                Concern::NonStandardSighash {
                    input: 0,
                    sighash: 2,
                },
            ),
        ];
        for (field, concern) in &set {
            for severity in [Severity::Refuse, Severity::Warn, Severity::Info] {
                let mut policy = Policy::strict();
                *field(&mut policy) = severity;
                for (_, other) in &set {
                    let expected = if other == concern {
                        severity
                    } else {
                        Severity::Refuse
                    };
                    assert_eq!(policy.severity(other), expected, "{concern:?}");
                }
            }
        }
    }

    #[test]
    fn analyze_uses_the_policy() {
        let key = our_key(0, 0);
        let prev = previous_tx(&key.script, 50_000, 1);
        let mut psbt = psbt_spending(&[&prev]);
        psbt.inputs[0].non_witness_utxo = Some(prev.clone());
        psbt.inputs[0].sighash_type = Some(bitcoin::EcdsaSighashType::None.into());
        claim(&mut psbt, 0, &key);
        let mut policy = Policy::strict();
        policy.nonstandard_sighash = Severity::Info;

        let analysis = crate::analyze(&psbt.serialize(), &wallet(), &policy);
        assert_eq!(
            analysis.concerns(),
            [(
                Concern::NonStandardSighash {
                    input: 0,
                    sighash: 2
                },
                Severity::Info
            )]
        );
    }
}
