//! Signing an approved PSBT.

use alloc::vec::Vec;
use core::fmt;

use bitcoin::bip32::{ChildNumber, Xpriv};
use bitcoin::hashes::Hash;
use bitcoin::key::{Keypair, TapTweak};
use bitcoin::psbt::PsbtSighashType;
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey, Signing, Verification};
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::{Psbt, ScriptBuf, Transaction, TxOut, ecdsa, psbt, taproot};

use crate::approval::{ApprovedPsbt, SigningInput};
use crate::wallet::{Branch, ScriptType};

/// Signs every input of an approved PSBT with the wallet's key.
///
/// `master` is the root key of the wallet's seed: the one whose fingerprint
/// is in the descriptor's key origin. Each input is signed with the key the
/// analysis proved it spends, derived here from `master`, never with a
/// derivation the PSBT claims.
///
/// For a `wpkh` or `sh(wpkh)` wallet, signatures are ECDSA, commit to the
/// input's amount as the analysis established it (BIP143), and use low-R,
/// deterministic nonces (RFC 6979), as Bitcoin Core does. They are added to
/// each input's `partial_sigs`; for `sh(wpkh)`, the finalizer also needs the
/// input's `redeem_script`, which the coordinator supplies.
///
/// For a `tr` wallet, signatures are Schnorr (BIP340) key-path spends with
/// the BIP86 tweaked key, commit to the spent outputs as the analysis
/// established them (BIP341), and go in each input's `tap_key_sig`.
///
/// Each input is signed with the sighash type it asks for, as BIP174
/// requires: by default `SIGHASH_ALL`, or `SIGHASH_DEFAULT` for Taproot.
/// Any other type was reported as
/// [`Concern::NonStandardSighash`](crate::Concern::NonStandardSighash), so
/// it is only signed when the policy let it through and the user approved
/// it.
///
/// `aux_rand` is the BIP340 auxiliary randomness: pass 32 fresh random
/// bytes for each call, which protects the key against side channels. The
/// crate has no randomness of its own. ECDSA wallets don't use it.
///
/// Finalizing the PSBT is the coordinator's job.
///
/// Only an [`ApprovedPsbt`] can be signed, so a PSBT can't skip analysis:
///
/// ```compile_fail,E0308
/// use psbt_guard::bitcoin::{Psbt, bip32::Xpriv};
///
/// fn sign_unchecked(psbt: Psbt, master: &Xpriv) {
///     let _ = psbt_guard::sign(psbt, master, [0; 32]);
/// }
/// ```
///
/// # Errors
///
/// [`SignError`], and nothing is signed.
pub fn sign(approved: ApprovedPsbt, master: &Xpriv, aux_rand: [u8; 32]) -> Result<Psbt, SignError> {
    let secp = Secp256k1::new();
    let (mut psbt, wallet, inputs) = approved.into_parts();
    let script_type = wallet.script_type();
    let account = wallet
        .account_key(&secp, master)
        .ok_or(SignError::NotWalletKey)?;

    // A finalized input already has its witness: a finalizer skips it, so a
    // signature added now would be dropped while sign() reported success.
    if let Some(input) = psbt
        .inputs
        .iter()
        .position(|input| input.final_script_witness.is_some() || input.final_script_sig.is_some())
    {
        return Err(SignError::FinalizedInput { input });
    }

    // BIP174: a signer must not sign with a sighash type other than the one
    // an input asks for. One that isn't defined for the wallet's signatures
    // can't be signed at all.
    let mut sighashes = Vec::new();
    for (index, input) in psbt.inputs.iter().enumerate() {
        let sighash = sighash_type(script_type, input.sighash_type)
            .ok_or(SignError::UnsupportedSighash { input: index })?;
        sighashes.push(sighash);
    }

    // Sign everything first, so an error leaves nothing half signed.
    let spent: Vec<TxOut> = inputs.iter().map(|input| input.spent.clone()).collect();
    let mut cache = SighashCache::new(&psbt.unsigned_tx);
    let mut signatures = Vec::new();
    for (index, (input, sighash)) in inputs.iter().zip(sighashes).enumerate() {
        let secret =
            derive(&secp, &account, input).ok_or(SignError::Unsignable { input: index })?;
        let signature = match sighash {
            Sighash::Ecdsa(sighash) => {
                sign_ecdsa(&secp, &mut cache, index, input, sighash, &secret)
            }
            Sighash::Taproot(sighash) => sign_taproot(
                &secp, &mut cache, index, &spent, sighash, &secret, &aux_rand,
            ),
        }
        .ok_or(SignError::Unsignable { input: index })?;
        signatures.push((index, signature));
    }

    for (index, signature) in signatures {
        let input = psbt
            .inputs
            .get_mut(index)
            .ok_or(SignError::Unsignable { input: index })?;
        signature.add_to(input);
    }
    Ok(psbt)
}

/// How an input is signed, once its requested sighash type is accepted.
#[derive(Debug, Clone, Copy)]
enum Sighash {
    /// ECDSA, P2WPKH or P2SH-P2WPKH.
    Ecdsa(EcdsaSighashType),
    /// Schnorr, Taproot key path.
    Taproot(TapSighashType),
}

/// The sighash an input is signed with: the one it asks for, or the default
/// when it asks for none. `None` if it asks for one that isn't defined for
/// the wallet's signatures: `SIGHASH_DEFAULT` exists only for Taproot, and
/// an undefined value for neither.
fn sighash_type(script_type: ScriptType, asked: Option<PsbtSighashType>) -> Option<Sighash> {
    match script_type {
        ScriptType::Wpkh | ScriptType::ShWpkh => match asked {
            None => Some(Sighash::Ecdsa(EcdsaSighashType::All)),
            Some(asked) => asked.ecdsa_hash_ty().ok().map(Sighash::Ecdsa),
        },
        ScriptType::Tr => match asked {
            None => Some(Sighash::Taproot(TapSighashType::Default)),
            Some(asked) => asked.taproot_hash_ty().ok().map(Sighash::Taproot),
        },
    }
}

/// The private key for the wallet key an input was proven to spend.
fn derive<C: Signing>(
    secp: &Secp256k1<C>,
    account: &Xpriv,
    input: &SigningInput,
) -> Option<SecretKey> {
    let branch = match input.key.branch {
        Branch::Receive => 0,
        Branch::Change => 1,
    };
    let path = [
        ChildNumber::from_normal_idx(branch).ok()?,
        ChildNumber::from_normal_idx(input.key.index).ok()?,
    ];
    let secret = account.derive_priv(secp, &path).ok()?.private_key;
    // The account key matches the wallet's, so this holds; checked anyway,
    // since a wrong key here would sign for the wrong script.
    (secret.public_key(secp) == input.key.key).then_some(secret)
}

/// A signature for one input, and where in the PSBT it goes.
enum Signature {
    Ecdsa(bitcoin::PublicKey, ecdsa::Signature),
    Taproot(taproot::Signature),
}

impl Signature {
    fn add_to(self, input: &mut psbt::Input) {
        match self {
            Signature::Ecdsa(key, signature) => {
                input.partial_sigs.insert(key, signature);
            }
            Signature::Taproot(signature) => input.tap_key_sig = Some(signature),
        }
    }
}

fn sign_ecdsa<C: Signing>(
    secp: &Secp256k1<C>,
    cache: &mut SighashCache<&Transaction>,
    index: usize,
    input: &SigningInput,
    sighash_type: EcdsaSighashType,
    secret: &SecretKey,
) -> Option<Signature> {
    // The script code is the P2WPKH script of the key, also for P2SH-P2WPKH,
    // whose P2SH script only wraps it (BIP143).
    let key = bitcoin::CompressedPublicKey(input.key.key);
    let sighash = cache
        .p2wpkh_signature_hash(
            index,
            &ScriptBuf::new_p2wpkh(&key.wpubkey_hash()),
            input.spent.value,
            sighash_type,
        )
        .ok()?;
    let message = Message::from_digest(sighash.to_byte_array());
    let signature = ecdsa::Signature {
        signature: secp.sign_ecdsa_low_r(&message, secret),
        sighash_type,
    };
    Some(Signature::Ecdsa(
        bitcoin::PublicKey::new(input.key.key),
        signature,
    ))
}

/// A BIP86 key-path signature: the key tweaked with no merkle root, over
/// the sighash of `sighash_type`.
fn sign_taproot<C: Signing + Verification>(
    secp: &Secp256k1<C>,
    cache: &mut SighashCache<&Transaction>,
    index: usize,
    spent: &[TxOut],
    sighash_type: TapSighashType,
    secret: &SecretKey,
    aux_rand: &[u8; 32],
) -> Option<Signature> {
    let sighash = cache
        .taproot_key_spend_signature_hash(index, &Prevouts::All(spent), sighash_type)
        .ok()?;
    let message = Message::from_digest(sighash.to_byte_array());
    let keypair = Keypair::from_secret_key(secp, secret)
        .tap_tweak(secp, None)
        .to_keypair();
    Some(Signature::Taproot(taproot::Signature {
        signature: secp.sign_schnorr_with_aux_rand(&message, &keypair, aux_rand),
        sighash_type,
    }))
}

/// Why [`sign`] signed nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignError {
    /// The key isn't the master key of the wallet the PSBT was analysed
    /// against: another seed, or another network.
    NotWalletKey,
    /// The input is already finalized: a signature added to it would never be
    /// used. Analysing a finalized PSBT is fine, for example as a last check
    /// before broadcasting; signing it again is not.
    FinalizedInput {
        /// The input's index.
        input: usize,
    },
    /// The input asks for a sighash type that isn't defined for the wallet's
    /// signatures: `SIGHASH_DEFAULT` for a `wpkh` wallet, or a value no
    /// sighash type has.
    UnsupportedSighash {
        /// The input's index.
        input: usize,
    },
    /// An input couldn't be signed. An approved PSBT shouldn't get here;
    /// it's reported instead of panicking.
    Unsignable {
        /// The input's index.
        input: usize,
    },
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignError::NotWalletKey => f.write_str("key isn't the wallet's master key"),
            SignError::FinalizedInput { input } => write!(f, "input {input} is already finalized"),
            SignError::UnsupportedSighash { input } => {
                write!(f, "input {input} asks for an undefined sighash type")
            }
            SignError::Unsignable { input } => write!(f, "input {input} can't be signed"),
        }
    }
}

impl core::error::Error for SignError {}

#[cfg(test)]
mod tests {
    use bitcoin::NetworkKind;

    use super::*;
    use crate::testing::{
        claim, our_key, our_master, p2sh_p2wpkh, previous_tx, psbt_spending, sh_wpkh_wallet,
        their_master, wallet,
    };
    use crate::{Policy, Severity};

    /// The BIP340 auxiliary randomness; a P2WPKH wallet ignores it.
    const AUX: [u8; 32] = [0; 32];

    /// The BIP143 signature hash of a P2WPKH spend, from its script code
    /// (the P2PKH script of the key) and not from the spent script, so it
    /// also holds for P2SH-P2WPKH.
    fn bip143_message(
        cache: &mut SighashCache<&Transaction>,
        index: usize,
        input: &SigningInput,
    ) -> Message {
        let key = bitcoin::PublicKey::new(input.key.key);
        let script_code = ScriptBuf::new_p2pkh(&key.pubkey_hash());
        let sighash = cache
            .p2wsh_signature_hash(
                index,
                &script_code,
                input.spent.value,
                EcdsaSighashType::All,
            )
            .unwrap();
        Message::from_digest(sighash.to_byte_array())
    }

    #[test]
    fn nested_segwit_inputs_are_signed_as_p2wpkh() {
        let (receive, change) = (our_key(0, 3), our_key(1, 7));
        let prevs = [
            previous_tx(&p2sh_p2wpkh(&receive), 50_000, 1),
            previous_tx(&p2sh_p2wpkh(&change), 20_000, 2),
        ];
        let mut psbt = psbt_spending(&[&prevs[0], &prevs[1]]);
        for (index, (prev, key)) in prevs.iter().zip([&receive, &change]).enumerate() {
            psbt.inputs[index].non_witness_utxo = Some(prev.clone());
            psbt.inputs[index].redeem_script = Some(key.script.clone());
            claim(&mut psbt, index, key);
        }
        let approved = crate::analyze(&psbt.serialize(), &sh_wpkh_wallet(), &Policy::strict())
            .approve(&[])
            .unwrap();
        let (unsigned, _, inputs) = approved.clone().into_parts();
        let signed = sign(approved, &our_master(), AUX).unwrap();

        let secp = Secp256k1::verification_only();
        let mut cache = SighashCache::new(&unsigned.unsigned_tx);
        for (index, input) in inputs.iter().enumerate() {
            let sigs = &signed.inputs[index].partial_sigs;
            assert_eq!(sigs.len(), 1, "input {index}");
            let signature = sigs[&bitcoin::PublicKey::new(input.key.key)];
            let message = bip143_message(&mut cache, index, input);
            secp.verify_ecdsa(&message, &signature.signature, &input.key.key)
                .unwrap();
        }
    }

    /// A PSBT spending a receive coin, proven, and a change coin with only
    /// `witness_utxo`: the single unproven input is still signable.
    fn approved() -> ApprovedPsbt {
        let (receive, change) = (our_key(0, 3), our_key(1, 7));
        let prevs = [
            previous_tx(&receive.script, 50_000, 1),
            previous_tx(&change.script, 20_000, 2),
        ];
        let mut psbt = psbt_spending(&[&prevs[0], &prevs[1]]);
        psbt.inputs[0].non_witness_utxo = Some(prevs[0].clone());
        psbt.inputs[1].witness_utxo = Some(prevs[1].output[0].clone());
        claim(&mut psbt, 0, &receive);
        claim(&mut psbt, 1, &change);
        crate::analyze(&psbt.serialize(), &wallet(), &Policy::strict())
            .approve(&[])
            .unwrap()
    }

    #[test]
    fn signs_every_input_with_its_proven_key() {
        let approved = approved();
        let (unsigned, _, inputs) = approved.clone().into_parts();
        let signed = sign(approved, &our_master(), AUX).unwrap();

        let secp = Secp256k1::verification_only();
        let mut cache = SighashCache::new(&unsigned.unsigned_tx);
        for (index, input) in inputs.iter().enumerate() {
            let sigs = &signed.inputs[index].partial_sigs;
            assert_eq!(sigs.len(), 1, "input {index}");
            let signature = sigs[&bitcoin::PublicKey::new(input.key.key)];
            assert_eq!(signature.sighash_type, EcdsaSighashType::All);

            let sighash = cache
                .p2wpkh_signature_hash(
                    index,
                    &input.spent.script_pubkey,
                    input.spent.value,
                    EcdsaSighashType::All,
                )
                .unwrap();
            let message = Message::from_digest(sighash.to_byte_array());
            secp.verify_ecdsa(&message, &signature.signature, &input.key.key)
                .unwrap();
            // Low R: the DER signature is at most 70 bytes.
            assert!(signature.signature.serialize_der().len() <= 70);
        }

        // Only the signatures were added.
        let mut stripped = signed;
        for input in &mut stripped.inputs {
            input.partial_sigs.clear();
        }
        assert_eq!(stripped, unsigned);
    }

    #[test]
    fn signing_is_deterministic() {
        let approved = approved();
        assert_eq!(
            sign(approved.clone(), &our_master(), AUX).unwrap(),
            sign(approved, &our_master(), AUX).unwrap()
        );
    }

    /// A policy that lets non-standard sighash types through, and the
    /// unproven amounts they bring.
    fn permissive() -> Policy {
        let mut policy = Policy::strict();
        policy.nonstandard_sighash = Severity::Info;
        policy.unverified_input_amounts = Severity::Info;
        policy
    }

    #[test]
    fn signs_with_the_sighash_each_input_asks_for() {
        use EcdsaSighashType::*;

        for asked in [
            All,
            None,
            Single,
            AllPlusAnyoneCanPay,
            NonePlusAnyoneCanPay,
            SinglePlusAnyoneCanPay,
        ] {
            let (receive, change) = (our_key(0, 3), our_key(1, 7));
            let prevs = [
                previous_tx(&receive.script, 50_000, 1),
                previous_tx(&change.script, 20_000, 2),
            ];
            let mut psbt = psbt_spending(&[&prevs[0], &prevs[1]]);
            for (index, (prev, key)) in prevs.iter().zip([&receive, &change]).enumerate() {
                psbt.inputs[index].non_witness_utxo = Some(prev.clone());
                psbt.inputs[index].sighash_type = Some(asked.into());
                claim(&mut psbt, index, key);
            }
            let approved = crate::analyze(&psbt.serialize(), &wallet(), &permissive())
                .approve(&[])
                .unwrap();
            let (unsigned, _, inputs) = approved.clone().into_parts();
            let signed = sign(approved, &our_master(), AUX).unwrap();

            let secp = Secp256k1::verification_only();
            let mut cache = SighashCache::new(&unsigned.unsigned_tx);
            for (index, input) in inputs.iter().enumerate() {
                let signature =
                    signed.inputs[index].partial_sigs[&bitcoin::PublicKey::new(input.key.key)];
                assert_eq!(signature.sighash_type, asked, "{asked} input {index}");
                let sighash = cache
                    .p2wpkh_signature_hash(
                        index,
                        &input.spent.script_pubkey,
                        input.spent.value,
                        asked,
                    )
                    .unwrap();
                let message = Message::from_digest(sighash.to_byte_array());
                secp.verify_ecdsa(&message, &signature.signature, &input.key.key)
                    .unwrap_or_else(|_| panic!("{asked} input {index}"));
            }
        }
    }

    #[test]
    fn an_undefined_sighash_signs_nothing() {
        use bitcoin::psbt::PsbtSighashType;

        // `SIGHASH_DEFAULT` exists only for Taproot; 0x84 for nothing.
        for asked in [0, 0x84] {
            let (mut psbt, wallet, inputs) = approved().into_parts();
            psbt.inputs[1].sighash_type = Some(PsbtSighashType::from_u32(asked));
            let approved = ApprovedPsbt::new(psbt, wallet, inputs);
            assert_eq!(
                sign(approved, &our_master(), AUX),
                Err(SignError::UnsupportedSighash { input: 1 }),
                "{asked:#x}"
            );
        }
    }

    #[test]
    fn a_finalized_input_signs_nothing() {
        use bitcoin::{ScriptBuf, Witness};

        let finalize: [fn(&mut bitcoin::psbt::Input); 2] = [
            |input| input.final_script_witness = Some(Witness::from_slice(&[[0u8; 72]])),
            |input| input.final_script_sig = Some(ScriptBuf::new()),
        ];
        for finalize in finalize {
            let (mut psbt, wallet, inputs) = approved().into_parts();
            finalize(&mut psbt.inputs[1]);
            assert_eq!(
                sign(ApprovedPsbt::new(psbt, wallet, inputs), &our_master(), AUX),
                Err(SignError::FinalizedInput { input: 1 })
            );
        }
    }

    #[test]
    fn asking_for_sighash_all_signs() {
        use bitcoin::psbt::PsbtSighashType;

        let (mut psbt, wallet, inputs) = approved().into_parts();
        psbt.inputs[0].sighash_type = Some(PsbtSighashType::from(EcdsaSighashType::All));
        assert!(sign(ApprovedPsbt::new(psbt, wallet, inputs), &our_master(), AUX).is_ok());
    }

    #[test]
    fn a_re_encoded_xpub_still_signs() {
        use alloc::format;

        use bitcoin::bip32::{ChildNumber, Fingerprint};

        use crate::testing::account;
        use crate::wallet::Wallet;

        // Same key and chain code, with the metadata a converter might reset.
        let (origin, mut xpub, _) = account(NetworkKind::Test);
        xpub.depth = 0;
        xpub.parent_fingerprint = Fingerprint::default();
        xpub.child_number = ChildNumber::from_normal_idx(0).unwrap();
        let wallet = Wallet::new(
            &format!("wpkh({origin}{xpub}/<0;1>/*)"),
            bitcoin::Network::Regtest,
        )
        .unwrap();
        assert!(
            wallet
                .account_key(&Secp256k1::new(), &our_master())
                .is_some()
        );
    }

    /// A Taproot PSBT spending a receive and a change coin of the Taproot
    /// wallet, with only `witness_utxo` (enough for Taproot), both asking
    /// for `sighash`, paying two outputs so `SIGHASH_SINGLE` has one per
    /// input. Approved under the strict policy when `sighash` is standard,
    /// and a permissive one otherwise.
    fn approved_taproot(sighash: Option<TapSighashType>) -> ApprovedPsbt {
        use crate::testing::{claim_tap, p2tr, psbt_paying, their_key, tr_wallet};

        let (receive, change) = (our_key(0, 3), our_key(1, 7));
        let prevs = [
            previous_tx(&p2tr(&receive), 50_000, 1),
            previous_tx(&p2tr(&change), 20_000, 2),
        ];
        let payees = [their_key(0, 0).script, their_key(0, 1).script];
        let mut psbt = psbt_paying(
            &[&prevs[0], &prevs[1]],
            &[(&payees[0], 34_000), (&payees[1], 35_000)],
        );
        for (index, (prev, key)) in prevs.iter().zip([&receive, &change]).enumerate() {
            psbt.inputs[index].witness_utxo = Some(prev.output[0].clone());
            psbt.inputs[index].sighash_type = sighash.map(Into::into);
            claim_tap(&mut psbt, index, key);
        }
        let policy = match sighash {
            Option::None | Some(TapSighashType::Default | TapSighashType::All) => Policy::strict(),
            Some(_) => permissive(),
        };
        crate::analyze(&psbt.serialize(), &tr_wallet(), &policy)
            .approve(&[])
            .unwrap()
    }

    /// Checks every input's `tap_key_sig` against the output key its spent
    /// script commits to, read from the script rather than derived again.
    fn verify_taproot(unsigned: &Psbt, signed: &Psbt, spent: &[TxOut], sighash: TapSighashType) {
        let secp = Secp256k1::verification_only();
        let mut cache = SighashCache::new(&unsigned.unsigned_tx);
        for (index, txout) in spent.iter().enumerate() {
            let input = &signed.inputs[index];
            assert!(input.partial_sigs.is_empty(), "input {index}");
            let signature = input.tap_key_sig.expect("signed");
            assert_eq!(signature.sighash_type, sighash, "input {index}");

            let output_key =
                bitcoin::XOnlyPublicKey::from_slice(&txout.script_pubkey.as_bytes()[2..]).unwrap();
            let digest = cache
                .taproot_key_spend_signature_hash(index, &Prevouts::All(spent), sighash)
                .unwrap();
            let message = Message::from_digest(digest.to_byte_array());
            secp.verify_schnorr(&signature.signature, &message, &output_key)
                .unwrap_or_else(|_| panic!("input {index}"));
        }
    }

    #[test]
    fn taproot_inputs_get_key_path_signatures() {
        use TapSighashType::*;

        let mut cases = [(Option::None, Default)].to_vec();
        for asked in [
            Default,
            All,
            None,
            Single,
            AllPlusAnyoneCanPay,
            NonePlusAnyoneCanPay,
            SinglePlusAnyoneCanPay,
        ] {
            cases.push((Some(asked), asked));
        }
        for (asked, signed_with) in cases {
            let approved = approved_taproot(asked);
            let (unsigned, _, inputs) = approved.clone().into_parts();
            let spent: Vec<TxOut> = inputs.iter().map(|input| input.spent.clone()).collect();
            let signed = sign(approved, &our_master(), AUX).unwrap();
            verify_taproot(&unsigned, &signed, &spent, signed_with);
        }
    }

    #[test]
    fn aux_rand_changes_the_signature_but_not_its_validity() {
        let approved = approved_taproot(None);
        let (unsigned, _, inputs) = approved.clone().into_parts();
        let spent: Vec<TxOut> = inputs.iter().map(|input| input.spent.clone()).collect();
        let sig = |aux| {
            let signed = sign(approved.clone(), &our_master(), aux).unwrap();
            verify_taproot(&unsigned, &signed, &spent, TapSighashType::Default);
            signed.inputs[0].tap_key_sig.unwrap()
        };
        assert_eq!(sig([1; 32]), sig([1; 32]));
        assert_ne!(sig([1; 32]), sig([2; 32]));
    }

    #[test]
    fn taproot_sighash_single_without_its_output_signs_nothing() {
        let (mut psbt, wallet, inputs) = approved_taproot(None).into_parts();
        psbt.unsigned_tx.output.pop();
        psbt.outputs.pop();
        psbt.inputs[1].sighash_type = Some(TapSighashType::Single.into());
        let approved = ApprovedPsbt::new(psbt, wallet, inputs);
        assert_eq!(
            sign(approved, &our_master(), AUX),
            Err(SignError::Unsignable { input: 1 })
        );
    }

    #[test]
    fn sighash_default_is_only_signed_for_taproot() {
        let default = Some(TapSighashType::Default.into());
        assert!(sighash_type(ScriptType::Wpkh, default).is_none());
        assert!(sighash_type(ScriptType::Tr, default).is_some());
    }

    #[test]
    fn another_seed_signs_nothing() {
        assert_eq!(
            sign(approved(), &their_master(), AUX),
            Err(SignError::NotWalletKey)
        );
    }

    #[test]
    fn the_same_seed_on_another_network_signs_nothing() {
        // Same seed, so the same fingerprint, but a mainnet key.
        let mainnet = Xpriv::new_master(NetworkKind::Main, &[7; 32]).unwrap();
        assert_eq!(
            sign(approved(), &mainnet, AUX),
            Err(SignError::NotWalletKey)
        );
    }

    #[test]
    fn the_account_key_isnt_the_master_key() {
        let account = our_master()
            .derive_priv(
                &Secp256k1::new(),
                &"m/84'/1'/0'"
                    .parse::<bitcoin::bip32::DerivationPath>()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(
            sign(approved(), &account, AUX),
            Err(SignError::NotWalletKey)
        );
    }
}
