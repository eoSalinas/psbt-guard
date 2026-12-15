//! Signing an approved PSBT.

use alloc::vec::Vec;
use core::fmt;

use bitcoin::bip32::{ChildNumber, Xpriv};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{Psbt, ecdsa};

use crate::approval::ApprovedPsbt;
use crate::wallet::{Branch, ScriptType};

/// Signs every input of an approved PSBT with the wallet's key.
///
/// `master` is the root key of the wallet's seed: the one whose fingerprint
/// is in the descriptor's key origin. Each input is signed with the key the
/// analysis proved it spends, derived here from `master`, never with a
/// derivation the PSBT claims.
///
/// Signatures are `SIGHASH_ALL`, commit to the input's amount as the
/// analysis established it (BIP143), and use low-R, deterministic nonces
/// (RFC 6979), as Bitcoin Core does. They are added to each input's
/// `partial_sigs`; finalizing the PSBT is the coordinator's job.
///
/// Only an [`ApprovedPsbt`] can be signed, so a PSBT can't skip analysis:
///
/// ```compile_fail,E0308
/// use psbt_guard::bitcoin::{Psbt, bip32::Xpriv};
///
/// fn sign_unchecked(psbt: Psbt, master: &Xpriv) {
///     let _ = psbt_guard::sign(psbt, master);
/// }
/// ```
///
/// # Errors
///
/// [`SignError`], and nothing is signed.
pub fn sign(approved: ApprovedPsbt, master: &Xpriv) -> Result<Psbt, SignError> {
    let secp = Secp256k1::signing_only();
    let (mut psbt, wallet, inputs) = approved.into_parts();
    if wallet.script_type() != ScriptType::Wpkh {
        return Err(SignError::UnsupportedWallet);
    }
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
    // an input asks for. Only `SIGHASH_ALL` is signed.
    if let Some(input) = psbt.inputs.iter().position(|input| {
        input
            .sighash_type
            .is_some_and(|asked| asked.ecdsa_hash_ty() != Ok(EcdsaSighashType::All))
    }) {
        return Err(SignError::UnsupportedSighash { input });
    }

    // Sign everything first, so an error leaves nothing half signed.
    let mut signatures = Vec::new();
    let mut cache = SighashCache::new(&psbt.unsigned_tx);
    for (index, input) in inputs.iter().enumerate() {
        let unsignable = SignError::Unsignable { input: index };
        let branch = match input.key.branch {
            Branch::Receive => 0,
            Branch::Change => 1,
        };
        let path = [
            ChildNumber::from_normal_idx(branch).map_err(|_| unsignable)?,
            ChildNumber::from_normal_idx(input.key.index).map_err(|_| unsignable)?,
        ];
        let secret = account
            .derive_priv(&secp, &path)
            .map_err(|_| unsignable)?
            .private_key;
        // The account key matches the wallet's, so this holds; checked
        // anyway, since a wrong key here would sign for the wrong script.
        if secret.public_key(&secp) != input.key.key {
            return Err(unsignable);
        }

        let sighash = cache
            .p2wpkh_signature_hash(
                index,
                &input.spent.script_pubkey,
                input.spent.value,
                EcdsaSighashType::All,
            )
            .map_err(|_| unsignable)?;
        let message = Message::from_digest(sighash.to_byte_array());
        let signature = ecdsa::Signature {
            signature: secp.sign_ecdsa_low_r(&message, &secret),
            sighash_type: EcdsaSighashType::All,
        };
        signatures.push((index, bitcoin::PublicKey::new(input.key.key), signature));
    }

    for (index, key, signature) in signatures {
        let input = psbt
            .inputs
            .get_mut(index)
            .ok_or(SignError::Unsignable { input: index })?;
        input.partial_sigs.insert(key, signature);
    }
    Ok(psbt)
}

/// Why [`sign`] signed nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignError {
    /// The wallet's script type can't be signed for yet: only P2WPKH is.
    /// Taproot wallets can be analysed, not signed.
    UnsupportedWallet,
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
    /// The input asks for a sighash type other than `SIGHASH_ALL`, the only
    /// one this crate signs with.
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
            SignError::UnsupportedWallet => f.write_str("can't sign for this wallet type yet"),
            SignError::NotWalletKey => f.write_str("key isn't the wallet's master key"),
            SignError::FinalizedInput { input } => write!(f, "input {input} is already finalized"),
            SignError::UnsupportedSighash { input } => {
                write!(f, "input {input} asks for a sighash type other than ALL")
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
        claim, our_key, our_master, previous_tx, psbt_spending, their_master, wallet,
    };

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
        crate::analyze(&psbt.serialize(), &wallet())
            .approve(&[])
            .unwrap()
    }

    #[test]
    fn signs_every_input_with_its_proven_key() {
        let approved = approved();
        let (unsigned, _, inputs) = approved.clone().into_parts();
        let signed = sign(approved, &our_master()).unwrap();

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
            sign(approved.clone(), &our_master()).unwrap(),
            sign(approved, &our_master()).unwrap()
        );
    }

    #[test]
    fn a_sighash_other_than_all_signs_nothing() {
        use bitcoin::psbt::PsbtSighashType;

        for asked in [
            EcdsaSighashType::None,
            EcdsaSighashType::Single,
            EcdsaSighashType::AllPlusAnyoneCanPay,
        ] {
            let approved = approved();
            let (mut psbt, wallet, inputs) = approved.into_parts();
            psbt.inputs[1].sighash_type = Some(PsbtSighashType::from(asked));
            let approved = ApprovedPsbt::new(psbt, wallet, inputs);
            assert_eq!(
                sign(approved, &our_master()),
                Err(SignError::UnsupportedSighash { input: 1 }),
                "{asked}"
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
                sign(ApprovedPsbt::new(psbt, wallet, inputs), &our_master()),
                Err(SignError::FinalizedInput { input: 1 })
            );
        }
    }

    #[test]
    fn asking_for_sighash_all_signs() {
        use bitcoin::psbt::PsbtSighashType;

        let (mut psbt, wallet, inputs) = approved().into_parts();
        psbt.inputs[0].sighash_type = Some(PsbtSighashType::from(EcdsaSighashType::All));
        assert!(sign(ApprovedPsbt::new(psbt, wallet, inputs), &our_master()).is_ok());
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

    #[test]
    fn a_taproot_wallet_signs_nothing_yet() {
        use crate::testing::{p2tr, tr_wallet};

        // A P2TR coin of the Taproot wallet, proven ours and approved: an
        // ECDSA signature for it would be invalid, so nothing is signed.
        let key = our_key(0, 3);
        let script = p2tr(&key);
        let prev = previous_tx(&script, 50_000, 1);
        let mut psbt = psbt_spending(&[&prev]);
        psbt.inputs[0].non_witness_utxo = Some(prev.clone());
        claim(&mut psbt, 0, &key);
        let approved = crate::analyze(&psbt.serialize(), &tr_wallet())
            .approve(&[])
            .unwrap();
        assert_eq!(
            sign(approved, &our_master()),
            Err(SignError::UnsupportedWallet)
        );
    }

    #[test]
    fn another_seed_signs_nothing() {
        assert_eq!(
            sign(approved(), &their_master()),
            Err(SignError::NotWalletKey)
        );
    }

    #[test]
    fn the_same_seed_on_another_network_signs_nothing() {
        // Same seed, so the same fingerprint, but a mainnet key.
        let mainnet = Xpriv::new_master(NetworkKind::Main, &[7; 32]).unwrap();
        assert_eq!(sign(approved(), &mainnet), Err(SignError::NotWalletKey));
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
        assert_eq!(sign(approved(), &account), Err(SignError::NotWalletKey));
    }
}
