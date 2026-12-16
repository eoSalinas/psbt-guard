//! Keys and PSBTs for unit tests. Keys come from a fixed seed at test time,
//! so no key material is hard-coded.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::str::FromStr;

use bitcoin::absolute::LockTime;
use bitcoin::bip32::{DerivationPath, KeySource, Xpriv, Xpub};
use bitcoin::secp256k1::{PublicKey, Secp256k1};
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, Network, NetworkKind, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
    Witness,
};

use crate::wallet::Wallet;

/// The account key at m/84'/1'/0' of a fixed seed, as the origin and the
/// extended public and private keys.
pub(crate) fn account(network: NetworkKind) -> (String, Xpub, Xpriv) {
    account_from_seed(network, 7)
}

fn account_from_seed(network: NetworkKind, seed: u8) -> (String, Xpub, Xpriv) {
    let secp = Secp256k1::new();
    let master = Xpriv::new_master(network, &[seed; 32]).unwrap();
    let path = DerivationPath::from_str("m/84'/1'/0'").unwrap();
    let xpriv = master.derive_priv(&secp, &path).unwrap();
    let xpub = Xpub::from_priv(&secp, &xpriv);
    let origin = format!("[{}/84'/1'/0']", master.fingerprint(&secp));
    (origin, xpub, xpriv)
}

/// The root key of [`wallet`]'s seed.
pub(crate) fn our_master() -> Xpriv {
    Xpriv::new_master(NetworkKind::Test, &[7; 32]).unwrap()
}

/// The root key of another seed, the one [`their_key`] derives from.
pub(crate) fn their_master() -> Xpriv {
    Xpriv::new_master(NetworkKind::Test, &[8; 32]).unwrap()
}

/// The regtest wallet of [`account`].
pub(crate) fn wallet() -> Wallet {
    let (origin, xpub, _) = account(NetworkKind::Test);
    Wallet::new(&format!("wpkh({origin}{xpub}/<0;1>/*)"), Network::Regtest).unwrap()
}

/// The Taproot (BIP86 key-path) regtest wallet of [`account`].
pub(crate) fn tr_wallet() -> Wallet {
    let (origin, xpub, _) = account(NetworkKind::Test);
    Wallet::new(&format!("tr({origin}{xpub}/<0;1>/*)"), Network::Regtest).unwrap()
}

/// The P2SH-P2WPKH (BIP49) regtest wallet of [`account`].
pub(crate) fn sh_wpkh_wallet() -> Wallet {
    let (origin, xpub, _) = account(NetworkKind::Test);
    Wallet::new(
        &format!("sh(wpkh({origin}{xpub}/<0;1>/*))"),
        Network::Regtest,
    )
    .unwrap()
}

/// The P2SH-P2WPKH script of `key`, as [`sh_wpkh_wallet`] receives to. Its
/// redeem script is `key.script`.
pub(crate) fn p2sh_p2wpkh(key: &Key) -> ScriptBuf {
    ScriptBuf::new_p2sh(&key.script.script_hash())
}

/// The P2TR key-path script (BIP86) of `key`, as [`tr_wallet`] receives to.
pub(crate) fn p2tr(key: &Key) -> ScriptBuf {
    ScriptBuf::new_p2tr(&Secp256k1::new(), key.public_key.into(), None)
}

/// A key at `<branch>/<index>` of an account, with its P2WPKH script and the
/// key source a PSBT would claim for it.
pub(crate) struct Key {
    pub(crate) script: ScriptBuf,
    pub(crate) public_key: PublicKey,
    pub(crate) source: KeySource,
}

/// A key of [`wallet`].
pub(crate) fn our_key(branch: u32, index: u32) -> Key {
    key_of(7, branch, index)
}

/// A key of another wallet, from a different seed.
pub(crate) fn their_key(branch: u32, index: u32) -> Key {
    key_of(8, branch, index)
}

fn key_of(seed: u8, branch: u32, index: u32) -> Key {
    let secp = Secp256k1::new();
    let master = Xpriv::new_master(NetworkKind::Test, &[seed; 32]).unwrap();
    let path = DerivationPath::from_str(&format!("m/84'/1'/0'/{branch}/{index}")).unwrap();
    let public_key = master
        .derive_priv(&secp, &path)
        .unwrap()
        .private_key
        .public_key(&secp);
    let script = ScriptBuf::new_p2wpkh(&bitcoin::CompressedPublicKey(public_key).wpubkey_hash());
    Key {
        script,
        public_key,
        source: (master.fingerprint(&secp), path),
    }
}

/// A previous transaction paying `sats` to `script`. `tag` makes each one
/// distinct, so each has its own txid.
pub(crate) fn previous_tx(script: &ScriptBuf, sats: u64, tag: u32) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_consensus(tag),
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: script.clone(),
        }],
    }
}

/// A PSBT spending output 0 of each previous transaction to one output of
/// another wallet, leaving a 1,000-sat fee (less if the inputs hold less).
/// The PSBT inputs are empty: tests fill in what they check.
pub(crate) fn psbt_spending(previous: &[&Transaction]) -> Psbt {
    let total: u64 = previous.iter().map(|tx| tx.output[0].value.to_sat()).sum();
    psbt_paying(
        previous,
        &[(&their_key(0, 0).script, total.saturating_sub(1_000))],
    )
}

/// A PSBT spending output 0 of each previous transaction to `outputs`
/// (script, sats). The PSBT inputs and outputs are empty.
pub(crate) fn psbt_paying(previous: &[&Transaction], outputs: &[(&ScriptBuf, u64)]) -> Psbt {
    let input = previous
        .iter()
        .map(|tx| TxIn {
            previous_output: OutPoint::new(tx.compute_txid(), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        })
        .collect::<Vec<_>>();
    let unsigned = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input,
        output: outputs
            .iter()
            .map(|(script, sats)| TxOut {
                value: Amount::from_sat(*sats),
                script_pubkey: (*script).clone(),
            })
            .collect(),
    };
    Psbt::from_unsigned_tx(unsigned).unwrap()
}

/// Claims `key` as the key behind PSBT output `index`.
pub(crate) fn claim_output(psbt: &mut Psbt, index: usize, key: &Key) {
    psbt.outputs[index]
        .bip32_derivation
        .insert(key.public_key, key.source.clone());
}

/// Claims `key` as the key behind PSBT input `index`.
pub(crate) fn claim(psbt: &mut Psbt, index: usize, key: &Key) {
    psbt.inputs[index]
        .bip32_derivation
        .insert(key.public_key, key.source.clone());
}

/// Claims `key` as the Taproot key-path key behind PSBT input `index`, with
/// its x-only key and no leaf hashes.
pub(crate) fn claim_tap(psbt: &mut Psbt, index: usize, key: &Key) {
    psbt.inputs[index]
        .tap_key_origins
        .insert(key.public_key.into(), (Vec::new(), key.source.clone()));
}

/// Claims `key` as the Taproot key-path key behind PSBT output `index`.
pub(crate) fn claim_tap_output(psbt: &mut Psbt, index: usize, key: &Key) {
    psbt.outputs[index]
        .tap_key_origins
        .insert(key.public_key.into(), (Vec::new(), key.source.clone()));
}
