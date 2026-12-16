//! The wallet a PSBT is checked against.

use alloc::string::String;
use core::fmt;
use core::str::FromStr;

use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, KeySource, Xpriv, Xpub};
use bitcoin::secp256k1::{self, Secp256k1, Signing, Verification};
use bitcoin::{Network, NetworkKind, Script, ScriptBuf, XOnlyPublicKey};
use miniscript::descriptor::{DescriptorMultiXKey, DescriptorSecretKey, ShInner, Wildcard};
use miniscript::{Descriptor, DescriptorPublicKey};

/// A validated wallet: a single-sig descriptor, P2WPKH, P2SH-P2WPKH or
/// Taproot key-path, and its network.
///
/// [`Wallet::new`] is the only way to build one, and it checks the
/// descriptor once, so nothing downstream checks it again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wallet {
    /// The master key fingerprint from the key origin.
    fingerprint: Fingerprint,
    /// The path from the master key to `xpub`, from the key origin.
    origin: DerivationPath,
    /// The account key; addresses are `xpub/<branch>/<index>`.
    xpub: Xpub,
    network: Network,
    /// What the wallet's addresses pay to.
    script_type: ScriptType,
}

/// The script type of a [`Wallet`]: how it turns a derived key into the
/// `script_pubkey` it receives to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScriptType {
    /// `wpkh()`: P2WPKH, segwit v0.
    Wpkh,
    /// `sh(wpkh())`: P2SH-P2WPKH, segwit v0 nested in P2SH (BIP49). Signed
    /// as P2WPKH; the P2SH script pays the P2WPKH script's hash.
    ShWpkh,
    /// `tr()` with no script tree: P2TR key-path (BIP86), the derived key
    /// tweaked with no merkle root.
    Tr,
}

impl Wallet {
    /// Validates a descriptor for `network` and builds the wallet.
    ///
    /// The descriptor must be single-sig `wpkh`, `sh(wpkh)`, or `tr` with no
    /// script tree, with public keys only, a key origin, and both branches
    /// in one multipath descriptor:
    ///
    /// ```text
    /// wpkh([d34db33f/84'/1'/0']tpub.../<0;1>/*)
    /// sh(wpkh([d34db33f/49'/1'/0']tpub.../<0;1>/*))
    /// tr([d34db33f/86'/1'/0']tpub.../<0;1>/*)
    /// ```
    ///
    /// The origin is how the crate matches the derivations a PSBT claims; the
    /// two branches are how it tells change (`/1/*`) from a payment to our
    /// own receive address (`/0/*`).
    ///
    /// Mainnet is refused until the crate is audited and fuzzed (`0.1.0`).
    ///
    /// # Errors
    ///
    /// A [`WalletError`] naming the first requirement the descriptor fails.
    pub fn new(descriptor: &str, network: Network) -> Result<Wallet, WalletError> {
        if network == Network::Bitcoin {
            return Err(WalletError::MainnetUnsupported);
        }

        // Parse the structure with keys as plain strings first, so a private
        // key is recognised without ever being parsed into a usable key.
        let generic = Descriptor::<String>::from_str(descriptor).map_err(|_| WalletError::Parse)?;
        let (key, script_type) = match &generic {
            Descriptor::Wpkh(wpkh) => (wpkh.as_inner(), ScriptType::Wpkh),
            Descriptor::Sh(sh) => match sh.as_inner() {
                ShInner::Wpkh(wpkh) => (wpkh.as_inner(), ScriptType::ShWpkh),
                _ => return Err(WalletError::UnsupportedScriptType),
            },
            // Script-path spends need the tree's policies checked too.
            Descriptor::Tr(tr) if tr.tap_tree().is_none() => (tr.internal_key(), ScriptType::Tr),
            _ => return Err(WalletError::UnsupportedScriptType),
        };
        if DescriptorSecretKey::from_str(key).is_ok() {
            return Err(WalletError::PrivateKey);
        }

        let key = DescriptorPublicKey::from_str(key).map_err(|_| WalletError::Parse)?;
        let has_origin = match &key {
            DescriptorPublicKey::Single(k) => k.origin.is_some(),
            DescriptorPublicKey::XPub(k) => k.origin.is_some(),
            DescriptorPublicKey::MultiXPub(k) => k.origin.is_some(),
        };
        if !has_origin {
            return Err(WalletError::MissingOrigin);
        }
        let DescriptorPublicKey::MultiXPub(xkey) = key else {
            return Err(WalletError::NotMultipath);
        };
        if !is_receive_and_change(&xkey) {
            return Err(WalletError::NotMultipath);
        }
        if xkey.xkey.network != NetworkKind::from(network) {
            return Err(WalletError::NetworkMismatch);
        }
        let Some((fingerprint, origin)) = xkey.origin else {
            return Err(WalletError::MissingOrigin);
        };

        Ok(Wallet {
            fingerprint,
            origin,
            xpub: xkey.xkey,
            network,
            script_type,
        })
    }

    /// The network the wallet was validated for. Use it to turn an output's
    /// script into an address.
    pub fn network(&self) -> Network {
        self.network
    }

    /// The wallet's script type. The sighash rules follow it:
    /// `SIGHASH_DEFAULT` commits to the same data as `SIGHASH_ALL` for
    /// Taproot (BIP341) and is refused for segwit v0.
    pub(crate) fn script_type(&self) -> ScriptType {
        self.script_type
    }

    /// The `script_pubkey` the wallet receives to for `key`.
    fn script_pubkey<C: Verification>(
        &self,
        secp: &Secp256k1<C>,
        key: bitcoin::CompressedPublicKey,
    ) -> ScriptBuf {
        match self.script_type {
            ScriptType::Wpkh => ScriptBuf::new_p2wpkh(&key.wpubkey_hash()),
            ScriptType::ShWpkh => {
                ScriptBuf::new_p2sh(&ScriptBuf::new_p2wpkh(&key.wpubkey_hash()).script_hash())
            }
            ScriptType::Tr => ScriptBuf::new_p2tr(secp, XOnlyPublicKey::from(key.0), None),
        }
    }

    /// The redeem script a PSBT must give, if any, for an input or output
    /// that pays `key`: the P2WPKH script inside a P2SH-P2WPKH one.
    pub(crate) fn redeem_script(&self, key: &secp256k1::PublicKey) -> Option<ScriptBuf> {
        let key = bitcoin::CompressedPublicKey(*key);
        (self.script_type == ScriptType::ShWpkh).then(|| ScriptBuf::new_p2wpkh(&key.wpubkey_hash()))
    }

    /// The wallet's account private key, derived from `master` at the
    /// origin, if `master` is the root key of this wallet's seed.
    ///
    /// Only the key, chain code and network are compared: they are what
    /// derives the wallet's addresses. Tools that re-encode an xpub may
    /// change its depth or parent fingerprint, and the analysis ignores
    /// those too.
    pub(crate) fn account_key<C: Signing>(
        &self,
        secp: &Secp256k1<C>,
        master: &Xpriv,
    ) -> Option<Xpriv> {
        if master.fingerprint(secp) != self.fingerprint {
            return None;
        }
        let account = master.derive_priv(secp, &self.origin).ok()?;
        let derived = Xpub::from_priv(secp, &account);
        let same = derived.public_key == self.xpub.public_key
            && derived.chain_code == self.xpub.chain_code
            && derived.network == self.xpub.network;
        same.then_some(account)
    }

    /// Checks one key source a PSBT gives for `key` in `script`.
    ///
    /// A source naming this wallet's fingerprint under its origin is a claim
    /// the wallet can prove or refute: the rest of the path must be
    /// `<0 or 1>/<unhardened index>`, it must derive `key`, and `script` must
    /// be the wallet's script for `key`. Any other source is about another
    /// wallet, possibly of the same seed, and proves nothing either way.
    pub(crate) fn check<C: Verification>(
        &self,
        secp: &Secp256k1<C>,
        key: &secp256k1::PublicKey,
        source: &KeySource,
        script: &Script,
    ) -> Claim {
        self.check_with(secp, |derived| derived == key, source, script)
    }

    /// [`check`](Wallet::check) for the x-only key of a Taproot key source
    /// (`PSBT_IN_TAP_BIP32_DERIVATION`, `PSBT_OUT_TAP_BIP32_DERIVATION`):
    /// the derived key must have `key` as its x coordinate.
    pub(crate) fn check_x_only<C: Verification>(
        &self,
        secp: &Secp256k1<C>,
        key: &XOnlyPublicKey,
        source: &KeySource,
        script: &Script,
    ) -> Claim {
        let matches = |derived: &secp256k1::PublicKey| XOnlyPublicKey::from(*derived) == *key;
        self.check_with(secp, matches, source, script)
    }

    fn check_with<C: Verification>(
        &self,
        secp: &Secp256k1<C>,
        matches: impl Fn(&secp256k1::PublicKey) -> bool,
        (fingerprint, path): &KeySource,
        script: &Script,
    ) -> Claim {
        if *fingerprint != self.fingerprint {
            return Claim::Unrelated;
        }
        let Some(rest) = path.as_ref().strip_prefix(self.origin.as_ref()) else {
            return Claim::Unrelated;
        };
        let [
            ChildNumber::Normal { index: branch },
            ChildNumber::Normal { index },
        ] = *rest
        else {
            return Claim::False;
        };
        let branch = match branch {
            0 => Branch::Receive,
            1 => Branch::Change,
            _ => return Claim::False,
        };
        let Ok(derived) = self.xpub.derive_pub(secp, &rest) else {
            return Claim::False;
        };
        let derived = derived.to_pub();
        if !matches(&derived.0) || *script != self.script_pubkey(secp, derived) {
            return Claim::False;
        }
        Claim::Genuine(OurKey {
            key: derived.0,
            branch,
            index,
        })
    }
}

/// What a key source in a PSBT says about the wallet, once checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Claim {
    /// Another fingerprint, or a path outside this wallet's origin: not a
    /// claim about this wallet.
    Unrelated,
    /// The wallet derives the key at that path, and the script pays it.
    Genuine(OurKey),
    /// A claim about this wallet that its keys prove false.
    False,
}

/// One of the wallet's keys, at the derivation a genuine claim proved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OurKey {
    /// The public key the wallet derives there.
    pub(crate) key: secp256k1::PublicKey,
    /// The branch under the wallet's origin.
    pub(crate) branch: Branch,
    /// The address index on that branch.
    pub(crate) index: u32,
}

/// Which branch of the wallet a derived key is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Branch {
    /// `/0/*`: addresses given out to receive.
    Receive,
    /// `/1/*`: change.
    Change,
}

/// Whether the key ends in exactly `/<0;1>/*`: receive branch, change branch,
/// unhardened wildcard.
fn is_receive_and_change<K: miniscript::descriptor::InnerXKey>(
    key: &DescriptorMultiXKey<K>,
) -> bool {
    let branch = |index| [ChildNumber::Normal { index }];
    let paths = key.derivation_paths.paths();
    key.wildcard == Wildcard::Unhardened
        && paths.len() == 2
        && paths[0].as_ref() == branch(0)
        && paths[1].as_ref() == branch(1)
}

/// Why a descriptor can't be used as a [`Wallet`].
///
/// A bad descriptor is a configuration error, not hostile input, so it is an
/// error and not a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WalletError {
    /// Not a valid descriptor.
    Parse,
    /// Not single-sig `wpkh` or `sh(wpkh)`, nor `tr` without a script tree.
    /// Other script types come in later versions.
    UnsupportedScriptType,
    /// Contains a private key. The wallet holds public keys only.
    PrivateKey,
    /// The key has no origin (`[fingerprint/path]`), so the derivations a
    /// PSBT claims can't be matched.
    MissingOrigin,
    /// Not a multipath descriptor ending in `/<0;1>/*`, so change can't be
    /// told from the receive branch.
    NotMultipath,
    /// The key's network (`xpub` or `tpub`) doesn't match the network given.
    NetworkMismatch,
    /// Mainnet isn't supported before `0.1.0`.
    MainnetUnsupported,
}

impl fmt::Display for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            WalletError::Parse => "not a valid descriptor",
            WalletError::UnsupportedScriptType => "script type isn't supported",
            WalletError::PrivateKey => "descriptor contains a private key",
            WalletError::MissingOrigin => "key has no origin",
            WalletError::NotMultipath => "descriptor doesn't end in /<0;1>/*",
            WalletError::NetworkMismatch => "key doesn't match the network",
            WalletError::MainnetUnsupported => "mainnet isn't supported yet",
        })
    }
}

impl core::error::Error for WalletError {}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::{String, ToString};

    use bitcoin::bip32::Xpriv;

    use super::*;
    use crate::testing::account;

    fn testnet() -> (String, Xpub, Xpriv) {
        account(NetworkKind::Test)
    }

    #[test]
    fn accepts_a_multipath_wpkh_with_origin() {
        let (origin, xpub, _) = testnet();
        let descriptor = format!("wpkh({origin}{xpub}/<0;1>/*)");
        for network in [Network::Regtest, Network::Signet, Network::Testnet] {
            let wallet = Wallet::new(&descriptor, network).unwrap();
            assert_eq!(wallet.network(), network);
        }
    }

    #[test]
    fn accepts_a_valid_checksum() {
        let (origin, xpub, _) = testnet();
        let descriptor = format!("wpkh({origin}{xpub}/<0;1>/*)");
        let with_checksum = Descriptor::<String>::from_str(&descriptor)
            .unwrap()
            .to_string();
        assert!(with_checksum.contains('#'));
        assert!(Wallet::new(&with_checksum, Network::Regtest).is_ok());
    }

    #[test]
    fn refuses_mainnet() {
        let (origin, xpub, _) = account(NetworkKind::Main);
        let descriptor = format!("wpkh({origin}{xpub}/<0;1>/*)");
        assert_eq!(
            Wallet::new(&descriptor, Network::Bitcoin),
            Err(WalletError::MainnetUnsupported)
        );
    }

    #[test]
    fn refuses_what_doesnt_parse() {
        for descriptor in [
            "",
            "wpkh(",
            "not a descriptor",
            "wpkh([d34db33f/84'/1'/0']tpubnope/<0;1>/*)",
        ] {
            assert_eq!(
                Wallet::new(descriptor, Network::Regtest),
                Err(WalletError::Parse),
                "{descriptor}"
            );
        }
    }

    #[test]
    fn refuses_a_wrong_checksum() {
        let (origin, xpub, _) = testnet();
        let descriptor = format!("wpkh({origin}{xpub}/<0;1>/*)#aaaaaaaa");
        assert_eq!(
            Wallet::new(&descriptor, Network::Regtest),
            Err(WalletError::Parse)
        );
    }

    #[test]
    fn accepts_a_key_path_tr_with_origin() {
        let (origin, xpub, _) = testnet();
        let descriptor = format!("tr({origin}{xpub}/<0;1>/*)");
        let wallet = Wallet::new(&descriptor, Network::Regtest).unwrap();
        assert_eq!(wallet.script_type(), ScriptType::Tr);
        let wpkh = Wallet::new(&format!("wpkh({origin}{xpub}/<0;1>/*)"), Network::Regtest);
        assert_eq!(wpkh.unwrap().script_type(), ScriptType::Wpkh);
    }

    #[test]
    fn refuses_other_script_types() {
        let (origin, xpub, _) = testnet();
        let key = format!("{origin}{xpub}/<0;1>/*");
        // The generator point: any valid x-only key will do for a leaf.
        let leaf = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        for descriptor in [
            format!("pkh({key})"),
            format!("sh(pk({key}))"),
            format!("sh(wsh(pk({key})))"),
            format!("wsh(pk({key}))"),
            format!("tr({key},pk({leaf}))"),
        ] {
            assert_eq!(
                Wallet::new(&descriptor, Network::Regtest),
                Err(WalletError::UnsupportedScriptType),
                "{descriptor}"
            );
        }
    }

    #[test]
    fn accepts_a_nested_segwit_wpkh_with_origin() {
        let (origin, xpub, _) = testnet();
        let descriptor = format!("sh(wpkh({origin}{xpub}/<0;1>/*))");
        let wallet = Wallet::new(&descriptor, Network::Regtest).unwrap();
        assert_eq!(wallet.script_type(), ScriptType::ShWpkh);
    }

    #[test]
    fn a_nested_segwit_key_follows_the_same_rules() {
        let (origin, xpub, xpriv) = testnet();
        let (_, mainnet, _) = account(NetworkKind::Main);
        for (descriptor, error) in [
            (
                format!("sh(wpkh({origin}{xpriv}/<0;1>/*))"),
                WalletError::PrivateKey,
            ),
            (
                format!("sh(wpkh({xpub}/<0;1>/*))"),
                WalletError::MissingOrigin,
            ),
            (
                format!("sh(wpkh({origin}{xpub}/0/*))"),
                WalletError::NotMultipath,
            ),
            (
                format!("sh(wpkh({origin}{mainnet}/<0;1>/*))"),
                WalletError::NetworkMismatch,
            ),
        ] {
            assert_eq!(
                Wallet::new(&descriptor, Network::Regtest),
                Err(error),
                "{descriptor}"
            );
        }
    }

    #[test]
    fn a_nested_segwit_wallet_proves_only_its_p2sh_script() {
        use crate::testing::{our_key, p2sh_p2wpkh, sh_wpkh_wallet};

        let secp = Secp256k1::verification_only();
        let key = our_key(1, 4);
        let wallet = sh_wpkh_wallet();
        assert_eq!(
            wallet.check(&secp, &key.public_key, &key.source, &p2sh_p2wpkh(&key)),
            Claim::Genuine(OurKey {
                key: key.public_key,
                branch: Branch::Change,
                index: 4
            })
        );
        assert_eq!(
            wallet.redeem_script(&key.public_key),
            Some(key.script.clone())
        );
        // Our key, but the bare P2WPKH script a `wpkh` wallet would use.
        assert_eq!(
            wallet.check(&secp, &key.public_key, &key.source, &key.script),
            Claim::False
        );
        assert_eq!(
            crate::testing::wallet().redeem_script(&key.public_key),
            None
        );
    }

    #[test]
    fn a_tr_key_follows_the_same_rules() {
        let (origin, xpub, xpriv) = testnet();
        let (_, mainnet, _) = account(NetworkKind::Main);
        for (descriptor, error) in [
            (
                format!("tr({origin}{xpriv}/<0;1>/*)"),
                WalletError::PrivateKey,
            ),
            (format!("tr({xpub}/<0;1>/*)"), WalletError::MissingOrigin),
            (format!("tr({origin}{xpub}/0/*)"), WalletError::NotMultipath),
            (
                format!("tr({origin}{mainnet}/<0;1>/*)"),
                WalletError::NetworkMismatch,
            ),
        ] {
            assert_eq!(
                Wallet::new(&descriptor, Network::Regtest),
                Err(error),
                "{descriptor}"
            );
        }
    }

    #[test]
    fn a_tr_wallet_proves_only_its_p2tr_script() {
        use crate::testing::{our_key, p2tr};

        let secp = Secp256k1::verification_only();
        let key = our_key(1, 4);
        let wallet = crate::testing::tr_wallet();
        assert_eq!(
            wallet.check(&secp, &key.public_key, &key.source, &p2tr(&key)),
            Claim::Genuine(OurKey {
                key: key.public_key,
                branch: Branch::Change,
                index: 4
            })
        );
        // Our key, but the P2WPKH script a `wpkh` wallet would use.
        assert_eq!(
            wallet.check(&secp, &key.public_key, &key.source, &key.script),
            Claim::False
        );
    }

    #[test]
    fn refuses_a_private_key() {
        let (origin, _, xpriv) = testnet();
        let descriptor = format!("wpkh({origin}{xpriv}/<0;1>/*)");
        assert_eq!(
            Wallet::new(&descriptor, Network::Regtest),
            Err(WalletError::PrivateKey)
        );
    }

    #[test]
    fn refuses_a_key_without_origin() {
        let (_, xpub, _) = testnet();
        let descriptor = format!("wpkh({xpub}/<0;1>/*)");
        assert_eq!(
            Wallet::new(&descriptor, Network::Regtest),
            Err(WalletError::MissingOrigin)
        );
    }

    #[test]
    fn refuses_anything_but_receive_and_change_branches() {
        let (origin, xpub, _) = testnet();
        for derivation in [
            "/0/*",
            "/<0;1>",
            "/<0;1>/*h",
            "/<1;0>/*",
            "/<0;1;2>/*",
            "/<0;2>/*",
            "/<0h;1h>/*",
        ] {
            let descriptor = format!("wpkh({origin}{xpub}{derivation})");
            assert_eq!(
                Wallet::new(&descriptor, Network::Regtest),
                Err(WalletError::NotMultipath),
                "{derivation}"
            );
        }
        let single = format!("wpkh({origin}{})", xpub.public_key);
        assert_eq!(
            Wallet::new(&single, Network::Regtest),
            Err(WalletError::NotMultipath)
        );
    }

    #[test]
    fn refuses_a_key_for_another_network() {
        let (origin, xpub, _) = account(NetworkKind::Main);
        let descriptor = format!("wpkh({origin}{xpub}/<0;1>/*)");
        assert_eq!(
            Wallet::new(&descriptor, Network::Regtest),
            Err(WalletError::NetworkMismatch)
        );
    }
}
