//! The wallet a PSBT is checked against.

use core::fmt;

use bitcoin::Network;
use miniscript::{Descriptor, DescriptorPublicKey};

/// A validated wallet: a single-sig P2WPKH descriptor and its network.
///
/// [`Wallet::new`] is the only way to build one, and it checks the
/// descriptor once, so nothing downstream checks it again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wallet {
    descriptor: Descriptor<DescriptorPublicKey>,
    network: Network,
}

impl Wallet {
    /// Validates a descriptor for `network` and builds the wallet.
    ///
    /// The descriptor must be single-sig `wpkh` with public keys only, a key
    /// origin, and both branches in one multipath descriptor:
    ///
    /// ```text
    /// wpkh([d34db33f/84'/1'/0']tpub.../<0;1>/*)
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
    ///
    /// # Panics
    ///
    /// Not implemented yet: always panics.
    pub fn new(descriptor: &str, network: Network) -> Result<Wallet, WalletError> {
        let _ = (descriptor, network);
        todo!("validate the descriptor")
    }

    /// The network the wallet was validated for. Use it to turn an output's
    /// script into an address.
    pub fn network(&self) -> Network {
        self.network
    }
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
    /// Not single-sig `wpkh`. Other script types come in later versions.
    NotWpkh,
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
            WalletError::NotWpkh => "not a single-sig wpkh descriptor",
            WalletError::PrivateKey => "descriptor contains a private key",
            WalletError::MissingOrigin => "key has no origin",
            WalletError::NotMultipath => "descriptor doesn't end in /<0;1>/*",
            WalletError::NetworkMismatch => "key doesn't match the network",
            WalletError::MainnetUnsupported => "mainnet isn't supported yet",
        })
    }
}

impl core::error::Error for WalletError {}
