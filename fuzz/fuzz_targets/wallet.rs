//! `Wallet::new` on arbitrary descriptors: it returns an error, never panics.

#![no_main]

use libfuzzer_sys::fuzz_target;
use psbt_guard::Wallet;
use psbt_guard::bitcoin::Network;

fuzz_target!(|data: &[u8]| {
    let Some((&network, descriptor)) = data.split_first() else {
        return;
    };
    let network = match network % 4 {
        0 => Network::Bitcoin,
        1 => Network::Testnet,
        2 => Network::Signet,
        _ => Network::Regtest,
    };
    if let Ok(descriptor) = core::str::from_utf8(descriptor) {
        let _ = Wallet::new(descriptor, network);
    }
});
