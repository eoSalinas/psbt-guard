#!/usr/bin/env bash
# Generates the regtest fixtures with Bitcoin Core. See README.md.
#
# Needs bitcoind, bitcoin-cli and jq. Starts a throwaway regtest node in a
# temporary directory, so re-running it only overwrites the fixtures.
set -euo pipefail

out=$(cd "$(dirname "$0")" && pwd)
datadir=$(mktemp -d)
cli() { bitcoin-cli -regtest -datadir="$datadir" -rpcport=18943 "$@"; }

bitcoind -regtest -datadir="$datadir" -rpcport=18943 -listen=0 -fallbackfee=0.0001 -daemon >/dev/null
trap 'cli stop >/dev/null 2>&1 || true; sleep 1; rm -rf "$datadir"' EXIT
# -rpcwait retries the connection, not a missing cookie: wait for it first.
until [ -f "$datadir/regtest/.cookie" ]; do sleep 0.2; done
cli -rpcwait getblockchaininfo >/dev/null

# The root key of the BIP84 test vector mnemonic (abandon x11 about) on test
# networks.
tprv=$(cat "$out/wallet.tprv")

# A miner wallet funds ours and provides the external addresses.
cli createwallet miner >/dev/null
cli -named createwallet wallet_name=ours blank=true >/dev/null
import='[]'
for branch in 0 1; do
    desc="wpkh($tprv/84h/1h/0h/$branch/*)"
    checksum=$(cli getdescriptorinfo "$desc" | jq -r .checksum)
    internal=$([ "$branch" = 1 ] && echo true || echo false)
    import=$(jq -c --arg d "$desc#$checksum" --argjson i "$internal" \
        '. + [{desc: $d, active: true, internal: $i, timestamp: "now", range: [0, 100]}]' <<<"$import")
done
cli -rpcwallet=ours importdescriptors "$import" | jq -e 'all(.success)' >/dev/null

miner=$(cli -rpcwallet=miner getnewaddress)
cli generatetoaddress 101 "$miner" >/dev/null
for amount in 1.0 0.6 0.5; do
    cli -rpcwallet=miner sendtoaddress "$(cli -rpcwallet=ours getnewaddress)" "$amount" >/dev/null
done
cli generatetoaddress 1 "$miner" >/dev/null

utxo() { cli -rpcwallet=ours listunspent | jq -c --argjson a "$1" '[.[] | select(.amount == $a) | {txid, vout}][0]'; }
payee=$(cli -rpcwallet=miner getnewaddress)

# simple-send: one input, its whole amount to the payee minus the fee, no change.
cli -rpcwallet=ours -named walletcreatefundedpsbt \
    inputs="[$(utxo 1.0)]" outputs="[{\"$payee\": 1.0}]" \
    options='{"add_inputs": false, "subtractFeeFromOutputs": [0], "fee_rate": 2}' psbt_version=0 \
    | jq -r .psbt >"$out/simple-send.psbt"

# with-change: two inputs, change at output 1.
cli -rpcwallet=ours -named walletcreatefundedpsbt \
    inputs="[$(utxo 0.6), $(utxo 0.5)]" outputs="[{\"$payee\": 0.8}]" \
    options='{"add_inputs": false, "changePosition": 1, "fee_rate": 2}' psbt_version=0 \
    | jq -r .psbt >"$out/with-change.psbt"

# fake-change: with-change, with the change output paying the attacker while
# keeping our derivation path.
attacker=$(cli -rpcwallet=miner getaddressinfo "$(cli -rpcwallet=miner getnewaddress)" | jq -r .scriptPubKey)
(cd "$out" && cargo xtask fake-change "$out/with-change.psbt" "$out/fake-change.psbt" "$attacker")

# Core's own signatures for the PSBTs it accepts, to compare with sign()'s.
# finalize=false keeps them in partial_sigs, where sign() puts its own.
for f in simple-send with-change; do
    cli -rpcwallet=ours -named walletprocesspsbt \
        psbt="$(cat "$out/$f.psbt")" sign=true sighashtype=ALL finalize=false \
        | jq -r .psbt >"$out/$f.core-signed.psbt"
done

# The public descriptor, joined into the multipath form Wallet::new accepts.
cli -rpcwallet=ours listdescriptors \
    | jq -r '.descriptors[] | select(.internal == false) | .desc' \
    | sed -e 's/#.*//' -e 's|/0/\*)|/<0;1>/*)|' >"$out/wallet.descriptor"

echo "core: $(bitcoind -version | head -1)"
for f in simple-send with-change; do
    echo "$f: $(cli decodepsbt "$(cat "$out/$f.psbt")" | jq -c '[.inputs[] | has("non_witness_utxo")]') non_witness_utxo per input"
done
