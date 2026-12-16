#!/usr/bin/env bash
# Generates the regtest fixtures with Bitcoin Core. See README.md.
#
# Needs bitcoind, bitcoin-cli and jq. Starts a throwaway regtest node in a
# temporary directory, so re-running it only overwrites the fixtures.
#
# Usage: generate.sh [wpkh] [sh-wpkh] [tr]. With no arguments, all three
# wallets' files are regenerated.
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
miner=$(cli -rpcwallet=miner getnewaddress)
cli generatetoaddress 101 "$miner" >/dev/null
payee=$(cli -rpcwallet=miner getnewaddress)
attacker=$(cli -rpcwallet=miner getaddressinfo "$(cli -rpcwallet=miner getnewaddress)" | jq -r .scriptPubKey)

# One wallet per script type, from the same root key: P2WPKH at m/84'/1'/0'
# (files without a prefix), P2SH-P2WPKH at m/49'/1'/0' (prefix `sh-wpkh-`)
# and BIP86 Taproot at m/86'/1'/0' (prefix `tr-`).
kinds=("$@")
[ ${#kinds[@]} -gt 0 ] || kinds=(wpkh sh-wpkh tr)
for kind in "${kinds[@]}"; do
    case $kind in
        wpkh) purpose=84; prefix=; sighash=ALL; type=bech32; wrap='wpkh(%s)' ;;
        sh-wpkh) purpose=49; prefix=sh-wpkh-; sighash=ALL; type=p2sh-segwit; wrap='sh(wpkh(%s))' ;;
        tr) purpose=86; prefix=tr-; sighash=DEFAULT; type=bech32m; wrap='tr(%s)' ;;
        *) echo "unknown wallet: $kind" >&2; exit 1 ;;
    esac
    wallet=ours_${kind/-/_}
    rpc() { cli -rpcwallet="$wallet" "$@"; }

    cli -named createwallet wallet_name="$wallet" blank=true >/dev/null
    import='[]'
    for branch in 0 1; do
        # shellcheck disable=SC2059
        desc=$(printf "$wrap" "$tprv/${purpose}h/1h/0h/$branch/*")
        checksum=$(cli getdescriptorinfo "$desc" | jq -r .checksum)
        internal=$([ "$branch" = 1 ] && echo true || echo false)
        import=$(jq -c --arg d "$desc#$checksum" --argjson i "$internal" \
            '. + [{desc: $d, active: true, internal: $i, timestamp: "now", range: [0, 100]}]' <<<"$import")
    done
    rpc importdescriptors "$import" | jq -e 'all(.success)' >/dev/null

    for amount in 1.0 0.6 0.5; do
        cli -rpcwallet=miner sendtoaddress "$(rpc getnewaddress "" $type)" "$amount" >/dev/null
    done
    cli generatetoaddress 1 "$miner" >/dev/null

    utxo() { rpc listunspent | jq -c --argjson a "$1" '[.[] | select(.amount == $a) | {txid, vout}][0]'; }

    # simple-send: one input, its whole amount to the payee minus the fee, no change.
    rpc -named walletcreatefundedpsbt \
        inputs="[$(utxo 1.0)]" outputs="[{\"$payee\": 1.0}]" \
        options="{\"add_inputs\": false, \"subtractFeeFromOutputs\": [0], \"fee_rate\": 2, \"change_type\": \"$type\"}" psbt_version=0 \
        | jq -r .psbt >"$out/${prefix}simple-send.psbt"

    # with-change: two inputs, change at output 1.
    rpc -named walletcreatefundedpsbt \
        inputs="[$(utxo 0.6), $(utxo 0.5)]" outputs="[{\"$payee\": 0.8}]" \
        options="{\"add_inputs\": false, \"changePosition\": 1, \"fee_rate\": 2, \"change_type\": \"$type\"}" psbt_version=0 \
        | jq -r .psbt >"$out/${prefix}with-change.psbt"

    # fake-change: with-change, with the change output paying the attacker
    # while keeping our derivation path.
    (cd "$out" && cargo xtask fake-change "$out/${prefix}with-change.psbt" "$out/${prefix}fake-change.psbt" "$attacker")

    # Core's own signatures for the PSBTs it accepts, to compare with
    # sign()'s. finalize=false keeps them in partial_sigs or tap_key_sig,
    # where sign() puts its own.
    for f in simple-send with-change; do
        rpc -named walletprocesspsbt \
            psbt="$(cat "$out/$prefix$f.psbt")" sign=true sighashtype=$sighash finalize=false \
            | jq -r .psbt >"$out/$prefix$f.core-signed.psbt"
    done

    # The public descriptor, joined into the multipath form Wallet::new accepts.
    rpc listdescriptors \
        | jq -r '.descriptors[] | select(.internal == false) | .desc' \
        | sed -e 's/#.*//' -e 's|/0/\*)|/<0;1>/*)|' >"$out/${prefix}wallet.descriptor"

    # Core accepts what sign() produces: finalize our signed PSBT and ask the
    # mempool. The example prints the signed PSBT on its last line.
    for f in simple-send with-change; do
        signed=$(cargo run -q --example summary -- "$out/$prefix$f.psbt" \
            "$(cat "$out/${prefix}wallet.descriptor")" "$tprv" | tail -n 1)
        hex=$(cli finalizepsbt "$signed" | jq -er 'select(.complete) | .hex')
        cli testmempoolaccept "[\"$hex\"]" | jq -e '.[0].allowed' >/dev/null
        echo "$prefix$f: signed by sign(), accepted by Core's mempool"
    done
done

echo "core: $(bitcoind -version | head -1)"
for kind in "${kinds[@]}"; do
    prefix=$([ "$kind" = wpkh ] || echo "$kind-")
    for f in "${prefix}simple-send" "${prefix}with-change"; do
        echo "$f: $(cli decodepsbt "$(cat "$out/$f.psbt")" | jq -c '[.inputs[] | has("non_witness_utxo")]') non_witness_utxo per input"
    done
done
