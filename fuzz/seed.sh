#!/usr/bin/env bash
# Builds the seed corpora from what the tests already use, so the tests' files
# stay the only copy in the repository:
# - psbt: every PSBT (base64 text), decoded to the bytes analyze() reads;
# - wallet: every descriptor, after the byte the target reads as the network
#   (3 is regtest).
set -euo pipefail
cd "$(dirname "$0")"
out=corpus/psbt
mkdir -p "$out"
count=0
while IFS= read -r -d '' file; do
    # Some invalid BIP174 vectors aren't valid base64: they seed nothing.
    if base64 -d < "$file" > "$out/$(basename "$file")" 2>/dev/null; then
        count=$((count + 1))
    else
        rm -f "$out/$(basename "$file")"
    fi
done < <(find ../crates/psbt-guard/tests -name '*.psbt' -print0)
echo "seeded $count PSBTs into fuzz/$out"

out=corpus/wallet
mkdir -p "$out"
count=0
while IFS= read -r -d '' file; do
    { printf '\x03'; tr -d '\n' < "$file"; } > "$out/$(basename "$file")"
    count=$((count + 1))
done < <(find ../crates/psbt-guard/tests -name '*.descriptor' -print0)
echo "seeded $count descriptors into fuzz/$out"
