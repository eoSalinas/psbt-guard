# BIP174 test vectors

The parsing test vectors from [BIP174](https://github.com/bitcoin/bips/blob/8bd2e39a36b2abc45a984383766d61801fe63b52/bip-0174.mediawiki#test-vectors),
taken from `bitcoin/bips` at commit `8bd2e39a36b2abc45a984383766d61801fe63b52`.
BIP174 (version 1.4.4) is by Ava Chow and licensed under BSD-2-Clause.

One PSBT per file, base64, named after the BIP's case description and
numbered in the BIP's order. Each file's base64 was checked against the hex
the BIP gives for the same case. `tests/bip174.rs` runs them all through
`analyze()` against the regtest wallet, which owns none of them.

| Folder | BIP174 section | Expected result |
|---|---|---|
| `invalid/` (20) | "The following are invalid PSBTs" | `Violation::Malformed` and nothing else, no summary |
| `valid/` (10) | "The following are valid PSBTs" | Never `Malformed`. Other findings are expected: the inputs aren't the test wallet's |
| `signer/` (4) | "Fails Signer checks" | Parsed, and refused with a violation |

The `signer/` cases are refused because their inputs don't belong to the test
wallet (`MixedInputPolicies`), not by the script checks the BIP describes:
those concern P2SH and P2WSH inputs, which single-sig P2WPKH doesn't spend.

Not included: the role vectors (Creator, Updater, Signer, Combiner, Finalizer,
Extractor). They test building and signing PSBTs, which this crate doesn't do
yet.
