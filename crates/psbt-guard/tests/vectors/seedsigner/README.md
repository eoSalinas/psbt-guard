# SeedSigner attack corpus

PSBTs from the test suite of [SeedSigner](https://github.com/SeedSigner/seedsigner),
at commit [`5f7bffd4`](https://github.com/SeedSigner/seedsigner/tree/5f7bffd48e2ebbd279216b7e5977a5dee572c972)
on `dev`. SeedSigner is copyright (c) 2021 SeedSigner, under the MIT license.
`tests/seedsigner.rs` runs the cases through `analyze()`.

## How the files were made

SeedSigner builds most of its test PSBTs in Python at test time, often by
mutating a valid one. To get the exact bytes, `tests/test_psbt_parser.py` was
run with every PSBT handed to `PSBTParser` recorded, along with the seed and
whether SeedSigner accepted it. No SeedSigner code is in this repository: only
the PSBTs, as base64, and the wallets' public descriptors.

Kept: every PSBT SeedSigner refuses, without duplicates, and the one it accepts
that we refused (case 42).

## Layout

- `NN-*.psbt`: the 59 cases a single-sig P2WPKH wallet can analyse, named after
  the SeedSigner test they come from.
- `cases.txt`: for each case, the wallet it runs against, whether it runs or
  waits for an issue, and the findings expected, as `Debug` output.
- `wallet-<fingerprint>.descriptor`: the test seeds' P2WPKH wallets at
  `m/84'/1'/0'`. Most cases use `0fb882ff`; a few use other seeds on purpose
  (a fingerprint collision, a seed that owns no input).
- `later/`: 118 cases for other wallet types (P2SH and P2WSH multisig, Taproot,
  P2PKH), listed in `later/cases.txt` with SeedSigner's result. They wait for
  those wallet types, from 0.0.4, and aren't run yet.

## Waiting for [#39](https://github.com/eoSalinas/psbt-guard/issues/39)

Twelve cases wait for this issue. Nine carry a false key source next to a
genuine one: a public key that doesn't match its path, or a path the script
doesn't pay. SeedSigner refuses them; we don't yet, because one genuine entry
is enough today. The other three (42, 49, 54) name our fingerprint at a path
outside this wallet, such as another account; we report `FakeChange`, and
with #39 they become plain spends. SeedSigner accepts case 42 and refuses 49
and 54.

## Where we differ from SeedSigner

Accepted here, refused by SeedSigner, and staying that way:

- **Another seed's fingerprint on an output that pays us** (22–25, 41): the
  crate only checks claims with its own fingerprint, so the output is shown
  as a spend. No funds are hidden. Cases 23–25 combine it with the next two
  items.
- **A key source at `m`** (33, 35): the root key is outside this wallet, and
  the crate can't derive it from the account key to prove the claim false.
- **Extra fields the crate never reads** (39: a Taproot key source on a P2WPKH
  output; 46: a `redeem_script` on a P2WPKH input).
- **A malformed `OP_RETURN`** (45): SeedSigner refuses when it can't parse the
  payload; here the output is a zero-value spend. See
  [#37](https://github.com/eoSalinas/psbt-guard/issues/37).

Refused here, accepted by SeedSigner: foreign inputs (coinjoins and other
collaborative spends), inputs from several accounts of the seed, and hardened
input indexes, because the wallet here is one account that owns every input.
Those PSBTs aren't in the corpus, since SeedSigner accepts them.
