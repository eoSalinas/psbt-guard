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

- `NN-*.psbt`: the 94 cases a single-sig P2WPKH, Taproot or P2SH-P2WPKH
  wallet can analyse, named after the SeedSigner test they come from.
- `cases.txt`: for each case, the wallet it runs against and the findings
  expected, as `Debug` output.
- `wallet-<fingerprint>.descriptor`: the test seeds' P2WPKH wallets at
  `m/84'/1'/0'`. Most cases use `0fb882ff`; a few use other seeds on purpose
  (a fingerprint collision, a seed that owns no input).
- `wallet-0fb882ff-tr.descriptor`: the same seed's Taproot wallet at
  `m/86'/1'/0'`, for cases 60–76.
- `wallet-0fb882ff-sh-wpkh.descriptor`: the same seed's P2SH-P2WPKH wallet at
  `m/49'/1'/0'`, for cases 77–94.
- `later/`: 83 cases for other wallet types (P2SH and P2WSH multisig, P2PKH),
  listed in `later/cases.txt` with SeedSigner's result. They wait for those
  wallet types and aren't run yet.

## Key sources

The port found a gap and a false positive in how the crate checked key
sources, fixed in [#39](https://github.com/eoSalinas/psbt-guard/issues/39).
Nine cases carry a false key source next to a genuine one: a public key that
doesn't match its path, or a path the script doesn't pay. They are now
`FakeChange` on outputs and `FalseInputClaim` on inputs. Five more (42, 49,
54, 72, 86) name our fingerprint at a path outside this wallet, such as
another account: they are plain spends, with no finding. SeedSigner accepts
case 42 and refuses the others.

## Where we differ from SeedSigner

Accepted here, refused by SeedSigner, and staying that way:

- **Another seed's fingerprint on an output that pays us** (22–25, 41, 69, 80): the
  crate only checks claims with its own fingerprint, so the output is shown
  as a spend. No funds are hidden. Cases 23–25 combine it with the next two
  items.
- **A key source at `m`** (33, 35): the root key is outside this wallet, and
  the crate can't derive it from the account key to prove the claim false.
- **Extra fields the crate never reads** (39: a Taproot key source on a P2WPKH
  output; 46: a `redeem_script` on a P2WPKH input; 68: a P2WPKH key source on a
  Taproot output; 70: a merkle root on a key-path input, where the crate signs
  with no merkle root, for the key the input commits to; 83: a
  `witness_script` on a P2SH-P2WPKH input).
- **A P2SH-P2WPKH input without its `redeem_script`** (81): the input's
  script already proves the key, so the analysis doesn't need it. Without
  it the coordinator can't finalize the transaction, which loses nothing.
- **A malformed `OP_RETURN`** (45): SeedSigner refuses when it can't parse the
  payload; here the output is a zero-value spend. The crate doesn't read the
  payload: only an amount, which would be burned, raises
  `OpReturnBurn`.

Refused here, accepted by SeedSigner: foreign inputs (coinjoins and other
collaborative spends), inputs from several accounts of the seed, and hardened
input indexes, because the wallet here is one account that owns every input.
Those PSBTs aren't in the corpus, since SeedSigner accepts them.
