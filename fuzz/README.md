# Fuzzing

psbt-guard must never panic on any PSBT: hostile input becomes findings. The test corpora check that for the inputs someone thought of; these targets check it for the ones nobody did.

| Target | What it runs | What it checks besides not panicking |
|---|---|---|
| `psbt` | `analyze` against the regtest and SeedSigner wallets, under `Policy::strict()` and a lenient policy; then `approve` and `sign` with the regtest key | A summary adds up (inputs = outputs + fee), and its fee is verified only when every input amount is. `sign` changes nothing but signatures, and removes none. |
| `wallet` | `Wallet::new` on arbitrary descriptors and networks | |

## Running

`cargo-fuzz` needs nightly:

```sh
cargo install cargo-fuzz
rustup toolchain install nightly-2026-10-15
fuzz/seed.sh
cd fuzz
cargo +nightly-2026-10-15 fuzz run psbt
```

`seed.sh` builds the seed corpora in `fuzz/corpus/` from the PSBTs and descriptors under `crates/psbt-guard/tests/`, so the fuzzer starts from real PSBTs and reaches the ownership, change and fee checks instead of spending its time on malformed bytes. Neither the corpora nor what the fuzzer adds to them are committed.

## In CI

CI runs each target for 60 seconds on every pull request. A scheduled run goes for 30 minutes a day and keeps the corpus it grows in the Actions cache. When a target crashes, the input that crashed it is uploaded as an artifact: reproduce it with `cargo +nightly-2026-10-15 fuzz run <target> <file>`.

A crash is fixed with a regression test under `crates/psbt-guard/tests/`, which keeps the input that triggered it.
