# Contributing to psbt-guard

Hello, and thanks for stopping by! psbt-guard checks what a PSBT really does before a signer signs it, and there is room to help whether you write Rust or not. This guide gets you from "I'd like to help" to a merged pull request.

The project is in early design: nothing is usable yet, and the first usable release will be `0.1.0`. That makes this a good moment to shape it. Questions and half-finished ideas are welcome, and if you get stuck on a change, open the pull request early and ask.

- [You don't need to write code](#you-dont-need-to-write-code)
- [Finding something to work on](#finding-something-to-work-on)
- [Getting started](#getting-started)
- [How psbt-guard works](#how-psbt-guard-works)
- [How we triage](#how-we-triage)
- [Making a change](#making-a-change)
- [Opening a pull request](#opening-a-pull-request)
- [AI-assisted contributions](#ai-assisted-contributions)
- [License](#license)

## You don't need to write code

Some of the most valuable contributions are not code:

- **PSBTs.** A PSBT from a real coordinator (Sparrow, Electrum, Nunchuk, Bitcoin Core...) on signet or regtest, or one crafted to attack a signer. Each one becomes a test. Never share a PSBT that spends real funds or exposes your wallet.
- **Signer needs.** Building or auditing a signer? Tell us what you would need from a library like this in the [roadmap](https://github.com/eoSalinas/psbt-guard/issues/6).
- **Design review.** [docs/design.md](docs/design.md) records each decision and why. Disagree with one? Open an issue.

## Finding something to work on

The [roadmap](https://github.com/eoSalinas/psbt-guard/issues/6) lists what comes next. Before starting on something big, comment on an issue (or open one) so we can agree on the approach first. It saves you from writing code twice.

## Getting started

You need a Rust toolchain, 1.88 or newer ([rustup](https://rustup.rs/)), and the bare-metal target CI builds for:

```sh
git clone https://github.com/eoSalinas/psbt-guard
cd psbt-guard
rustup target add thumbv7em-none-eabihf
cargo test --workspace
cargo build -p psbt-guard --target thumbv7em-none-eabihf
```

## How psbt-guard works

The full reasoning is in [docs/design.md](docs/design.md); this is the map.

A signer registers its wallet once with a descriptor, then hands each PSBT to the crate as bytes. The crate parses it, checks everything, and returns an `Analysis`: a summary of what the transaction does plus every problem found. It never stops at the first problem.

Problems come in two kinds:

- **`Violation`**: always refused. No context makes accepting it reasonable (the transaction would create money, the change output is fake).
- **`Concern`**: its severity (`Refuse`, `Warn`, `Info`) comes from the signer's `Policy`, because reasonable signers decide differently (a high fee, an input amount that can't be proven).

Checks run as a typed pipeline, `Psbt -> VerifiedInputs -> VerifiedOutputs -> Analysis`, each step built only by the previous one, so no code can use a claim from the PSBT before it was verified. Signing will take only an `ApprovedPsbt`, which has no public constructor: skipping the analysis does not compile.

### Guarantees

Every change must keep these true:

- **Never panic on any PSBT.** Hostile input becomes findings.
- **Findings are data, never strings.** The signer's UI translates them.
- **Pure.** Bytes and data in, decision and data out: no I/O, randomness or clock.
- **`no_std`.** `#![no_std]`, with `default-features = false` on every dependency. CI builds for `thumbv7em-none-eabihf`.
- **Safe arithmetic.** Amounts use `Amount` or checked arithmetic, and no allocation is sized from input.
- **In scope.** If it doesn't protect a PSBT, it doesn't belong here. Wallet creation, transport (QR/UR/SD), UI, storage and message signing are out.

## How we triage

Issues and pull requests are handled in this order:

1. **The crate accepts something it should refuse.** This is a security problem: report it privately as described in [SECURITY.md](SECURITY.md), never in a public issue.
2. **A panic on some PSBT.** Any input that crashes the crate lets an attacker take a signer down.
3. **A valid PSBT is refused.** A false alarm teaches users to ignore warnings.
4. **Something is not supported yet**, such as a script type or a coordinator's quirk.

## Making a change

Run what CI runs before pushing:

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build -p psbt-guard --target thumbv7em-none-eabihf
```

CI also runs every fuzz target for a minute; to run them yourself, see [`fuzz/README.md`](fuzz/README.md).

A few conventions:

- Code, comments, docs and messages are in English.
- One change per pull request. Found an unrelated bug along the way? It gets its own PR.
- Add tests for new behavior, and assert the exact finding, not just "it failed".
- Public library items need doc comments.
- **Adding a dependency?** Explain why in the PR, disable its default features, and check that nothing turns `std` back on with `cargo tree -e features -i <crate>`.
- **Bringing code or tests from another project?** Only from projects whose license is compatible with MIT and Apache-2.0, and say where they came from in the file.

## Opening a pull request

PRs are squash merged, so the **PR title becomes the commit on `main`** and must follow [Conventional Commits](https://www.conventionalcommits.org/):

```text
feat: refuse fake change outputs
fix: count witness bytes in the fee rate
docs: explain the check order
```

Common types are `feat`, `fix`, `docs`, `refactor`, `test`, `build`, `ci` and `chore`, with a lowercase description. Commits inside the branch can be anything; only the title counts.

In the description, say what the PR does and, if the diff doesn't make it obvious, why. The template explains the format. CI checks formatting, lints, tests, the `no_std` build, the minimum Rust version and the title; all of them must pass before merging.

Don't worry about getting everything right the first time. Review is a conversation, and small follow-up commits on the same branch are fine.

## AI-assisted contributions

You may use AI tools. You answer for every line you submit, and you must understand what it does.

## License

psbt-guard is dual licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE). Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion in psbt-guard, as defined in the Apache-2.0 license, is dual licensed the same way, without any additional terms or conditions.
