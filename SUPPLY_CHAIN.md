# Supply-chain policy

`keepass-core` handles password vault data. A compromised transitive
dependency gets execution in the unlock pipeline alongside the master
key, so the threat model for this crate's dependencies is unusually
strict. This document records the policy we apply.

If you're reporting a vulnerability or asking about scope, see
[SECURITY.md](SECURITY.md). This document is about the *engineering
process* — what tools enforce policy in CI, which dependency bumps
need manual review, and what to do when something fires red.

## What CI enforces

Every pull request runs four supply-chain checks alongside the usual
build / test / lint matrix. All four live in
[`.github/workflows/ci.yml`](.github/workflows/ci.yml):

- **`cargo audit`** — cross-references `Cargo.lock` against the [RustSec advisory database](https://rustsec.org/). It fails only on vulnerability advisories, anywhere in the transitive graph; unmaintained, unsound and yanked crates are reported as warnings but don't fail the job. Those cases are enforced by `cargo deny` (below).

- **`cargo deny`** — config-driven policy enforcement, see
  [`deny.toml`](deny.toml). Specifically:
  - **Licenses**: allowlist of permissive licences only (MIT,
    Apache-2.0, BSD-2/3-Clause, ISC, Zlib, Unicode, MPL-2.0). Any
    GPL/LGPL/AGPL dep would fail CI; we won't carry a copyleft
    transitive that propagates restrictions to downstream consumers.
  - **Sources**: deps must come from the official crates.io
    registry. Blocks `git = "..."` or `path = "..."` overrides
    sneaking in via a malicious PR.
  - **Bans**: `openssl` / `openssl-sys` / `native-tls` are
    explicitly denied — the RustCrypto family (pure Rust, already in
    the tree) covers every primitive we need, and rustls is the
    answer if we ever need TLS. Some RustCrypto crates we use, such as
    `aes` and `chacha20`, have had an outside security audit (in 2020, of
    earlier versions); others,
    such as `salsa20`, say they haven't.
  - **Wildcards** are denied; **duplicate versions** warn.
  - **Advisories**: fails on any vulnerability or yanked crate anywhere in the graph, and on unmaintained or unsound advisories for direct dependencies (cargo-deny's default `workspace` scope); unmaintained or unsound transitive crates surface only as `cargo audit` warnings.

- **`cargo vet`** — every crate version in `Cargo.lock` must carry a
  recorded review (config in [`supply-chain/`](supply-chain/)): one of
  ours in `audits.toml`, one imported from the published audits of
  Mozilla, Google, the Bytecode Alliance, ISRG, Zcash or Embark (pinned
  in `imports.lock`), or an exemption for a crate that was already a
  dependency when vetting began. A new crate, or a new version of one,
  with none of those fails CI. See *Reviewing an update* below.

- **Locked, pinned builds** — every cargo step runs `--locked`, so CI builds exactly what `Cargo.lock` records (except `cargo fuzz`, which has no such flag; see *The fuzz workspace*); every GitHub Action is pinned to a commit SHA (with its version in a comment, which Dependabot updates), and CI-installed tools are pinned to a version and installed `--locked`. A moved tag or a new release can't change what CI runs without a reviewed commit here.

- **`cargo fmt` / `cargo clippy --all-targets -- -D warnings`** —
  baseline hygiene. Not supply-chain per se but bundled into the
  same pre-merge gate.

A CI red is **blocking** — we don't merge PRs that fail any of these.

### The fuzz workspace

`fuzz/` is a separate cargo workspace (cargo-fuzz needs it outside the main one) with its own `fuzz/Cargo.lock`. The same gates cover that lockfile: the `cargo audit`, `cargo deny` and `cargo vet` jobs each run a second step against it (which runs even when the root step fails), and the Dependabot cargo entry scans `/fuzz` alongside `/` with the same schedule, cooldown, groups and holds.

`cargo deny` applies the same `deny.toml` to both lockfiles. The fuzz crate's path dependency on keepass-core is allowed (it is unpublished, so `allow-wildcard-paths`), and `libfuzzer-sys`, which bundles LLVM's NCSA-licensed libFuzzer, has a crate-specific licence exception.

`cargo vet` checks the fuzz lockfile against its own store, [`fuzz/supply-chain/`](fuzz/supply-chain/), with the policy `safe-to-run` for the whole fuzz dependency tree: fuzz binaries are built and run in CI and never shipped. It can't share `supply-chain/`, because a policy entry for the fuzz crate makes the root check fail (the crate isn't in the root graph). The store is a bootstrap baseline only: it imports the same organisations' audits, carries copies of our own audits from `supply-chain/audits.toml`, and its exemptions mirror the root store's (same crates, same versions), plus `libfuzzer-sys` and `jobserver`, the fuzz-only crates no import covers, at their versions when the fuzz lockfile was brought under vetting. The same rule applies: no new exemptions.

`cargo fuzz` has no `--locked` flag, so the nightly fuzz job can't enforce the lockfile itself. The PR-time `cargo deny` and `cargo vet` steps run `--locked` against `fuzz/Cargo.lock`, so a lockfile that no longer matches the manifests fails there first.

A crate in both lockfiles is vetted in both stores. When an update reaches the fuzz lockfile too, certify it there as well, at `safe-to-run`: run `cargo vet certify` from `fuzz/`, where it finds its own store.

## Reviewing an update

`cargo audit` catches *known* vulnerabilities. The attack it can't catch
is a fresh release that is itself malicious, from a compromised
maintainer account or release pipeline; such releases are usually found
and yanked within days, and the malicious code is often in the published
package but not in the project's git history. So every update is
reviewed as follows, unless an imported audit already covers the new
version (then `cargo vet` passes on its own and there is nothing of ours
to record):

1. **Wait.** Don't adopt a release in its first two weeks unless it fixes
   an advisory that affects us.
2. **Review what will compile.** Diff the old and new *published*
   packages (`cargo vet diff <crate> <old> <new>`), not the commit log.
   Look for: new or changed `build.rs` and proc-macros; new `unsafe`,
   `asm!` or FFI; network, process, filesystem or environment access the
   crate didn't have; encoded blobs, binaries or obfuscated code; new
   dependencies; a published package that doesn't match its git tag; a
   change of crates.io owners.
3. **Record it.** `cargo vet certify <crate> <old> <new>` with
   `safe-to-deploy` (shipped code) or `safe-to-run` (build and test
   only). The record lives in `supply-chain/audits.toml`, so the review
   is done once and CI can tell it was done.

Never add an exemption for a new crate or version: exemptions are only
the starting point recorded when vetting began.

## Dependabot triage tiers

Dependabot is configured in
[`.github/dependabot.yml`](.github/dependabot.yml) to scan weekly and
open PRs in three flavours: per-crate, or grouped under one of the
configured umbrella groups (`rustcrypto`, `secret-hygiene`,
`parsers`).

We treat Dependabot PRs in three tiers:

### Security-critical

Crates: anything in the `rustcrypto` group (aes, cbc, ctr, chacha20,
salsa20, hmac, sha2, blake2, argon2, cipher) and the `secret-hygiene`
group (zeroize, secrecy, subtle), plus `getrandom`.

These run *inside* the cryptographic primitive boundary. A subtle
correctness regression in any of them can break confidentiality or
integrity for every vault we open.

**Process — do not auto-merge.** Per release:

1. Read each crate's published release notes, and review the
   published diff as in *Reviewing an update*.
2. Cross-check the new version against the [RustSec advisory
   database](https://rustsec.org/) for any post-release advisories.
3. Walk our consuming code for behavioural reliance (e.g. relying on
   the exact shape of a deprecated API).
4. Fix any API breakage in our code as part of the same PR.
5. Run the full test suite locally; ensure all fixtures still
   round-trip.
6. Only then merge.

### Multi-minor parser bumps

Crates: anything in the `parsers` group (quick-xml, winnow, flate2,
base64).

These parse attacker-controlled input. A parser regression that
produces wrong output or panics on malformed input becomes a
denial-of-service vector (best case) or a data-corruption vector
(worst case).

Treat as security-critical when the bump crosses two or more minor
versions, or when the release notes mention "breaking" / "behaviour
change" / "panics". Single-patch bumps with no behavioural notes can
be treated as routine.

### Routine

Everything else — patch versions of unrelated deps (`thiserror`,
`uuid`, `serde_json`, `chrono`, etc.).

CI-green Dependabot PRs in this tier can be merged once the published
diff has been reviewed and certified, or an imported audit covers it
(*Reviewing an update*). No release-notes reading required.

## When CI fires red

The CI checks above pre-empt most incidents, but real ones do
happen. Response depends on what triggered:

- **`cargo audit` reports a CVE.** Upgrade the affected crate
  immediately — even if the bump is out of band relative to our
  normal Dependabot cadence. If a fixed version doesn't exist yet,
  open a tracking issue and consider whether the threat model rules
  out exploitation in our usage (e.g. the CVE requires control over
  an attacker-supplied filename and we never expose one).
  *Don't* ignore the advisory in `deny.toml` unless there is no
  remediation available; record any ignore with a dated reason and
  a follow-up issue.

- **`cargo audit` reports an unmaintained crate.** Less urgent but
  still a planning trigger. Find a maintained replacement, or
  vendor the relevant code under our own crate, or accept the risk
  with an explicit ignore + tracking issue.

- **License violation.** Fix or replace the dep. We do not widen
  the allowlist for copyleft licences; they propagate to every
  downstream consumer of `keepass-core` and undermine the dual
  MIT-or-Apache redistribution story.

- **`cargo vet` fails.** A crate version in the lockfile has no
  recorded review. Review it as in *Reviewing an update* and certify
  it; if the review finds a problem, don't take the update.

- **Banned crate appears transitively.** Trace the dep graph
  (`cargo tree -i openssl-sys` etc.), identify the parent that
  pulled it in, and either swap the parent, upstream a
  feature-flag fix, or accept the risk with an explicit ignore +
  rationale.

## Future investment

Not currently in place; recorded here so the next contributor knows
where the policy ends:

- **Reproducible builds** — out of scope for the library itself;
  belongs in the downstream binary build. Out of scope here for
  multi-quarter reasons.

## Related documents

- [SECURITY.md](SECURITY.md) — vulnerability reporting, threat
  model, in-scope / out-of-scope categories.
- [CONTRIBUTING.md](CONTRIBUTING.md) — code style, commit
  conventions, PR mechanics.
- [`deny.toml`](deny.toml) — the cargo-deny configuration this
  policy is enforced by.
- [`.github/dependabot.yml`](.github/dependabot.yml) — the
  Dependabot config defining groups + cadence.
