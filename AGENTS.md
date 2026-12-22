# AGENTS.md — working on keepass-core

Guidance for AI coding agents (Claude Code, Cursor, Aider, Codex, …)
contributing to this crate. Humans are also welcome to read it.

## What this project is

A pure-Rust, lossless round-trip read/write implementation of the
KeePass (KDBX) password-database format. Public library, MIT /
Apache dual-licensed. Consumed downstream by the Keys client
applications.

The canonical design doc is `_design/` (git-ignored, author-only).
Key cross-referenced sections are quoted inline in commits when
relevant — e.g. §4.8.7 on error-collapse discipline.

## Public repo hygiene

**keepass-core is a PUBLIC, open-source repository.** Treat everything
committed here — code, comments, and commit messages — as permanently
public and effectively impossible to retract.

- **No PII** — personal emails, real names, OS usernames or home-directory
  paths, machine names, personal handles or nicknames.
- **No internal references.** Don't point at private design documents by
  name or path; describe the rationale inline instead.

A CI scan (`.github/workflows/secret-scan.yml`) catches secrets and known
markers, but it can't catch free-prose strategy or internal reasoning —
**the agent/author is the backstop for that.** Re-read each diff and commit
message before committing; when in doubt, leave it out.

## How to work

### Ship style

- **Small, bounded PRs.** One concept per PR. Each one CI-green on
  its own. The existing commit history (`git log --oneline main`)
  is the style guide.
- **Every decoder change ships with an encoder test that
  round-trips the same shape, and vice versa.** Asymmetry between
  read and write is how round-trip fidelity bugs get in.
- **Never skip a test because it's slow.** The downstream clients
  are macOS-first, so macOS CI coverage in particular is not
  optional.
- **Don't stack branches.** One PR open, merge, next PR from main.
- **Don't start parallel slices.** Finish and merge before
  branching the next.

### Rigor

- **Correctness over cleverness.** Illegal states unrepresentable
  via the type system rather than checked at runtime.
- **`#![forbid(unsafe_code)]` at the crate root.** No exceptions.
- **Constant-time compare every hash / HMAC / keystream byte.**
  The `subtle` crate is the default. One exception: keepass-merge
  compares and indexes records by content hash (tombstones, history
  merge, ancestor search). Both sides of each comparison come from
  vaults the process has already decrypted, so its timing tells nobody
  anything new, and comparing every pair instead is quadratic.
- **Error-collapse discipline (§4.8.7).** "Wrong key" and "corrupt ciphertext" surface as the *same* error variant wherever the check is keyed (header HMAC, decryption, padding, stream sentinel). Distinguishing them there leaks an oracle to an attacker. An *unkeyed* integrity check (the KDBX4 header SHA-256) may be reported distinctly, because its verdict is the same for every key; doing so tells callers the file is damaged rather than the credential wrong.

  On KDBX3, every failure from the outer decrypt up to and including hashed-block-stream verification collapses into `CryptoError::Decrypt`. KDBX3 has no header HMAC and no keyed MAC over the payload, so nothing proves the ciphertext intact before padding is checked; reporting a later failure (a malformed or mismatched block stream) distinctly would tell an attacker that a doctored ciphertext decrypted to valid padding, which is a CBC padding oracle. That is a limit of the format: it cannot tell a damaged payload from a wrong key without creating one. For the same reason the hashed-block stream must end exactly at its terminator: bytes after it are an error that collapses into `Decrypt`, because silently dropping them would let whether the file opens depend on whether appended ciphertext happens to decrypt to valid padding. Once the per-block SHA-256 (over plaintext an attacker cannot know) has verified, later failures (decompression, XML) may keep their own variants. KDBX4 is unaffected: it authenticates the ciphertext before decrypting it.

  KDBX 3.1 also stores the outer header's SHA-256 inside the encrypted payload, as `<Meta><HeaderHash>`. It is checked as soon as `<Meta>` has been read, before any protected value is decrypted, and a mismatch is `CryptoError::Decrypt`: unlike the KDBX4 header hash, its verdict is reachable only under the right key, so a distinct variant would confirm the key. A missing element is accepted (KDBX 3.0 never has one, and KeePass 2.x accepts a 3.1 file without it); in such files the outer header's inner-stream key and algorithm stay unauthenticated.
- **`#[non_exhaustive]` on every public enum and every public
  struct whose field set might grow.** Adding a field is then a
  minor version, not a breaking change.
- **Newtypes for every semantic quantity** (`EntryId`, `GroupId`,
  `CompositeKey`, `TransformedKey`, `CipherKey`, `HmacBaseKey`,
  `MasterSeed`, …). Never a naked `Uuid` or `[u8; 32]` across a
  public boundary.
- **Per-module `thiserror` enums, wrapped transparently at the
  top level.**

### Idioms

- **`quick-xml` for XML.** `winnow` for binary TLV parsing.
  `RustCrypto` family for every primitive. No hand-rolled crypto.
- **Sealed traits** where external implementers would be a foot-gun
  (e.g. `Cipher`). Lets us evolve the trait without a semver break.
- **Typestate** (`Kdbx<Sealed>` → `<HeaderRead>` → `<Unlocked>`)
  makes "you can't unlock a sealed file" a compile error.
- **`zeroize` / `secrecy` on every key-bearing type.** Manually
  redacted `Debug`. Never `Display`.

### Testing

- **Unit tests next to the code**, inside `#[cfg(test)] mod tests`.
- **Integration tests against real fixtures** in
  `tests/fixtures/` — a corpus of KDBX files emitted by
  KeePassXC / pykeepass / kdbxweb, each with a JSON sidecar.
  Every pipeline PR must round-trip at least the fixtures it
  plausibly touches.
- **Byte-level assertions where they're cheap.** SHA-256 of
  decoded attachment bytes against sidecar hashes is the gold
  standard.
- **`proptest` or `insta` are welcome** when a feature genuinely
  benefits, but don't add either until there's a test that wants
  them.

### Don'ts

- Don't propose adding Miri to CI without a specific bug class in
  mind that the existing test/clippy/cargo-deny stack can't catch.
  We tried it (2026-05): workspace forbids `unsafe_code`, RustCrypto
  deps are already Miri-tested upstream, and the interpreter is so
  slow that every crypto-touching test had to be gated or it'd hit
  the 60-min CI cap. Net signal: zero. Net cost: rolling test
  exclusions every time a new module lands. Killed it.
- Don't re-invent a primitive that already lives in `crypto::` or
  `format::` — wire what's there.
- Don't commit anything from `_design/` or any vault / keyfile /
  password outside `tests/fixtures/`.
- Don't "fallback to a deprecated method" without asking first
  (standing project rule).
- Don't skip hooks or sign-off (`--no-verify`, `--no-gpg-sign`) —
  investigate a hook failure, don't bypass it.

## PR template

Title: `subsystem: what the PR does (imperative)`.

Body: a Summary section (1–3 bullets or short prose) plus a Test
plan checklist. The `git log` is full of examples — match that
shape.

Commits: write a short body that explains the *why*, not the
*what*. Diff tells you what; the body tells you why it's
correct.

## Collaboration rhythm

- Agents: work autonomously via `/loop` where appropriate, schedule
  your own CI wake-ups, one PR then stop. When you hit a real
  design decision that needs human input, stop and ask.
- Humans: review the PR on GitHub; merging is gated by "all CI
  green + one human 👀".
