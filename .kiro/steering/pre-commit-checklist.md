---
inclusion: auto
name: pre-commit-checklist
description: Steps to verify before every commit: update deps, audit for vulnerabilities, format, lint, test, update README for user-facing changes, and check steering compliance
---

# Pre-commit checklist

Before committing any change, every item below must be complete.

## 1. Dependencies up to date

Run `cargo update` and include any resulting `Cargo.lock` changes in the
commit. All dependencies must be at their latest compatible version unless
the user explicitly asks to skip this step or to pin a specific version.

## 2. Code is formatted

Run `cargo fmt` and include any resulting changes in the commit. The
codebase must be formatted before committing.

## 3. No clippy warnings

Run `cargo clippy` and `cargo clippy --tests` and confirm both produce no
warnings. Fix all warnings before committing.

## 4. All tests pass

Run `cargo test` and confirm every test passes before committing.

## 5. No security advisories

Run `cargo audit` and confirm it reports no findings. If advisories are
found, either update the affected dependency to a non-vulnerable version or
get explicit user approval to proceed despite the finding before committing.

## 6. README is up to date

If the change is user-facing (new feature, changed CLI options, changed input/output
format, new limitation), confirm README.md has been updated to reflect it. See
`keep-readme-updated.md` for the full criteria. If the change is not user-facing,
no update is needed but the decision should be conscious, not overlooked.

## 7. Steering file compliance

Review every steering file in `.kiro/steering/` that is relevant to the
changed files. The commit must not introduce any violation of those rules
(formatting, naming, error handling, test gating, writing conventions, etc.).
