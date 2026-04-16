---
inclusion: fileMatch
fileMatchPattern: ["**/*.rs"]
---

# Code comments must be self-contained

Spec files (requirements, design, tasks) are not stored in the repository.
Code comments that reference them by number or name are meaningless to any
reader who does not have access to the spec, and they become stale noise as
the code evolves.

## What not to write

Do not add any of the following to Rust source files:

- `// Validates: Requirements X.Y` or `/// Validates: Requirements X.Y`
  (including bold `/// **Validates: …**` variants)
- `// Task X.Y — …` section header comments
- `// Feature: <name>, Property N: …` section header comments
- Inline parentheticals such as `(Requirement X.Y)` or `(Requirements X.Y, X.Z)`

## What to write instead

Every comment — whether a `///` doc comment on a test or a `//` section
header — must be fully intelligible from the code alone. Describe *what*
the test or block verifies and *why* that property matters, without citing
an external document.

Good:
```rust
/// Verifies that duplicate domain entries across case variants collapse
/// into a single lowercased entry, so redundant DNS queries are avoided.
#[test]
fn test_dedup_domain_case_insensitive() { … }
```

Bad:
```rust
/// Validates: Requirement 2.2
#[test]
fn test_dedup_domain_case_insensitive() { … }
```
