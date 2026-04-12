---
inclusion: fileMatch
fileMatchPattern: ["**/*.rs", "Cargo.toml", ".kiro/specs/**/design.md", ".kiro/specs/**/tasks.md"]
---

# Rust: Gate test-only code with `#[cfg(test)]`

When writing Rust code, always annotate functions, structs, imports, and other items that are only used in tests with `#[cfg(test)]`. This prevents dead-code warnings in release/dev builds and keeps the production binary lean.

Common cases:
- Helper functions used exclusively by `#[cfg(test)] mod tests`
- Round-trip serialization functions created solely for property testing
- Builder or factory functions that only tests call

Do NOT gate items that are part of the public API or used by non-test production code.
