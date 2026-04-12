---
inclusion: fileMatch
fileMatchPattern: ["**/*.rs", "Cargo.toml", ".kiro/specs/**/design.md", ".kiro/specs/**/tasks.md"]
---

# Rust: Errors, Docs, and Function Discipline

## Error messages

Error messages must be concise and consistent. Start with a verb, typically prefixed with "cannot" (`cannot open the file`). First letter must be lowercase so the message can be wrapped by callers without producing a mid-sentence capital. Use uppercase only for acronyms and proper names (TCP, NixOS). Think about the reader's background and tailor accordingly.

## Error types

Use concrete enumerated error types — never `Box<dyn Error>` or `anyhow::Error` in non-prototype code; never in library crates. When a variant holds an unrecoverable reason string, name the field `reason`. When a variant wraps another error, name the inner field `source`. Implement both `Display` and `std::error::Error` for every custom error type.

## Error conversion

Convert foreign crate errors into the crate-local error type at the earliest opportunity — do not propagate them through long call chains.

## Panics and `.unwrap()`

Panics are for unrecoverable states caused by programmer mistakes, never by user input. Panic messages for internal faults must start with `internal error:`. Use `.unwrap()` only in tiny scopes where an error can only come from a programmer mistake (e.g. `Regex::new("…").unwrap()`). Otherwise, use the type system or `?`. If `.expect()` is unavoidable, its message must follow the same convention as panic messages.  If `.unwrap()` is guarded by `.is_some()`/`.is_ok()`, refactor to `if let Some(x) = x` / `if let Ok(x) = x` instead.

## Doc comments

Module files must open with `//!` (module-level doc comment), not `//`. Every public function and public type must have a `///` doc comment. The first sentence must be at most two wrapped lines and must explain *when* to use the item, not just what it does. When referring to parameters, use the definite article "the" (not "a"/"an") and refer to parameters by name.

## Function discipline

Any expression returning `()` or `!` must end with a semicolon. If a `Result<()>`-returning function's last call also returns `Result<()>`, use `?` + explicit `Ok(())` rather than returning the call directly. Empty `match` arms that return `()` use `=> {}` not `=> ()`. When a generic lifetime parameter can be elided, replace it with `'_`. When a generic type parameter is used only once and isn't complex, use `impl Trait`. For unused parameters in default trait implementations, add `let _ = param;` lines — do not prefix with `_` or use `#[allow(unused_variables)]`.

## Generic type parameter constraints

Only introduce strictly-necessary constraints on `impl` blocks. If angle-bracket constraint declarations exceed 30 characters, move all constraints into a `where` clause. Always communicate the presence of lifetimes — prefer `MyRef<'_>` over `MyRef`.

## Builder discipline

Builder methods must take `self` ownership rather than `&mut self` to encourage simple data flow. The builder type `MyTypeBuilder` must not have a public constructor — access is via `MyType::builder()` only. The `.build()` method must be fallible (`Result`).
