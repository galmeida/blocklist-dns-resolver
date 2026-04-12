---
inclusion: fileMatch
fileMatchPattern: ["**/*.rs", "Cargo.toml", ".kiro/specs/**/design.md", ".kiro/specs/**/tasks.md"]
---

# Rust: Code Discipline

## Preconditions

All new code must pass `cargo fmt`, `cargo clippy`, and `cargo clippy --tests` before merging. When the crate uses features, verify clippy covers all paths with `--all-features`.

## `Self` in impl blocks

Use `Self` for return types, parameter types, and variant construction inside `impl` blocks (`Self::Variant`, `-> Self`). Exception: do not use `Self::AssociatedType` to *construct* values — use the concrete type so the reader knows which fields and methods are available.

## Format arg inlining

Always inline single-variable format arguments: `format!("{x}")` not `format!("{}", x)`. Applies to `println!`, `eprintln!`, `write!`, `panic!`, etc. Preserve all format specifiers when inlining.

## Struct and tuple population

Populate struct fields in the same order as the type definition. Extract computed values into `let` bindings before the struct literal (ordered to match field order) and use the shorthand `field` form. Each field line must be independent — no shared mutable state between lines. For tuples, if the formatter would break them across lines, extract computations into `let` bindings first. Never call methods directly on a closing `}` or `)`  of a multi-line expression; use a `let` binding instead.

## Vec construction and collection

Use `Vec::new()` for empty vecs (not `vec![]`). Use `Vec::with_capacity(n)` when the size can be reasonably estimated. Prefer `.collect()` over `FromIterator::from_iter()`.

## Scoped mutability and shadowing

When a `let mut` is only mutated during construction and then used immutably, scope it inside a block: `let x = { let mut x = …; x };`. Same-scope same-type shadowing is unrestricted. Same-scope different-type shadowing: at most once per variable. Never shadow type names.

## `let` declarations

No unassigned `let` declarations. Return the value from the block or expression that computes it. Do not use `&expr` as a `let` value (except for indexing/slicing); store the value and take a reference where needed.

## Type annotations

Provide only the minimum annotations the compiler requires. Prefer `let foo: Vec<_>` over turbofish. Prefer annotations on `let`/`static`/`const` over turbofish (`::<>`) or fully-qualified syntax. If angle-bracket constraint declarations exceed 30 characters, move all constraints into a `where` clause.

## Drop and early scope end

Use scoped blocks `{ … }` to end a value's lifetime early rather than explicit `drop()`. In call chains, use `|_| ()` to discard a value. To convert `Result<T>` to `Result<()>` at the end of a function, use `?` + `Ok(())` rather than `.map(drop)`.

## Cosmetic spacing

Use blank lines semantically, not aesthetically. A declaration immediately followed by its only use or validity check must not be separated by a blank line. Logically distinct sections are separated by exactly one blank line. Don't interleave unrelated code. Non-capturing closures defined far from their use should be refactored into named `fn` functions.

## Pattern matching

When accessing multiple fields of an internal struct, use exhaustive destructuring (with `_` for unused fields) to force compiler errors on new fields. Do not pattern-match references to `Copy` types (`|&x| x` → `|x| *x`). Avoid numeric tuple indexing (`.0`, `.1`) outside newtype `impl` blocks — use named destructuring instead. Never pattern-match in `fn` parameter position; destructure on the first line of the function body.
