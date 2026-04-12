---
inclusion: fileMatch
fileMatchPattern: ["**/*.rs", "Cargo.toml", ".kiro/specs/**/design.md", ".kiro/specs/**/tasks.md"]
---

# Rust: Imports, Ordering, Naming, and Structure

## Imports

Split `use` statements into three groups separated by blank lines: (1) `std`/`core`/`alloc`, (2) third-party crates, (3) `self`/`super`/`crate`. Merge items from the same path with nested syntax (`use std::net::{Ipv4Addr, Ipv6Addr}`). Never use `*` glob imports in production code; the only exception is `use super::*` inside `#[cfg(test)]` modules. When importing from a child module declared in the same file, use the `self::` prefix to avoid future name-clashes with same-named dependencies. If an enum name is too long in a small scope, rename it locally at the top of the function with `use SomeEnum as Se` (acronym form) rather than importing variants with `*`.

## Ordering

Within an `impl` block: public methods before private, helpers below the functions that call them. Impl blocks for a type: inherent `impl` first, then unsafe trait impls, then safe std trait impls, then crate-local, then third-party. Place each `impl` block immediately below the type it implements in the same file. Within function bodies, order declarations as: `const`, `static`, `let`, `let mut`. Struct fields: `pub` first, then `pub(crate)`, then private.

## Derives

Single `#[derive(...)]` attribute per item. Order: `Copy` first (if present), then std traits lexicographically, then third-party traits lexicographically. Example: `#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq, ThirdPartyTrait)]`.

## Naming

Pattern-matched variables must be named either the same as the source field/variable or as its first letter. When destructuring structs and struct-like enum variants, use the original field names. Generic type parameters: single-letter names only. Lifetime parameters: derived from the reference they represent, not the type they are passed to; a single letter, short word, or well-understood acronym — avoid `'a` as a default. Variable names must not redundantly include type information (`needle` not `needleStr`). Builders: accessed via `MyType::builder()` returning `MyTypeBuilder` with a fallible `.build()` method; `MyTypeBuilder` must not have a public constructor.

## Module Structure

`mod.rs` files must contain only module declarations and re-exports, in this order: `pub mod`, `pub(crate) mod`, `mod`, `pub use`, `pub(crate) use`. `#[cfg(...)]`-gated items go at the end of the file. Prefer the `foo/mod.rs` directory structure over `foo.rs + foo/`. In binary crates, the `Error` type lives in `error.rs`.
