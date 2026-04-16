---
inclusion: fileMatch
fileMatchPattern: ["**/*.rs", "README.md", "CLAUDE.md", "**/*.md", "build-doh-blocklist.sh"]
---

# Writing and commit conventions

## Em dashes

Do not use em dashes (—) in any content committed to the repository: README,
CLAUDE.md, code comments, shell scripts, or any other tracked file. Use
commas, colons, parentheses, or restructure the sentence instead.

Em dashes are acceptable inside `.kiro/specs/` files (requirements.md,
design.md, tasks.md) because those files are never committed to the repository.

## Commit message style

Commit messages follow this format:

```
Short imperative subject line (no period)

Body paragraphs in prose explaining what changed and why. Use complete
sentences. No bullet points. No Co-Authored-By trailer of any kind.
```

Rules:
- Subject line is imperative mood ("Add", "Fix", "Remove", not "Added" or "Fixes")
- Body must explain *why* the change is desirable or necessary, not just *what* changed. A reader can see what changed in the diff; the commit message should tell them what they cannot see.
- Do not list modified files in the body. The commit log already shows which files changed.
- Never include a `Co-Authored-By:` trailer line
- No period at the end of the subject line
