---
inclusion: fileMatch
fileMatchPattern: [".kiro/specs/**/requirements.md", ".kiro/specs/**/design.md", ".kiro/specs/**/tasks.md"]
---

## README.md

README.md is the front page of this public repository and the primary reference
for users. It must stay accurate and up to date as features are added or changed.

### Evaluating impact in requirements.md and design.md

When reviewing a requirements or design document, evaluate whether the proposed
change is user-facing. User-facing changes include:

- New features or capabilities
- New or changed CLI options or arguments
- Changes to input or output format
- New limitations or behavioral constraints

If the change is user-facing, a README update is required — whether that means
updating an existing section or adding a new one. The requirement SHALL be
explicitly documented in `requirements.md`.

If the change is not user-facing (e.g. internal refactors, test additions, metric
counter naming), no README update is needed. The tasks file SHALL include a brief
note confirming the README was evaluated and no update is required.

### tasks.md

The tasks file must include a README update task for every user-facing change
identified in requirements.md. If no README update is needed, the tasks file
SHALL include a note explaining why.
