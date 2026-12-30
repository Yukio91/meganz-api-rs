# Working the board

Read when claiming or closing a board task, creating a worktree, writing
commits, running the gate, reviewing or landing a branch. `AGENTS.md` is
authoritative if this reference and the rules disagree.

## Roles and handoff

- Supervisor (`supervisor` agent): slices milestones into `docs/TASKS.md`,
  writes self-contained briefs, owns protected files and decisions, creates
  worktrees and scope files, dispatches developers, obtains reviews, lands
  with human approval by default.
- Developer (`developer` agent): implements exactly one claimed task in its
  worktree, writes tests, runs the gate, reports evidence. Never merges or
  pushes.
- Reviewer (`reviewer` agent): read-only review of one branch against scope,
  acceptance criteria, decisions and canon; verdict `APPROVE`,
  `CHANGES_REQUESTED`, or `HUMAN_REVIEW_REQUIRED`; max 2 rounds per task.

## Context economy and delegation

- Do not read large files end to end. Start with `Select-String`, ripgrep or
  `git grep`, then read only the matching line ranges or small excerpts needed
  for the current step. Grep tests, protocol DTOs and docs for symbols and
  fixture constants instead of loading whole modules.
- Split work into subtasks and use subagents for context-heavy or independent
  parts: `explore` agents for read-only inventories and wire/fixture recipes,
  and the local model worker for self-contained code drafts under the rules
  below. Give each child a narrow question, relevant paths and a word limit;
  ask for file:line references and concise recipes instead of raw file dumps.
- Keep only summaries and decisions in the main session; the main model owns
  integration, edits, tests, gate and commits. Prefer several small dispatches
  (or parallel read-only explorers) over one broad task that floods the main
  context and triggers repeated compaction.

## Local model workers

- Use the local Rust coder model (`ollama/rust-coder:latest`) for delegated
  Rust code writing. Cloud or default subagents need explicit operator
  approval; never switch to a cloud/default model on your own.
- A local worker is code-only: it returns code, a patch or a unified diff as
  text. Do not ask it to call tools, edit files, run commands, build, test,
  gate or commit, and do not probe or wait for native tool calls. Text or
  tool-call JSON as plain text is normal output, not missing tool support and
  not a reason to switch to a cloud model.
- The main model owns every tool action: supplies relevant source excerpts,
  applies the code in the task worktree (mechanical integration, not feature
  authoring), requests or makes corrections, runs builds, tests, gate and
  verification, updates board, version and CHANGELOG, commits on the task
  branch and reports.
- After every return inspect `git status --short` and `git log --oneline -3`
  in the worktree. A textual reply is not delivered work until the main model
  applies and verifies it.
- If the draft is unusable (no code or only a plan, wrong files, incomplete,
  cannot apply, or applied code fails the gate), resume the same local
  session or re-dispatch the same local model with a compact correction:
  exact files, failure excerpt and next step; no whole transcript.
- Fall back only for a recorded cause: model/service unavailable, harness
  cannot dispatch or rejects it, or five failed code attempts on the same
  task. Cloud/default fallback still needs explicit operator approval; record
  the cause in the task report.
- Keep at most one local-model subagent in flight, with one small scoped task
  per dispatch and compact context (relevant excerpts, not the whole repo).
- Cloud/default developers keep the full tool-using workflow unchanged:
  own worktree, edits, checks, gate, commits on the task branch and report.

## Starting a task

1. Task row in `docs/TASKS.md` has state `planned`, its dependencies
   (`Blocker` column) are all `done`, the detail section exists, and the
   operator has confirmed the milestone (M1+ wait for explicit go-ahead
   after bootstrap).
2. Supervisor creates the worktree and writes `agent-scope.txt` into its git
   dir (one path/glob per line, `#` comments; include every file the task may
   touch, including protected files the task explicitly owns):
   `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\new-worktree.ps1 -Name <slug> -Base develop`
   Worktree sits next to the repository as `meganz-api-rs-<slug>`, branch
   `feat/<slug>`.
3. Developer claims on the board:
   - row state `planned` -> `in-progress`, branch column updated;
   - detail `Status:` line -> `in-progress (branch: feat/<slug>)`;
   - commit `docs(tasks): claim T-101 on the board`. This commit may be
     combined with the first work commit only if the task explicitly says
     the claim is pre-done; default is a separate claim commit.

## Detail section format

```markdown
### T-101 - Title

- **Status:** planned (branch: -).
- **Milestone:** M1.
- **Blocker:** -.
- **Scope:** `paths` and what is out of scope.
- **Acceptance:**
  - testable criterion one;
  - testable criterion two.
- **Notes:** contract pointers, risks, version task.
```

The supervisor fills all rows/sections before the task can be claimed. If
the detail is missing, ambiguous or blocked, the developer stops and reports
instead of inventing scope.

## Commits and bookkeeping

- English conventional commits (`feat:`, `fix:`, `refactor:`, `test:`,
  `docs:`, `chore:`), imperative subject <= 72 chars, 2-4 line body with why
  and risk. Keep every committed state building. Commits use the
  repository-local identity
  `Yukio91 <20688341+Yukio91@users.noreply.github.com>` (D-011); never
  override it per command or edit the global git config.
- App-changing tasks (new/changed shipped library behavior) bump the patch
  version assigned by the supervisor in `Cargo.toml` (`0.1.N` ->
  `0.1.N+1`) and add the matching top section to `CHANGELOG.md`. Docs-only
  and tests-only tasks do neither. The supervisor names the target version in
  the brief.
- Protected files (`AGENTS.md` lists them) are edited only when the task
  scope explicitly owns them; the scope file must name them or the gate
  fails. Protected files not in the brief are a stop-and-report condition.
- Never commit secrets, real user data, machine-local paths or non-English
  repository text.

## Closing a task

1. Ensure acceptance criteria are met, tests added, version/changelog updated
   when required, and gate prints `GATE PASSED` in the worktree:
   `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\gate.ps1 -BaseBranch develop`
2. Update own row to `review` (or `done` only at close after landing
   approval is recorded; follow supervisor instruction in the brief), update
   the detail `Status:` line, and move the detail section verbatim to
   `docs/TASKS-ARCHIVE.md` in canonical task-id order when closing. Add
   `done. Canon: <one-line evidence>` to the archived status bullet. Board
   row stays with state `done` and no detail section in `docs/TASKS.md`.
3. Commit close: `docs(tasks): close T-101 on the board`.
4. Report: task id, branch, commits (sha + subject), changed files, test
   tally, gate tail, decisions/open hazards.

## Review and landing

- Reviewer inspects `git diff develop...<branch>` plus commit series and
  board bookkeeping. Verdicts and findings ordered `BLOCKER`, `MAJOR`,
  `MINOR` with `file:line`, violated rule/criterion and smallest fix.
- Developer fixes only listed findings, reruns gate; second round max. Then
  escalate with exact blocker.
- Supervisor rebases branch on fresh `develop` (fetch first when a remote
  exists), re-runs the gate, merges with `--no-ff` after human approval (or
  explicit multi-agent mode), removes worktree and deletes branch. Verify the
  integrated branch with
  `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\gate.ps1 -BaseBranch main -AllowProtected`
  when the supervisor needs a full integrated check; `-AllowProtected` is
  never used by developers.

## Bootstrap exception

M0 tasks T-001 and T-002 were delivered as the initial bootstrap on `main`
and are recorded as done in `docs/TASKS.md` with archived details. After
`develop` exists, no direct commits to `main` or `develop` occur; `main`
moves only by release merges approved by the owner.
