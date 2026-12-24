---
name: vigil-compact
description: Show the standing compaction contract and audit whether it is actually being applied
clients: claude codex opencode zcode
---

<!-- vigil:only claude -->
Compaction instructions are not pasted by hand. A `PreCompact` hook supplies them
automatically on **both** manual `/compact` and automatic context-window compaction, so there
is nothing to copy.

To compact, just compact. If you add your own text (`/compact also keep X`) it is **merged**
with the standing contract rather than replacing it.

**How the contract reaches the summarizer** — stated so this is auditable rather than folklore.
Claude Code collects the stdout of every succeeded, non-blocked `PreCompact` hook and hands it
to the summarizer as its custom instructions, merged with any text the operator typed. Two
consequences worth knowing: the hook steers the **operator** session's compaction but not a
dispatched specialist's, and a `PreCompact` hook that exited 2 would **block** compaction
outright, which is why the shared hook always exits 0.

After the summary, a `SessionStart` hook matching `compact` runs `post-compact-resume.sh`, whose
output reaches the continuation as context: it verifies the session mode with
`vigil engagement mode`, names the canonical prompt, states which engagement files exist, inlines
`COMPACT.md`, and leaves one goal: re-read the prompt and `agent/rules/resume.md`, run
`vigil assess resume-brief`, and reconcile the summary with the backend before any other action.
The operator does not run `/vigil-resume` afterwards. Confirm `.claude/settings.json` has exactly
one `SessionStart` entry with matcher `compact` invoking that script.

Run the hook now and show the operator exactly what will be injected:

!`bash -c 'if [ -n "${VIGIL_AGENT_ROOT:-}" ]; then s="$VIGIL_AGENT_ROOT/scripts/hooks/pre-compact.sh"; elif [ -f agent/scripts/hooks/pre-compact.sh ]; then s=agent/scripts/hooks/pre-compact.sh; else s=../../scripts/hooks/pre-compact.sh; fi; echo "hook: $s"; echo; echo "{\"trigger\":\"manual\"}" | bash "$s"'`
<!-- vigil:end -->
<!-- vigil:only codex -->
Codex is automatic too, through two complementary controls. The engagement's
`.codex/config.toml` carries a `compact_prompt` rendered from Vigil's standing contract, and a
`SessionStart` hook matching `compact` injects the verified session mode, its canonical prompt and
the recovery goal before the immediate continuation; the model then hydrates from the backend.
Both manual and automatic compaction use this path; the operator does not run `$vigil-resume`
afterwards.

Print the canonical contract and read it in full:

    bash -c 'if [ -n "${VIGIL_AGENT_ROOT:-}" ]; then s="$VIGIL_AGENT_ROOT/scripts/hooks/pre-compact.sh"; elif [ -f agent/scripts/hooks/pre-compact.sh ]; then s=agent/scripts/hooks/pre-compact.sh; else s=../../scripts/hooks/pre-compact.sh; fi; echo "hook: $s"; echo; echo "{\"trigger\":\"manual\"}" | bash "$s"'

Then inspect `.codex/config.toml` and confirm that `compact_prompt` is non-empty,
`model_auto_compact_token_limit` is `510000`, and `hooks.SessionStart` contains exactly one
`^compact$` entry invoking `post-compact-resume.sh`. The generated prompt is a mode-neutral
copy of the standing contract; Codex loads it directly as its history compaction override.
Each specialist role in `.codex/agents/*.toml` carries its own `compact_prompt`, the specialist
contract, so a specialist's summary preserves its dispatch assignment rather than an operator's.
The continuation hook checks the session's `VIGIL_OPERATOR_MODE` against `vigil engagement mode`
and names only that mode's operator prompt.
<!-- vigil:end -->

<!-- vigil:only opencode -->
Run `vigil engagement client-check --client opencode --json` through the context-bound
helper. Inspect the session's Vigil plugin (`assessment-hooks.js` for web and code,
`standard-hooks.js` for blue, remediation and android) and its native capability
observations. Both plugins' awaited compaction hook adds the canonical preservation contract
and current COMPACT.md to the operator's summarizer, and the specialist contract to a specialist
or child session's summarizer; request-time recovery restores the selected
operator for each completed summary. Registration alone does not prove either hook ran in
this build.
Print the canonical contract by running the matched agent root's scripts/hooks/pre-compact.sh
with the explicit engagement and mode binding. Report native manual and automatic
compaction verification separately; do not claim an absolute 510000-token setting.
<!-- vigil:end -->
<!-- vigil:only zcode -->
Run `vigil engagement client-check --client zcode --json` through the context-bound
helper. ZCode has no established PreCompact/custom summarizer interface. Its documented
SessionStart(compact) hook is a recovery opportunity, not proof of native dispatch.
Report whether this exact desktop/engine build has actually delivered a compact event;
startup dispatch alone is insufficient. Native manual or automatic compaction does
not establish Vigil recovery. If recovery is unverified or absent, explain that the
human can invoke /vigil-resume explicitly to restore the selected instructions and
backend state before continuing work. When a context boundary is recognized, apply
agent/rules/resume.md through the original bound helper before dependent work.
Recovery before an unattended mid-turn continuation is not guaranteed, and a later
resume cannot establish that earlier work waited for hydration. Print the
standing contract from the matched agent root's scripts/hooks/pre-compact.sh using
the explicit engagement and mode. Do not claim a custom auto-compaction token threshold.
<!-- vigil:end -->

Report to the operator, in three lines:

1. whether the contract resolved and printed non-empty output — empty output means the
   contract is **not** available;
2. anything in the printed contract that is stale for this engagement;
3. that the source of truth is `agent/scripts/hooks/pre-compact.sh`, and that this engagement
   may add its own rules in a `COMPACT.md` in the engagement directory without editing the
   shared hook. Say whether a `COMPACT.md` is present here and whether its rules appeared in
   the output above.
