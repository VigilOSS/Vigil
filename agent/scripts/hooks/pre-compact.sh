#!/bin/bash
# pre-compact.sh — Claude Code PreCompact hook
#
# Emits the STANDING COMPACTION CONTRACT on stdout so every compaction — manual
# `/compact` and automatic context-window compaction alike — is steered rather
# than left to the client's generic summarizer.
#
# Why a hook and not a pasted prompt: an auto-compaction fires without warning,
# mid-turn, at exactly the moment the operator is not watching. A contract that
# has to be pasted is a contract that is absent when it matters. Registered with
# NO matcher in .claude/settings.json, the hook covers both triggers; the hook
# JSON on stdin carries `trigger: "manual" | "auto"`, which this script reports
# back in the header so the operator can tell from the transcript which one ran.
#
# MECHANISM (verified against the Claude Code 2.1.261 binary, not inferred from
# docs). PreCompact does NOT use the generic "stdout goes to the debug log" path.
# It has a dedicated one: the hook runner collects the trimmed stdout of every
# succeeded, non-blocked PreCompact hook and returns it as `newCustomInstructions`,
# which every compaction call site (manual /compact, auto/reactive, precomputed,
# and the fork/up-to variants) passes to the summarizer as its customInstructions.
# On a manual /compact the operator's own `/compact also keep X` text is MERGED
# with this stdout rather than replacing it. So printing the contract here really
# does steer the summary.
#
# One documented limitation: inside a SUBAGENT context the runner drops
# `newCustomInstructions` and keeps only the blocking decision, so on Claude this
# hook steers the OPERATOR session's compaction only.
#
# SPECIALISTS. A payload whose `agent_type` names a role other than `operator`
# gets the specialist contract instead: the summary replaces a dispatched lane's
# context, preserves its assignment, and points recovery at the dispatch packet,
# never at an operator core or the engagement's operator additions. The OpenCode
# adapters pass the native agent of a child or specialist session here; the
# Codex renderer stores this output as each specialist role's `compact_prompt`
# (role files are config layers, and Codex sends no `agent_type` on
# SessionStart, so the summary itself carries the specialist's recovery line).
#
# NEVER exit 2 from this script. Exit 2 (or a `decision: "block"` JSON body) is
# how a PreCompact hook BLOCKS compaction outright; a context-window compaction
# that cannot run leaves the session wedged. Emitting nothing is a bad outcome;
# preventing the compaction is a worse one.
#
# An engagement may ADD rules without editing this shared hook by dropping a
# `COMPACT.md` in its engagement directory. It is appended, clearly delimited,
# AFTER the standing contract — additive only; it cannot rescind a standing rule.
# Absent file = no-op.
#
# Codex cannot consume this stdout from PreCompact. Its engagement installer
# renders the standing output into Codex's stable `compact_prompt`, excluding
# mutable COMPACT.md content; the post-compaction hook injects the current local
# additions instead. That rendering (`include_engagement_additions: false`) is
# stored in engagement config and serves every later session, so it cannot name
# a mode: it says the mode was selected at launch and leaves the mode-specific
# hydration to the post-compaction hook. This script remains the source for both
# clients' contract.
#
# Commands are printed with ${VIGIL_CLI:-vigil}: native adapters export the
# absolute bound helper there because their sessions do not inherit a PATH.
#
# Fail-safe: this script never blocks a compaction. Every failure path exits 0
# with (at worst) a note on stderr. Compaction proceeding unsteered is bad;
# compaction failing to happen at all is worse.

# No `set -e`: jq being absent or the payload being empty is expected, not fatal.

INPUT=$(cat 2>/dev/null || true)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
. "$SCRIPT_DIR/../lib/engagement.sh" 2>/dev/null || true

TRIGGER=$(printf '%s' "$INPUT" | jq -r '.trigger // empty' 2>/dev/null || true)
[ -z "$TRIGGER" ] && TRIGGER="unknown"

# A dispatched specialist compacts its own lane; operator cores are not its to load.
AGENT_TYPE=$(printf '%s' "$INPUT" | jq -r '.agent_type // empty' 2>/dev/null || true)
if [ -n "$AGENT_TYPE" ] && [ "$AGENT_TYPE" != "operator" ]; then
  printf '# Vigil compaction contract (trigger: %s; specialist `%s`)\n\n' "$TRIGGER" "$AGENT_TYPE"
  cat <<'CONTRACT'
This summary replaces the working context of a dispatched Vigil specialist, not
the operator. Its dispatch packet is the lane's contract: never load an operator
core or the engagement's operator router, and never adopt an operator workflow.

## Write the summary under these headings

Use every heading, in this order; write `none` under one that is genuinely empty.

    ## Assignment            (dispatch packet path, agent id, role, surface owned, what it must prove)
    ## Scope and constraints (in/out-of-scope hosts, forbidden techniques, Runtime Identity)
    ## Claims — verified     (claim + where the evidence lives)
    ## Claims — unverified
    ## Work done and left    (what was tested, what remains of the assignment)
    ## Auth state

## Carry forward verbatim

- The dispatch packet path and agent id: recovery starts from them.
- Scope, ROE and every constraint the packet imposed.
- The verified/unverified status of every claim, per claim. "I saw X" without the
  evidence location is unverified.
- Credentials, identities and auth state as they are. Vigil does not mask operator
  data (ADR 0019); an abbreviated token is a destroyed one.

## Safe to drop

Raw tool output whose conclusion is restated, abandoned hypotheses that were ruled
out, and file contents that can be re-read.

End the summary with this line, verbatim:

    After compaction: re-read your dispatch packet and the files it lists before any other action; you are its specialist, not the operator, so an operator recovery block or operator core is not yours to follow.
CONTRACT
  exit 0
fi

INCLUDE_ENGAGEMENT_ADDITIONS=$(
  printf '%s' "$INPUT" |
    jq -r 'if .include_engagement_additions == false then "false" else "true" end' \
      2>/dev/null || true
)
[ -z "$INCLUDE_ENGAGEMENT_ADDITIONS" ] && INCLUDE_ENGAGEMENT_ADDITIONS="true"

HOOK_CWD=$(printf '%s' "$INPUT" | jq -r '.cwd // empty' 2>/dev/null || true)
[ -z "$HOOK_CWD" ] && HOOK_CWD="$(pwd)"

ENG_DIR=""
if command -v resolve_engagement_dir >/dev/null 2>&1; then
  ENG_DIR=$(resolve_engagement_dir "$HOOK_CWD" 2>/dev/null || true)
fi

ENGAGEMENT_TYPE=""
if [ -n "$ENG_DIR" ] && [ -f "$ENG_DIR/scope.json" ]; then
  ENGAGEMENT_TYPE=$(jq -r '.engagement_type // empty' "$ENG_DIR/scope.json" 2>/dev/null || true)
fi

# An offensive engagement can carry both web and code capabilities.  That is an
# engagement property, not a request to blend two operator cores into one
# client session.  `vigil engagement start --mode` selects the seat and exports
# this value; a compacted session must preserve that seat verbatim.
OPERATOR_MODE="${VIGIL_OPERATOR_MODE:-}"
case "$OPERATOR_MODE" in
  web|code|blue|remediation|android) ;;
  "")
    case "$ENGAGEMENT_TYPE" in
      web|code|blue|remediation|android) OPERATOR_MODE="$ENGAGEMENT_TYPE" ;;
    esac
    ;;
  *)
    OPERATOR_MODE=""
    ;;
esac
if [ "$INCLUDE_ENGAGEMENT_ADDITIONS" = "false" ]; then
  # Codex stores this text in engagement config, which survives across sessions.
  # A later session can select a different mode without regenerating config.
  OPERATOR_MODE="launch"
fi

# A word as the model should type it: bare when it is shell-safe, single-quoted otherwise.
shell_word() {
  if [[ "$1" =~ ^[A-Za-z0-9_./:=@%+,-]+$ ]]; then
    printf '%s' "$1"
  else
    local quote="'\\''"
    printf "'%s'" "${1//\'/$quote}"
  fi
}
CLI_WORD=$(shell_word "${VIGIL_CLI:-vigil}")

emit_mode_intro() {
  case "$OPERATOR_MODE" in
    web)
      printf '%s\n' \
        'This summary replaces the working context of the session-selected `web` operator mode.' \
        'Preserve its web phase and the state of every phase-exit pass.'
      ;;
    code)
      printf '%s\n' \
        'This summary replaces the working context of the session-selected `code` operator mode.' \
        'Preserve the code phase, admitted-file queue, review batches, and readiness debt.'
      ;;
    android)
      printf '%s\n' \
        'This summary replaces the working context of the session-selected `android` operator mode.' \
        'Preserve the artifact/package identity and whether dynamic backend hosts are explicitly in scope.'
      ;;
    blue)
      printf '%s\n' \
        'This summary replaces the working context of the session-selected `blue` operator mode.' \
        'Preserve its incident phase, alert timeline, tenant/platform context, and every containment approval.'
      ;;
    remediation)
      printf '%s\n' \
        'This summary replaces the working context of the session-selected `remediation` operator mode.' \
        'Preserve the selected case, worktree revision, approval state, and red/green evidence.'
      ;;
    launch)
      printf '%s\n' \
        "This summary replaces the working context of a live Vigil operator session. Its operator mode" \
        "was selected at launch (\`VIGIL_OPERATOR_MODE\`) and is confirmed by \`$CLI_WORD engagement mode\`;" \
        'record that mode verbatim under Scope and ROE, with the state that mode tracks. Do not infer or' \
        'combine a workflow from engagement capabilities.'
      ;;
    *)
      printf '%s\n' \
        'This summary replaces the working context of a live Vigil engagement, but no operator mode is selected.' \
        "Do not infer or combine a workflow from engagement capabilities. After compaction, run" \
        "\`$CLI_WORD engagement mode\` and start or resume a client with its selected mode."
      ;;
  esac
}

emit_mode_hydration() {
  case "$OPERATOR_MODE" in
    web)
      printf '    %s assess check-phase-readiness --phase report # web report readiness\n' "$CLI_WORD"
      ;;
    code)
      printf '    %s assess code-coverage                       # code-track coverage/readiness\n' "$CLI_WORD"
      ;;
  esac
}

emit_mode_prompt_route() {
  case "$OPERATOR_MODE" in
    web)
      printf '%s\n' 'For this session-selected `web` mode, read the engagement router and only the web operator core it selects.'
      ;;
    code)
      printf '%s\n' 'For this session-selected `code` mode, read the engagement router and only `agent/operator-core-code.md`.'
      ;;
    android)
      printf '%s\n' 'For this session-selected `android` mode, read the engagement router and the Android branch; do not infer live-host authorization from the artifact.'
      ;;
    blue)
      printf '%s\n' 'For this session-selected `blue` mode, read the engagement router and only the blue incident operator core.'
      ;;
    remediation)
      printf '%s\n' 'For this session-selected `remediation` mode, read the engagement router and only `agent/operator-core-remediation.md`.'
      ;;
    launch)
      printf '%s\n' "Read only the canonical prompt \`$CLI_WORD engagement mode\` names for this session's mode."
      ;;
    *)
      printf '%s\n' "Use \`$CLI_WORD engagement mode\` and the engagement's \`AGENTS.md\` router to select one operator contract; do not guess the mode."
      ;;
  esac
}

printf '# Vigil compaction contract (trigger: %s)\n\n' "$TRIGGER"
emit_mode_intro

cat <<'CONTRACT'

Treat this summary as a lossy index into the backend, never as the record itself.

## Write the summary under these headings

Use every heading, in this order. Write `none` under one that is genuinely empty
— an empty section and a forgotten section are indistinguishable to the next
reader, and only one of them is safe.

    ## Scope and ROE
    ## Phase and exit passes
    ## In-flight lanes        (agent id, surface owned, what it was asked to prove)
    ## Claims — verified      (claim + where the evidence lives)
    ## Claims — unverified
    ## Open decisions         (awaiting the user)
    ## Settled decisions      (already made; do not re-litigate)
    ## Auth state

Per-item structure is the point: prose loses the one-lane-per-line shape that
makes "two specialists on one surface" visible at a glance.

## Carry forward verbatim — losing any of these is an incident

- **ROE and scope.** In-scope hosts, out-of-scope hosts, forbidden techniques,
  the exploitation policy, and any standing constraint the user imposed. A
  compaction that drops scope produces an out-of-scope action on the next turn.
- **In-flight dispatch ownership.** Every specialist currently running, what
  surface it owns, and what it was asked to prove. Two specialists sent at one
  surface because the summary forgot the first is the most common post-compaction
  waste.
- **The phase**, and which phase-exit passes have and have not been run.
- **Verified vs unverified status of every claim.** Preserve the distinction
  explicitly and per claim. Never promote "a specialist reported X" to "X" while
  compacting. If the evidence for a claim is not in the summary, the claim is
  unverified in the summary regardless of how it was labelled before.
- **Open decisions awaiting the user**, and decisions the user has already made
  (so they are not re-litigated after the compaction).
- **Credentials, identities and auth state in use.** Reproduce them as they are.
  Vigil does not mask, redact or shape-project operator-facing data (ADR 0019);
  a summary that abbreviates a token to its prefix has destroyed it.

## Safe to drop

- Raw output from any `vigil assess` record/log/ingest call that returned
  success, and raw output whose conclusion is restated later in the transcript.
  It is retrievable; re-reading it is cheap. (Stated as something visible in the
  transcript: you cannot tell from here what reached the backend.)
- Superseded drafts, abandoned hypotheses that were explicitly ruled out, and
  the reasoning that led to a decision already recorded.
- Full file contents that can be re-read on demand.

## After the compaction

Re-hydrate from the BACKEND, not from this summary. Lead with the bounded
hydration for the session mode, then drill down only where you need to:
CONTRACT
if [ "$OPERATOR_MODE" = "remediation" ]; then
  cat <<CONTRACT

    Read PROJECT.md.
    $CLI_WORD remediation -k <key> list
    $CLI_WORD remediation -k <key> show <case-id>          # selected case, evidence, approvals
CONTRACT
elif [ "$OPERATOR_MODE" = "launch" ]; then
  cat <<CONTRACT

The post-compaction hook injects the verified mode, its canonical prompt and that
mode's hydration. End the summary with this line, verbatim, so the next turn sees it:

    After compaction: follow the Vigil recovery block injected after this summary; if none arrived, run \`$CLI_WORD engagement mode\` and that mode's hydration (agent/rules/resume.md, or the remediation case commands) before any other action.
CONTRACT
else
  cat <<CONTRACT

Read \`agent/rules/resume.md\` first: it owns the hydration below, and compaction
drops any copy loaded earlier in the session. End the summary with this line,
verbatim, so the next turn sees it:

    After compaction: follow the Vigil recovery block injected after this summary; if none arrived, read agent/rules/resume.md and run its hydration before any other action.

Then run:

    $CLI_WORD assess resume-brief                         # core hydration; run this first
    $CLI_WORD assess operator-checkpoint show             # your own last recorded intent
    $CLI_WORD assess agent list --status in-progress      # who is running, and what they own
    $CLI_WORD assess finding list                         # the real finding set
CONTRACT
fi
emit_mode_hydration
if [ "$OPERATOR_MODE" = "remediation" ]; then
  cat <<'CONTRACT'

The selected case and its recorded evidence, revision, and approvals are
canonical. Reload the remediation operator prompt through this engagement's
`AGENTS.md` before acting.
CONTRACT
else
  cat <<'CONTRACT'

A checkpoint's intent text is UNVERIFIED operator intent, not a finding — read it
as "what I was about to do", never as established fact.

The backend is canonical. A lane you remember may have returned; a lane you do
not remember may still be running. Then reload the operator prompt from the
engagement's `AGENTS.md` before acting.
CONTRACT
fi
emit_mode_prompt_route
cat <<'CONTRACT'
Operator discipline (dispatch instead of probing, the lane budget, the phase-exit
passes) is the first thing that decays after a compaction.
CONTRACT

if [ "$INCLUDE_ENGAGEMENT_ADDITIONS" = "true" ] && \
   [ -n "$ENG_DIR" ] && [ -f "$ENG_DIR/COMPACT.md" ]; then
  printf '\n---\n\n'
  printf '## Engagement-local additions (%s)\n\n' "$ENG_DIR/COMPACT.md"
  printf 'These ADD to the standing contract above. They do not replace or rescind it.\n\n'
  cat "$ENG_DIR/COMPACT.md" 2>/dev/null || true
  printf '\n'
fi

exit 0
