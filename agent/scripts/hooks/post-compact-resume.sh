#!/bin/bash
# post-compact-resume.sh — post-compaction recovery context
#
# Claude Code and Codex run this after manual or automatic compaction
# (SessionStart with source "compact") and add stdout as context before the
# immediate continuation; the OpenCode and ZCode adapters run it the same way.
# The compaction prompt preserves working context; this hook makes the resumed
# operator reconcile that lossy summary with Vigil's canonical backend without
# waiting for a human to invoke the vigil-resume command.
#
# What the hook can establish itself, it states: the session mode, verified with
# `engagement mode --json` (bounded, so a slow helper cannot stall the session),
# the canonical prompt path that resolves to, which engagement files exist, and
# the engagement-local COMPACT.md additions inline. The model is left one goal:
# re-read the prompt, hydrate from the backend, reconcile.
#
# The output stays within OUTPUT_LIMIT bytes (Codex's additionalContextLimit);
# COMPACT.md is cut to fit, whole lines only, with a marker naming the file.
#
# Fail open and stay silent outside a live engagement. A lifecycle hook must not
# wedge the session because scope state or a local helper is unavailable.
#
# Commands are printed with ${VIGIL_CLI:-vigil}: native adapters export the
# absolute bound helper there because their sessions do not inherit a PATH.

INPUT=$(cat 2>/dev/null || true)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
. "$SCRIPT_DIR/../lib/engagement.sh" 2>/dev/null || true

OUTPUT_LIMIT=5000
PROBE_TICKS=25 # tenths of a second

SOURCE=$(printf '%s' "$INPUT" | jq -r '.source // empty' 2>/dev/null || true)
[ "$SOURCE" != "compact" ] && exit 0

HOOK_CWD=$(printf '%s' "$INPUT" | jq -r '.cwd // empty' 2>/dev/null || true)
[ -z "$HOOK_CWD" ] && HOOK_CWD="$(pwd)"

ENG_DIR=""
if command -v resolve_engagement_dir >/dev/null 2>&1; then
  ENG_DIR=$(resolve_engagement_dir "$HOOK_CWD" 2>/dev/null || true)
fi
[ -z "$ENG_DIR" ] && exit 0

STATUS=$(jq -r '.status // "unknown"' "$ENG_DIR/scope.json" 2>/dev/null || echo "unknown")
[ "$STATUS" != "in_progress" ] && exit 0

# A word as the model should type it: bare when it is shell-safe, single-quoted otherwise.
shell_word() {
  if [[ "$1" =~ ^[A-Za-z0-9_./:=@%+,-]+$ ]]; then
    printf '%s' "$1"
  else
    local quote="'\\''"
    printf "'%s'" "${1//\'/$quote}"
  fi
}

CLI="${VIGIL_CLI:-vigil}"
CLI_WORD=$(shell_word "$CLI")
KEY=$(shell_word "${ENG_DIR##*/}")

# A specialist resumes its own assignment; operator cores are not its to load.
AGENT_TYPE=$(printf '%s' "$INPUT" | jq -r '.agent_type // empty' 2>/dev/null || true)
if [ -n "$AGENT_TYPE" ] && [ "$AGENT_TYPE" != "operator" ]; then
  printf '%s\n' \
    "Vigil post-compaction recovery for specialist \`$AGENT_TYPE\`: restore only this specialist's assigned" \
    "role, mandatory constraints, active ownership and Runtime Identity from its dispatch packet; never load" \
    "an operator core. Use $CLI_WORD for every Vigil command."
  exit 0
fi

MODE="${VIGIL_OPERATOR_MODE:-}"
case "$MODE" in
  web|code|blue|remediation|android) ;;
  *)
    cat <<CONTEXT
Vigil post-compaction mode is unavailable. STOP before target-facing work.
Run \`$CLI_WORD engagement mode\` to resolve this session's operator mode and canonical
prompt. If it cannot resolve a mode, start a new client with an explicit
\`$CLI_WORD engagement start $KEY --mode <mode> --client <client>\` selection.
Do not choose a mode from the engagement's enabled tracks or compacted summary.
CONTEXT
    exit 0
    ;;
esac

# --- Verify the session mode -------------------------------------------------
# `engagement mode --json` resolves the session-selected mode against this
# engagement's enabled tracks and names its canonical prompt. macOS has no
# timeout(1), so the probe runs in the background and is killed at the bound.
PROBE_DIR=$(mktemp -d "${TMPDIR:-/tmp}/vigil-mode.XXXXXX" 2>/dev/null || true)
[ -n "$PROBE_DIR" ] && trap 'rm -rf "$PROBE_DIR"' EXIT
VERIFIED_PROMPT=""
PROBLEM=""
RESOLVED_MODE=""
if [ -z "$PROBE_DIR" ]; then
  PROBLEM="no temporary directory for its output"
else
  (
    cd "$ENG_DIR" 2>/dev/null || exit 125
    ENGAGEMENT_DIR="$ENG_DIR" VIGIL_SESSION_ENGAGEMENT_DIR="$ENG_DIR" \
      exec "$CLI" engagement mode --json
  ) >"$PROBE_DIR/out" 2>"$PROBE_DIR/err" </dev/null &
  PROBE_PID=$!
  TICKS=0
  while kill -0 "$PROBE_PID" 2>/dev/null && [ "$TICKS" -lt "$PROBE_TICKS" ]; do
    sleep 0.1
    TICKS=$((TICKS + 1))
  done
  if kill -0 "$PROBE_PID" 2>/dev/null; then
    kill -KILL "$PROBE_PID" 2>/dev/null
    wait "$PROBE_PID" 2>/dev/null
    PROBLEM="timed out after $((PROBE_TICKS / 10)).$((PROBE_TICKS % 10)) s"
  else
    wait "$PROBE_PID"
    PROBE_STATUS=$?
    if [ "$PROBE_STATUS" -ne 0 ]; then
      DETAIL=$(sed '/^[[:space:]]*$/d' "$PROBE_DIR/err" 2>/dev/null | tail -n 1 | cut -c 1-300)
      case "$PROBE_STATUS" in
        126|127) PROBLEM="could not run $CLI_WORD (exit $PROBE_STATUS)" ;;
        *) PROBLEM="exited $PROBE_STATUS${DETAIL:+: $DETAIL}" ;;
      esac
    else
      RESOLVED_MODE=$(jq -r '.mode // empty' "$PROBE_DIR/out" 2>/dev/null || true)
      VERIFIED_PROMPT=$(jq -r '.prompt // empty' "$PROBE_DIR/out" 2>/dev/null || true)
      if [ -z "$RESOLVED_MODE" ] || [ -z "$VERIFIED_PROMPT" ]; then
        PROBLEM="printed no mode and prompt"
        VERIFIED_PROMPT=""
      fi
    fi
  fi
fi

if [ -z "$PROBLEM" ] && [ "$RESOLVED_MODE" != "$MODE" ]; then
  cat <<CONTEXT
Vigil post-compaction mode check failed: this session was started in \`$MODE\` mode, but
\`$CLI_WORD engagement mode\` resolves \`$RESOLVED_MODE\` ($VERIFIED_PROMPT).
STOP before target-facing work. Start a new client with
\`$CLI_WORD engagement start $KEY --mode <mode> --client <client>\` for the mode this session serves.
CONTEXT
  exit 0
fi

# --- Recovery block ----------------------------------------------------------
RESUME_RULE="agent/rules/resume.md"
if [ -n "${VIGIL_AGENT_ROOT:-}" ] && [ -f "$VIGIL_AGENT_ROOT/rules/resume.md" ]; then
  RESUME_RULE="$VIGIL_AGENT_ROOT/rules/resume.md"
fi
file_state() {
  if [ -f "$ENG_DIR/$1" ]; then printf '%s present' "$1"; else printf '%s absent' "$1"; fi
}

BLOCK="# Vigil post-compaction recovery"$'\n\n'
if [ -n "$VERIFIED_PROMPT" ]; then
  BLOCK+="Mode: \`$MODE\` (session-selected; verified by \`$CLI_WORD engagement mode\`)."$'\n'
  BLOCK+="Canonical prompt: $VERIFIED_PROMPT"$'\n'
  PROMPT_REF="the canonical prompt above"
else
  BLOCK+="Mode: \`$MODE\` (session-selected; not verified: \`$CLI_WORD engagement mode --json\` $PROBLEM)."$'\n'
  BLOCK+="Run \`$CLI_WORD engagement mode\`, confirm \`mode: $MODE\`, and use the prompt path it prints."$'\n'
  PROMPT_REF="that canonical prompt (routed from $ENG_DIR/AGENTS.md)"
fi
BLOCK+="Engagement: $ENG_DIR"$'\n'
BLOCK+="Engagement files: $(file_state ENGAGEMENT.md), $(file_state RESUME.md), $(file_state COMPACT.md)"
[ -f "$ENG_DIR/COMPACT.md" ] && BLOCK+=" (inlined below)"
BLOCK+="."$'\n\n'

if [ "$MODE" = "remediation" ]; then
  BLOCK+="The summary is a lossy index; the remediation case is canonical. Before acting, re-read"
  BLOCK+=" $PROMPT_REF to its end in bounded parts and PROJECT.md, run"
  BLOCK+=" \`$CLI_WORD remediation -k $KEY list\` and \`$CLI_WORD remediation -k $KEY show <case-id>\`, and"
  BLOCK+=" reconcile the summary with the case evidence, worktree revision, approvals, PR, deployment and human"
  BLOCK+=" verification. Stop if the selected case is uncertain."$'\n'
else
  BLOCK+="The summary is a lossy index; the backend is canonical. Before any other action, re-read"
  BLOCK+=" $PROMPT_REF to its end in bounded parts and $RESUME_RULE, run \`$CLI_WORD assess resume-brief\`,"
  BLOCK+=" and reconcile the summary with live phase, checkpoint, finding, dispatch and coverage state. This hook"
  BLOCK+=" is the automatic resume boundary: do not ask the operator to run vigil-resume. Keep the active ROE and"
  BLOCK+=" do no target-facing work until the summary is reconciled."$'\n'
fi

printf '%s' "$BLOCK"

COMPACT="$ENG_DIR/COMPACT.md"
[ -f "$COMPACT" ] || exit 0
HEADER=$'\n---\n\n'"## Current engagement-local additions ($COMPACT)"$'\n\n'
HEADER+="These add to the standing contract and cannot replace or rescind it."$'\n\n'
TOTAL=$(LC_ALL=C wc -c < "$COMPACT" 2>/dev/null | tr -d ' ')
[ -n "$TOTAL" ] || exit 0
USED=$(printf '%s%s' "$BLOCK" "$HEADER" | LC_ALL=C wc -c | tr -d ' ')
# Room for the additions after the marker line that reports a cut.
MARKER_ROOM=$(( ${#COMPACT} + 120 ))
ROOM=$(( OUTPUT_LIMIT - USED - 1 ))
printf '%s' "$HEADER"
if [ "$TOTAL" -le "$ROOM" ]; then
  cat "$COMPACT" 2>/dev/null || true
  printf '\n'
  exit 0
fi
ROOM=$(( ROOM - MARKER_ROOM ))
[ "$ROOM" -lt 0 ] && ROOM=0
# Whole lines only, so the cut never splits a character.
SHOWN=$(LC_ALL=C awk -v room="$ROOM" '{ size = length($0) + 1; if (used + size > room) exit; used += size; print }' "$COMPACT" 2>/dev/null)
[ -n "$SHOWN" ] && printf '%s\n' "$SHOWN"
SHOWN_BYTES=$(printf '%s' "${SHOWN:+$SHOWN$'\n'}" | LC_ALL=C wc -c | tr -d ' ')
printf '[COMPACT.md cut to fit the recovery context: %s of %s bytes shown; read the rest in %s]\n' \
  "$SHOWN_BYTES" "$TOTAL" "$COMPACT"
exit 0
