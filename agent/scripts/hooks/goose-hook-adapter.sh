#!/usr/bin/env bash
# goose-hook-adapter.sh <target-hook-script>
# Goose PostToolUse payload adapter (the Goose analog of OpenCode's standard-hooks.js reshape).
#
# The shared hook scripts (post-tool-log.sh) key on the Claude contract: tool_name Bash
# with tool_input.command, Write/Edit with tool_input.file_path, Agent with
# tool_input.subagent_type/description/prompt, and mcp__<server>__<tool>. This adapter
# reshapes Goose's payload to that contract and runs <target> with it on stdin:
#   - the shell tool (bare `shell`, or `developer__shell` in older builds) -> Bash;
#   - `write` -> Write and `edit` -> Edit; `text_editor` by its command (`write` -> Write,
#     `str_replace`/`insert`/`undo_edit` -> Edit, `view` is a read);
#   - `delegate`, the specialist dispatch tool -> Agent;
#   - any other `<extension>__<tool>` (an MCP extension tool) -> mcp__<extension>__<tool>;
#   - read-only tools (`tree`, `read_image`, a `text_editor` view) are not logged;
#   - Goose's `session_id` and `tool_call_id` become the call identity the logger keys on.
# In goose v1.38.0 the builtin tool names are bare (verified by a live run); the
# `developer__` forms are the doc and older-build spellings.
#
# Logging is a signal only: the target's exit code is propagated, but only PostToolUse
# is registered (ADR 0019: Vigil does not filter its own operator's commands).
# If jq is unavailable or the payload is malformed, pass the original payload through so
# the target hook can apply its own fallback behavior.
set -uo pipefail

target="${1:-}"
[ -z "$target" ] && exit 0

payload="$(cat)"

reshaped="$(printf '%s' "$payload" | jq -c '
  (.tool_name // "") as $name
  | ($name | sub("^developer__"; "")) as $tool
  | {cwd: (.working_dir // .cwd // ""), hook_event_name: (.event // .hook_event_name // ""),
     session_id: (.session_id // null),
     tool_use_id: (.tool_use_id // .tool_call_id // .call_id // ""),
     tool_response: (.tool_response // .tool_output // .output // {})} as $common
  | (.tool_input // {}) as $in
  | ($in.path // $in.file_path // $in.file // "") as $path
  | if $tool == "shell" then
      $common + {tool_name: "Bash", tool_input: {command: ($in.command // "")}}
    elif $tool == "write" or ($tool == "text_editor" and $in.command == "write") then
      $common + {tool_name: "Write", tool_input: {file_path: $path}}
    elif $tool == "edit" or ($tool == "text_editor" and ($in.command | IN("str_replace", "insert", "undo_edit"))) then
      $common + {tool_name: "Edit", tool_input: {file_path: $path}}
    elif $tool == "delegate" then
      $common + {tool_name: "Agent", tool_input: {
        subagent_type: ($in.recipe // $in.subagent_type // $in.name // ""),
        description: ($in.description // $in.title // ""),
        prompt: ($in.instructions // $in.prompt // "")}}
    elif ($name | test("^[^_].*__.")) and ($name | startswith("developer__") | not) then
      $common + {tool_name: ("mcp__" + $name), tool_input: $in}
    else
      null
    end' 2>/dev/null)"
status=$?

# Reshape failed (jq absent / malformed payload): pass the original payload through.
[ "$status" -ne 0 ] || [ -z "$reshaped" ] && reshaped="$payload"
# A read-only or unknown tool is not part of the logged-tool set.
[ "$reshaped" = "null" ] && exit 0

printf '%s' "$reshaped" | bash "$target"
