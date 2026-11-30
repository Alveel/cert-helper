#!/usr/bin/env bash
# PreToolUse hook (Bash): deny commands that reference the out/ directory.
# Matches the command (via jq), or the raw hook input if jq is missing.
input=$(</dev/stdin)
if command -v jq >/dev/null 2>&1; then
  cmd=$(printf '%s' "$input" | jq -r '.tool_input.command // ""')
else
  cmd=$input
fi

# "out" as a whole path segment: out/, ./out, /abs/out, ../repo/out, "out".
pattern="(^|[^[:alnum:]_.-])out([^[:alnum:]_.-]|$)"
if [[ $cmd =~ $pattern ]]; then
  printf '%s\n' '{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "out/ holds private keys and is off-limits to agents. Shell access to that path is blocked."}}'
fi
exit 0
