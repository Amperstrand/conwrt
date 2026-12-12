#!/usr/bin/env bash
# issue_sweep.sh — ledger-driven issue triage: one bounded agent unit per
# issue, each with prompts/issue-sweep-unit.md rendered for its issue.
#
# For every issue number in the list file (digits-only lines, in order, at
# most max-units of them, concurrency at a time):
#   - skip it when the ledger already has a row for it (resume = the ledger)
#   - stage it: a detached worktree of origin/master with `_issue/body.md`,
#     `_issue/comments.md` and the rendered `_issue/prompt.md`. An issue
#     that cannot be read from GitHub is a FAILED row; no unit runs blind
#   - run ONE agent unit: the prompt on stdin, under a timeout, into a log
#   - parse its last `RESULT ...` line into the ledger (FAILED without one)
#   - remove the worktree; back off after a rate limit, and stop the whole
#     sweep on a usage limit (the rest of the list stays unrun)
#
# Usage: scripts/issue_sweep.sh <list-file> [concurrency] [max-units]
#   Environment, all optional:
#     SWEEP_ROOT              ledger, logs and worktrees
#                             (default: $TMPDIR/conwrt-issue-sweep, else
#                             /tmp/conwrt-issue-sweep)
#     SWEEP_WORKTREE_PARENT   where the per-issue worktrees go
#                             (default: $SWEEP_ROOT/worktrees)
#     OPENCODE                the agent binary; it gets `run --title <t>`
#                             and the prompt on stdin (default: opencode)
#     SWEEP_UNIT_TIMEOUT      seconds one unit may run (default: 900)
#     SWEEP_RATE_LIMIT_SLEEP  seconds to back off after a rate limit
#                             (default: 180)
#     REPO_CHECKOUT           a checkout of the repository, used only to
#                             `git worktree add` origin/master (default: the
#                             one this script lives in)
#     ISSUE_REPO              the GitHub repository OWNER/NAME the issues
#                             are in (default: Amperstrand/conwrt)
#     TEMPLATE                the prompt template (default:
#                             prompts/issue-sweep-unit.md next to this script)
#
# Ledger (`$SWEEP_ROOT/sweep-ledger.jsonl`), one JSON object per line:
#   {"ts", "issue", "verdict", "raw"}          raw = the unit's RESULT line
#   {"ts", "issue", "verdict": "FAILED", "why", "lane_exit"}
#                                              no RESULT line, or no unit
#
# Exit codes: 0 the list is done; 123 a unit exited non-zero (xargs's code for
# it; the summary is still printed); 2 bad setup; 99 stopped on a usage limit.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIST="${1:-}"
CONC="${2:-1}"
MAX="${3:-999}"
[ -f "$LIST" ] || { echo "SWEEP_ABORT usage: $0 <list-file> [concurrency] [max-units]" >&2; exit 2; }
[[ "$CONC" =~ ^[1-9][0-9]*$ ]] || { echo "SWEEP_ABORT concurrency must be a positive number, got '$CONC'" >&2; exit 2; }
[[ "$MAX" =~ ^[0-9]+$ ]] || { echo "SWEEP_ABORT max-units must be a number, got '$MAX'" >&2; exit 2; }

SWEEP_ROOT="${SWEEP_ROOT:-${TMPDIR:-/tmp}/conwrt-issue-sweep}"
SWEEP_WORKTREE_PARENT="${SWEEP_WORKTREE_PARENT:-$SWEEP_ROOT/worktrees}"
OPENCODE="${OPENCODE:-opencode}"
SWEEP_UNIT_TIMEOUT="${SWEEP_UNIT_TIMEOUT:-900}"
SWEEP_RATE_LIMIT_SLEEP="${SWEEP_RATE_LIMIT_SLEEP:-180}"
REPO_CHECKOUT="${REPO_CHECKOUT:-$REPO_ROOT}"
ISSUE_REPO="${ISSUE_REPO:-Amperstrand/conwrt}"
TEMPLATE="${TEMPLATE:-$REPO_ROOT/prompts/issue-sweep-unit.md}"

LEDGER="$SWEEP_ROOT/sweep-ledger.jsonl"
LOGS="$SWEEP_ROOT/logs"
STOP="$SWEEP_ROOT/stop"   # written by a unit that hit the usage limit
API="repos/$ISSUE_REPO"

mkdir -p "$LOGS" "$SWEEP_WORKTREE_PARENT"
touch "$LEDGER"
[ -s "$TEMPLATE" ] || { echo "SWEEP_ABORT no template: $TEMPLATE" >&2; exit 2; }
command -v "$OPENCODE" >/dev/null 2>&1 || { echo "SWEEP_ABORT agent not found: $OPENCODE" >&2; exit 2; }
git -C "$REPO_CHECKOUT" fetch -q origin master || { echo "SWEEP_ABORT fetch failed in $REPO_CHECKOUT" >&2; exit 2; }
# `_issue/` is staged and untracked: excluded, so the unit sees a clean tree.
EXCL="$(git -C "$REPO_CHECKOUT" rev-parse --path-format=absolute --git-common-dir)/info/exclude"
grep -q -x '_issue/' "$EXCL" 2>/dev/null || echo '_issue/' >> "$EXCL"
rm -f "$STOP"

export LEDGER LOGS STOP OPENCODE SWEEP_UNIT_TIMEOUT SWEEP_RATE_LIMIT_SLEEP REPO_CHECKOUT API TEMPLATE SWEEP_WORKTREE_PARENT ISSUE_REPO

ledger_add() {
    # $1 = one text line; passed by argv so its quotes never touch the shell
    flock "$LEDGER.lock" bash -c 'printf "%s\n" "$1" >> "$2"' _ "$1" "$LEDGER"
}

worktree_git() {
    # Serialize worktree add and remove on the shared repository (#1172):
    # a concurrent remove unlinking .git/worktrees/<sibling> kills an add
    # that is enumerating siblings.
    flock "$SWEEP_WORKTREE_PARENT/.worktree.lock" git -C "$REPO_CHECKOUT" worktree "$@"
}

stage() { # $1 = issue number; prints the worktree path
          # rc 1 = no worktree, rc 2 = the issue or its thread was not read
          # what was removed, and why staging failed, is on stderr
    local N=$1 WT="$SWEEP_WORKTREE_PARENT/issue-$1"
    # The path is this driver's. A unit killed mid-run leaves its directory
    # behind, unregistered with git, and `worktree add` refuses a path that
    # exists: every retry of the issue then stopped here, with a message that
    # named neither the cause nor the path (#1146).
    if [ -e "$WT" ] || [ -L "$WT" ]; then
        if [[ ! "$N" =~ ^[0-9]+$ ]] || [[ "$WT" != */issue-"$N" ]]; then
            echo "stage: refusing to remove a path that is not an issue worktree: $WT" >&2
            return 1
        fi
        if worktree_git remove --force "$WT" >/dev/null 2>&1; then
            echo "removed the worktree an earlier unit left: $WT" >&2
        elif rm -rf "$WT" 2>/dev/null && [ ! -e "$WT" ] && [ ! -L "$WT" ]; then
            echo "removed leftover worktree directory of an earlier unit: $WT" >&2
        else
            echo "stage: worktree path exists and could not be removed: $WT" >&2
            return 1
        fi
    fi
    # git's reason for a refused `worktree add` is the last line of the staging
    # error, and so the `why` of the FAILED row (#1172: two units staging at
    # once produced "stage: no worktree", and the reason went to /dev/null).
    worktree_git add -q --detach "$WT" origin/master >/dev/null || return 1
    mkdir -p "$WT/_issue"
    gh api "$API/issues/$N" --jq '"# #\(.number): \(.title)\n\nauthor: \(.user.login // "unknown") | created: \(.created_at) | labels: \([.labels[].name]|join(", "))\n\n\(.body)"' > "$WT/_issue/body.md" 2>/dev/null \
        || { worktree_git remove --force "$WT" >/dev/null 2>&1 || true; return 2; }
    gh api "$API/issues/$N/comments" --paginate --jq '.[] | "---\ncomment by \(.user.login // "unknown") at \(.created_at):\n\(.body)\n"' > "$WT/_issue/comments.md" 2>/dev/null \
        || { worktree_git remove --force "$WT" >/dev/null 2>&1 || true; return 2; }
    sed -e "s/__ISSUE__/$N/g" -e "s|__REPO__|$ISSUE_REPO|g" "$TEMPLATE" > "$WT/_issue/prompt.md"
    echo "$WT"
}

unit() { # $1 = issue number; runs in its own shell, one per issue
    local N=$1 WT LOG LINE CLEAN VERDICT WHY TS src STAGE_ERR STAGE_WHY
    [ -e "$STOP" ] && return 0   # a sibling hit the usage limit
    if grep -q -E "\"issue\": *${N}[,}]" "$LEDGER" 2>/dev/null; then return 0; fi
    # What staging said stays on stderr (the driver's log); its last line is
    # the reason, and goes into the ledger row (#1146: "no worktree" alone
    # sent the operator down a path that repeated the failure).
    STAGE_ERR="$LOGS/stage-$N.err"
    WT="$(stage "$N" 2>"$STAGE_ERR")" && src=0 || src=$?
    STAGE_WHY="$(tail -n1 "$STAGE_ERR" 2>/dev/null || true)"
    cat "$STAGE_ERR" >&2 || true
    rm -f "$STAGE_ERR"
    STAGE_WHY="$(printf '%s' "$STAGE_WHY" | tr -d '\000-\010\013\014\016-\037' | sed "s/\"/'/g; s/\\\\/\//g")"
    TS="$(date -u +%FT%TZ)"
    case "$src" in
        0) ;;
        1) ledger_add "{\"ts\":\"$TS\", \"issue\": $N, \"verdict\": \"FAILED\", \"why\": \"${STAGE_WHY:-stage: no worktree}\"}"; return 0 ;;
        *) ledger_add "{\"ts\":\"$TS\", \"issue\": $N, \"verdict\": \"FAILED\", \"why\": \"stage: gh api failed\"}"; return 0 ;;
    esac
    trap 'worktree_git remove --force "$WT" >/dev/null 2>&1 || true' EXIT
    LOG="$LOGS/iss-$N.log"
    ( cd "$WT" && timeout "$SWEEP_UNIT_TIMEOUT" "$OPENCODE" run --title "sweep-$N" \
        < "$WT/_issue/prompt.md" > "$LOG" 2>&1; echo "LANE_EXIT=$?" >> "$LOG" ) || true
    TS="$(date -u +%FT%TZ)"   # a row is stamped when its unit ended
    # The last RESULT line wins, wherever the agent indented it.
    #
    # -a: an agent's log can carry NUL and escape bytes (a terminal UI writes
    # them). Without it grep answers "binary file matches" and prints no line,
    # so a unit that finished, posted its verdict and closed an issue was
    # ledgered FAILED "no RESULT line" (2026-12-11) and the closure was
    # invisible to the closure audit.
    LINE="$(grep -a -E '^[[:space:]]*RESULT[[:space:]]' "$LOG" 2>/dev/null | tail -1 | sed 's/^[[:space:]]*//' || true)"
    # Control characters, quotes and backslashes would break the JSONL row
    CLEAN="$(printf '%s' "$LINE" | tr -d '\000-\010\013\014\016-\037' | sed "s/\"/'/g; s/\\\\/\//g")"
    VERDICT="$(printf '%s' "$LINE" | sed -nE 's/.*verdict=([A-Za-z-]+).*/\1/p')"
    WHY="$(grep -m1 -o -E 'Usage limit reached|Rate limit reached for requests' "$LOG" 2>/dev/null || true)"
    if [ -n "$LINE" ]; then
        ledger_add "{\"ts\":\"$TS\", \"issue\": $N, \"verdict\": \"${VERDICT:-UNKNOWN}\", \"raw\": \"$CLEAN\"}"
    else
        ledger_add "{\"ts\":\"$TS\", \"issue\": $N, \"verdict\": \"FAILED\", \"why\": \"${WHY:-no RESULT line}\", \"lane_exit\": \"$(grep -a -m1 LANE_EXIT "$LOG" 2>/dev/null || true)\"}"
    fi
    worktree_git remove --force "$WT" >/dev/null 2>&1 || true
    trap - EXIT
    case "$WHY" in
        "Usage limit reached"*)
            touch "$STOP"
            echo "SWEEP_USAGE_LIMIT after #$N at $TS"
            ;;
        "Rate limit reached for requests"*)
            echo "SWEEP_BACKOFF after #$N: rate limit, sleeping ${SWEEP_RATE_LIMIT_SLEEP}s"
            sleep "$SWEEP_RATE_LIMIT_SLEEP"
            ;;
    esac
}
export -f ledger_add worktree_git stage unit

mapfile -t ISSUES < <(grep -E '^[0-9]+$' "$LIST" | head -n "$MAX")
XRC=0
if [ "${#ISSUES[@]}" -gt 0 ]; then
    printf '%s\n' "${ISSUES[@]}" | xargs -P "$CONC" -I{} bash -c 'set -u; unit "$1"' _ {} || XRC=$?
fi

if [ -e "$STOP" ]; then
    rm -f "$STOP"
    echo "SWEEP_STOPPED at $(date -u +%FT%TZ): usage limit - the rest of the list is unrun; the same command resumes (the ledger skips what is done)"
    exit 99
fi
echo "SWEEP_DONE at $(date -u +%FT%TZ): $(grep -c . "$LEDGER" || true) ledger lines; verdicts:"
sed -nE 's/.*"verdict": *"([A-Z-]+)".*/\1/p' "$LEDGER" | sort | uniq -c | sort -rn
exit "$XRC"
