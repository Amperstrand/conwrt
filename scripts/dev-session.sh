#!/usr/bin/env bash
# dev-session.sh — per-session worktree + ledger for multi-agent hosts.
#
# Implements the AGENTS.md "Multi-Agent Coordination" rules: one git worktree
# per session (the shared checkout stays a read-only hub), a gitignored
# session ledger (data/active-sessions.jsonl), and a session pid dir so
# teardown kills only what this session started.
#
# Usage:
#   scripts/dev-session.sh start <name> [base-ref]   # default base: origin/master;
#                                                     # writes worktree-local
#                                                     # .cargo/config.toml
#   scripts/dev-session.sh start <name> --issue <n> [base-ref]
#                                                     # record the issue this lane
#                                                     # is on in its ledger row, so
#                                                     # `claims` can answer "is
#                                                     # anyone on it?" (#1346);
#                                                     # warns when another live row
#                                                     # already names the issue
#   scripts/dev-session.sh claims <n>                # list the live lanes and the
#                                                     # open PRs that claim issue
#                                                     # <n> — the pre-flight check
#                                                     # before starting work on it
#   scripts/dev-session.sh stop <name>                # reap target/, remove worktree,
#                                                     # drop merged branch, prune,
#                                                     # delete merged [gone]-remote
#                                                     # branches. A stop that refuses
#                                                     # (pidfiles left, lane-local
#                                                     # credentials/inventory, or git
#                                                     # keeping the worktree) keeps
#                                                     # the row.
#                                                     # The lane is where its ledger
#                                                     # row says, else ../conwrt-<name>.
#   scripts/dev-session.sh list
#   scripts/dev-session.sh note <name> key=value [key=value ...]
#                                                     # update that lane's ledger row;
#                                                     # an empty value removes the key.
#                                                     # Not by hand (#988).
#                                                     # The rows live in
#                                                     # <hub>/data/active-sessions.jsonl.
#                                                     # CONWRT_SESSION_LEDGER=<path>
#                                                     # is how to point a command at a
#                                                     # copy; a bare LEDGER is not read.
#   scripts/dev-session.sh sweep [--apply] [--days N] [name ...]
#                                                     # classify every worktree:
#                                                     # retire merged, reap idle
#                                                     # target/ dirs (default N=4
#                                                     # days without PR activity),
#                                                     # protect dirty/unpushed.
#                                                     # Dry-run unless --apply.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# The ORIGINAL tree the script was invoked from: the sweep's
# protect-yourself guard compares against THIS, never the hub (review
# round 1 on #579 — a worktree sweep must not be able to retire itself).
INVOKE_ROOT="$REPO_ROOT"
# #480: the ledger and the worktree sweep are MAIN-checkout (hub) state.
# Invoked from a feature worktree, the script-dir fallback would target
# the worktree's own data/ ledger — resolve the hub (git lists the main
# working tree first) and prefer it.
if _hub="$(git -C "$REPO_ROOT" worktree list --porcelain 2>/dev/null \
        | awk '$1=="worktree"{print substr($0,10); exit}')" \
   && [ -n "$_hub" ] && [ -d "$_hub" ]; then
    REPO_ROOT="$_hub"
fi
# #1046: `LEDGER=<copy>` in the environment was ignored, and a note meant for
# the copy edited the real rows. The override has its own name. A bare LEDGER
# is still not read — issue_sweep.sh exports one into every unit it runs —
# but it is no longer silent about it.
if [ -z "${CONWRT_SESSION_LEDGER:-}" ] && [ -n "${LEDGER:-}" ]; then
    echo "dev-session.sh: LEDGER is set in the environment and is not read. Rows are written" \
         "to $REPO_ROOT/data/active-sessions.jsonl. To try a command against a copy, set" \
         "CONWRT_SESSION_LEDGER=<path>." >&2
fi
LEDGER="${CONWRT_SESSION_LEDGER:-$REPO_ROOT/data/active-sessions.jsonl}"
pid_dir() { echo "${TMPDIR:-/tmp}/opencode/conwrt-$1/pids"; }

cmd="${1:-}"; shift || true

# The lock sits next to the ledger it guards: the hub's own, or a copy's.
ledger_lock() { echo "$(dirname "$LEDGER")/.sessions.lock"; }

# All ledger rewrites run under an flock so a concurrent `start` append
# can never be lost to a filter-rewrite (lost-update race, review finding).
ledger_add() { # name worktree ports
    mkdir -p "$(dirname "$LEDGER")"
    (
      flock 9
      printf '{"session":"%s","worktree":"%s","ports":"%s","started":"%s"}\n' \
          "$1" "$2" "${3:-}" "$(date -u +%FT%TZ)" >> "$LEDGER"
    ) 9>"$(ledger_lock)"
    echo "ledger: $LEDGER"
}

# Every rewrite but `start`'s append goes through dev_session_ledger.py, which
# matches a row by its content. Up to #988 the match was a fixed string in the
# compact form `start` writes: a row that came back from a hand edit is spaced,
# was never dropped, and the next lane read a session that no longer existed.
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ledger_rewrite() { # arguments for dev_session_ledger.py
    [ -f "$LEDGER" ] || [ "$1" = note ] || return 0 # no ledger: nothing to drop
    mkdir -p "$(dirname "$LEDGER")"
    (
      flock 9
      python3 "$HERE/dev_session_ledger.py" "$@"
    ) 9>"$(ledger_lock)"
}

# The session name of a lane, for its pid dir (/tmp/opencode/conwrt-<session>):
# the row says where there is one, else the directory's name (conwrt-<name>).
# By the directory's name alone a lane claimed under another name has no pid
# dir as far as the sweep is concerned (#999).
lane_session() { # worktree
    local found rc=0
    found="$(ledger_rewrite get "$LEDGER" worktree "$1" session 2>/dev/null)" || rc=$?
    if [ "$rc" = 0 ] && [ -n "$found" ]; then echo "$found"; else echo "${1##*/}" | sed 's/^conwrt-//'; fi
}

# How is a branch in origin/master? "ancestor": its commits are ancestors of
# origin/master (a merge, a fast-forward). "content": they are not, but
# merging the branch into origin/master writes origin/master's own tree —
# what a squash merge leaves. The lane's changes are on origin/master as one
# new commit, its own commits never become ancestors, and the ancestry test
# alone read every squash-merged lane as unmerged: `stop` kept its branch and
# `sweep` never retired it (#1017). Nothing — keep the branch — when it adds
# anything to origin/master, conflicts with it, or git is older than the
# `merge-tree --write-tree` of 2.38.
in_master() { # branch -> ancestor | content | nothing
    local want got
    git -C "$REPO_ROOT" merge-base --is-ancestor "$1" origin/master 2>/dev/null \
        && { printf 'ancestor\n'; return 0; }
    want="$(git -C "$REPO_ROOT" rev-parse --verify --quiet 'origin/master^{tree}')" || return 0
    got="$(git -C "$REPO_ROOT" merge-tree --write-tree origin/master "$1" 2>/dev/null)" || return 0
    [ "$(printf '%s\n' "$got" | head -n 1)" = "$want" ] && printf 'content\n'
    return 0
}

ledger_drop_worktree() {
    # The canonical form and the pre-#213 legacy form
    # ($REPO_ROOT/../conwrt-<name>) recorded by older `start` runs.
    local legacy
    legacy="$REPO_ROOT/../$(basename "$1")"
    ledger_rewrite drop "$LEDGER" worktree "$1" >/dev/null \
        && ledger_rewrite drop "$LEDGER" worktree "$legacy" >/dev/null \
        || echo "WARNING: the ledger row for $1 was not dropped (is python3 there?)" >&2
}

# Structural target isolation (AGENTS.md multi-agent rules): a host-global
# ~/.cargo/config.toml may pin one shared target-dir for every checkout on
# the machine — concurrent lanes would then interleave artifacts in one
# cache. This per-worktree config wins (nearest .cargo dir takes
# precedence), so each lane builds into <worktree>/target and `stop`/`sweep`
# reclaim it with the lane. Git-invisible via the bare `config.toml`
# ignore pattern in .gitignore.
ensure_cargo_isolation() { # worktree
    local cfg="$1/.cargo/config.toml"
    if [ -e "$cfg" ]; then
        [ -f "$cfg" ] \
            || echo "WARNING: $cfg exists and is not a regular file" >&2
        return 0
    fi
    mkdir -p "$1/.cargo"
    cat > "$cfg" <<'TOML'
# Written by scripts/dev-session.sh start. Overrides any host-global
# ~/.cargo/config.toml target-dir pin: this lane's build artifacts stay
# inside the worktree and are reclaimed with it.
[build]
target-dir = "target"
TOML
    echo "cargo target isolation: $cfg"
}

# Canonical path without requiring the target to exist yet (handles symlinks
# and platforms where realpath lacks -m).
canon_path() { # path
    realpath -m -- "$1" 2>/dev/null \
        || python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$1"
}

# Non-empty lane-local credential or inventory files inside a worktree (#1030).
# data/ and scripts/data/ are gitignored, so `git worktree remove` and
# `git clean -fdx` would delete them without warning. Also checks
# CONWRT_CREDENTIALS_FILE when it resolves inside the worktree. Prints one
# canonical path per line; never reads or prints file contents.
lane_data_files() { # worktree
    local wt="$1"
    [ -d "$wt" ] || return 0
    local wt_real
    wt_real="$(canon_path "$wt")"
    local -a cands=(
        "$wt/data/device-credentials.jsonl"
        "$wt/data/inventory.jsonl"
        "$wt/scripts/data/device-credentials.jsonl"
        "$wt/scripts/data/inventory.jsonl"
    )
    if [ -n "${CONWRT_CREDENTIALS_FILE:-}" ]; then
        case "$CONWRT_CREDENTIALS_FILE" in
          /*) cands+=("$CONWRT_CREDENTIALS_FILE") ;;
          *)  cands+=("$wt/$CONWRT_CREDENTIALS_FILE" "$CONWRT_CREDENTIALS_FILE") ;;
        esac
    fi
    local -a seen=()
    local cand real prev dup
    for cand in "${cands[@]}"; do
        if ! [ -f "$cand" ] || ! [ -s "$cand" ]; then
            continue
        fi
        real="$(canon_path "$cand")"
        case "$real" in
          "$wt_real"/*) ;;
          *) continue ;;
        esac
        dup=0
        for prev in "${seen[@]+"${seen[@]}"}"; do
            if [ "$prev" = "$real" ]; then
                dup=1
                break
            fi
        done
        if [ "$dup" = 0 ]; then
            seen+=("$real")
            printf '%s\n' "$real"
        fi
    done
}

case "$cmd" in
  start)
    name="${1:?usage: dev-session.sh start <name> [--issue <n>] [base-ref]}"
    shift
    issue=""
    base="origin/master"
    base_set=0
    while [ $# -gt 0 ]; do
      case "$1" in
        --issue)
          [ $# -ge 2 ] || { echo "ERROR: --issue needs an issue number" >&2; exit 2; }
          issue="$2"; shift 2 ;;
        *)
          [ "$base_set" = 1 ] && { echo "ERROR: one base-ref only (already have '$base', got '$1')" >&2; exit 2; }
          base="$1"; base_set=1; shift ;;
      esac
    done
    worktree="$(dirname "$REPO_ROOT")/conwrt-$name"
    [ -e "$worktree" ] && { echo "ERROR: $worktree already exists" >&2; exit 1; }
    # </dev/null on every call that can reach the network: from an agent shell
    # stdin is an open pipe that never delivers a byte, and the ssh transport
    # behind a fetch blocks on it until the caller is killed (#1008).
    git -C "$REPO_ROOT" fetch origin master </dev/null >/dev/null 2>&1 || true
    if git -C "$REPO_ROOT" show-ref --verify --quiet "refs/heads/$name/feat"; then
        echo "resuming existing branch $name/feat"
        git -C "$REPO_ROOT" worktree add "$worktree" "$name/feat"
    else
        git -C "$REPO_ROOT" worktree add "$worktree" -b "$name/feat" "$base"
    fi
    ensure_cargo_isolation "$worktree"
    mkdir -p "$(pid_dir "$name")"
    ledger_add "$name" "$worktree" ""
    # #1346: an issue carried no claim — the only trace that a lane was on it
    # was its PR, and only once the PR existed. `start --issue <n>` records
    # the claim in the lane's row so `claims <n>` can answer "is anyone on
    # it?", and warns when another live row already names the same issue.
    if [ -n "$issue" ]; then
        ledger_rewrite note "$LEDGER" "$name" "issue=$issue" >/dev/null
        dupes="$(python3 - "$LEDGER" "$issue" "$name" <<'PY'
import json, sys
path, issue, mine = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    rows = [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()]
except OSError:
    sys.exit(0)
for row in rows:
    if str(row.get("issue", "")) == issue and row.get("session") != mine:
        print(row.get("session", "?"))
PY
)"
        if [ -n "$dupes" ]; then
            echo "WARNING: issue #$issue is also claimed by live lane(s):" >&2
            printf '  %s\n' $dupes >&2
            echo "  coordinate before starting work on it (AGENTS.md rule 4)." >&2
        fi
    fi
    if [ -n "${CONWRT_CREDENTIALS_FILE:-}" ]; then
        case "$CONWRT_CREDENTIALS_FILE" in
          /*)
            _creds_resolved="$(canon_path "$CONWRT_CREDENTIALS_FILE")"
            _wt_real="$(canon_path "$worktree")"
            case "$_creds_resolved" in
              "$_wt_real"/*)
                creds_note="$CONWRT_CREDENTIALS_FILE (via CONWRT_CREDENTIALS_FILE — still lane-local inside $worktree)" ;;
              *)
                creds_note="$CONWRT_CREDENTIALS_FILE (via CONWRT_CREDENTIALS_FILE — outlives this lane)" ;;
            esac ;;
          *)
            creds_note="$CONWRT_CREDENTIALS_FILE (via CONWRT_CREDENTIALS_FILE — CWD-relative, lane-local from $worktree)" ;;
        esac
    else
        creds_note="data/device-credentials.jsonl (lane-local default; set CONWRT_CREDENTIALS_FILE=$REPO_ROOT/data/device-credentials.jsonl to outlive the lane)"
    fi
    cat <<EOF
worktree: $worktree  (branch $name/feat from $base)
cargo:    worktree-local target/ (isolated from any host-global pin)
pid dir:  $(pid_dir "$name")   — write PIDs here; kill ONLY these
stash:    one stack for every worktree of this repository — do NOT git stash
          here; commit work in progress to the lane branch (AGENTS.md rule 6)
creds:    $creds_note
next:
  cd $worktree
  python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
EOF
    ;;
  stop)
    name="${1:?usage: dev-session.sh stop <name>}"
    # The row is the claim, and it says where the lane is. A lane made by hand
    # (`git worktree add ../conwrt-pgrp …`) does not sit at conwrt-<name>: up to
    # #999 this looked there only, said "worktree already gone", and dropped
    # the row: an orphan worktree announced as stopped. Where there is no row,
    # or the row names no place, the default path stands, as before. Two rows
    # for one name are not the tool's to untangle: it stops and touches nothing.
    worktree="$(dirname "$REPO_ROOT")/conwrt-$name"
    claimed_rc=0
    claimed="$(ledger_rewrite get "$LEDGER" session "$name" worktree)" || claimed_rc=$?
    case "$claimed_rc:$claimed" in
      0:?*) worktree="$claimed" ;;
      0:|3:) ;;
      *) echo "ERROR: session '$name' not stopped: the ledger does not say where its lane is (one row expected)" >&2
         exit 1 ;;
    esac
    # Run from inside the lane it stops (the invocation AGENTS.md documents):
    # the removal takes scripts/dev_session_ledger.py with it, and the row is
    # dropped after the removal (#999). The helper is kept outside the lane.
    helper_src="$HERE/dev_session_ledger.py"
    if [ "$(cd "$HERE/.." 2>/dev/null && pwd -P)" = "$(cd "$worktree" 2>/dev/null && pwd -P)" ]; then
        HERE="$(mktemp -d)"
        cp "$helper_src" "$HERE/"
        trap 'rm -rf "$HERE"' EXIT
    fi
    branch="$(git -C "$REPO_ROOT" worktree list --porcelain \
        | awk -v wt="$worktree" '$1=="worktree"{p=substr($0,10)} $1=="branch" && p==wt{print substr($2,12); exit}')"
    # The ledger row is the claim on the lane: it goes last, and only once the
    # lane is gone. A stop that refuses leaves it (#988: it used to go first).
    pids="$(pid_dir "$name")"
    if compgen -G "$pids/*.pid" >/dev/null; then
        echo "WARNING: leftover pidfiles in $pids — verify and kill before removing:"
        for f in "$pids"/*.pid; do
            pid="$(head -n 1 "$f" | tr -d '[:space:]')"
            case "$pid" in
              ''|*[!0-9]*) echo "  $(basename "$f"): empty or malformed pidfile" ;;
              *) if [ -d "/proc/$pid" ]; then
                     echo "  pid $pid: $(tr '\0' ' ' < "/proc/$pid/cmdline" | cut -c1-100)"
                 else
                     echo "  pid $pid: dead (stale pidfile)"
                 fi ;;
            esac
        done
        exit 1
    fi
    lane_data="$(lane_data_files "$worktree")"
    if [ -n "$lane_data" ]; then
        {
            echo "WARNING: lane-local credential/inventory file(s) in $worktree — refusing to remove:"
            while IFS= read -r f; do
                [ -n "$f" ] || continue
                lines="$({ awk 'END{print NR}' < "$f"; } 2>/dev/null || echo "?")"
                echo "  $f ($lines line(s))"
            done <<< "$lane_data"
            echo "These files are gitignored and would be deleted with the worktree."
            echo "Preserve them in $REPO_ROOT/data/ (keep mode 0600 on device-credentials.jsonl),"
            echo "remove the lane copy, then re-run: scripts/dev-session.sh stop $name"
            echo "session '$name' NOT stopped: its worktree and its ledger row are kept"
        } >&2
        exit 1
    fi
    git -C "$REPO_ROOT" fetch --prune origin </dev/null >/dev/null 2>&1 \
        || echo "WARNING: fetch failed — merge checks use the last-known origin/master"
    registered=no
    git -C "$REPO_ROOT" worktree list --porcelain \
        | awk -v w="$worktree" '$1=="worktree" && substr($0,10)==w{found=1} END{exit !found}' \
        && registered=yes
    if [ "$registered" = yes ]; then
        rm -rf "$worktree/target" 2>/dev/null || true
    fi
    gone=no
    if [ ! -d "$worktree" ]; then
        echo "worktree already gone"
        gone=yes
    elif git -C "$REPO_ROOT" worktree remove "$worktree" 2>/dev/null; then
        echo "worktree removed"
        gone=yes
    else
        echo "worktree kept (git refused: uncommitted work in it)"
    fi
    # `git branch -d` asks whether the branch is in the hub's HEAD, which is
    # never advanced on purpose, unless the branch's own upstream still exists
    # to vouch for it (#988). The test that matters is the one in the `if`.
    if [ -n "$branch" ] && how="$(in_master "$branch")" && [ -n "$how" ]; then
        case "$how" in content) how="its changes are in origin/master" ;; *) how="merged into origin/master" ;; esac
        git -C "$REPO_ROOT" branch -D "$branch" 2>/dev/null \
            && echo "branch $branch deleted ($how)" \
            || echo "branch $branch kept (git refused: checked out somewhere?)"
    elif [ -n "$branch" ]; then
        echo "branch $branch kept (not merged into origin/master)"
    fi
    git -C "$REPO_ROOT" worktree prune
    # An unmerged branch whose remote is gone may hold someone's unpushed
    # work — report it, never destroy it. Only merged-gone branches are
    # safe to batch-delete.
    git -C "$REPO_ROOT" for-each-ref \
        --format='%(refname:short) %(upstream:track)' refs/heads \
        | awk '$2 == "[gone]" {print $1}' \
        | while IFS= read -r br; do
            if how="$(in_master "$br")" && [ -n "$how" ]; then
                case "$how" in content) why="its changes are in origin/master" ;; *) why=merged ;; esac
                git -C "$REPO_ROOT" branch -D "$br" >/dev/null 2>&1 \
                    && echo "branch $br deleted ($why, remote gone)" \
                    || echo "branch $br kept (git refused: checked out somewhere?)"
            else
                echo "branch $br kept (remote gone, not merged into origin/master)"
            fi
          done
    if [ "$gone" = no ]; then
        echo "session '$name' NOT stopped: its worktree and its ledger row are kept" >&2
        exit 1
    fi
    if dropped="$(ledger_rewrite drop "$LEDGER" session "$name")"; then
        case "$dropped" in
          1) echo "ledger: 1 row dropped for '$name'" ;;
          0) echo "ledger: no row for '$name' was there" ;;
          *) echo "ledger: $dropped rows dropped for '$name'" ;;
        esac
    else
        echo "ERROR: the worktree is gone, but the ledger row for '$name' was not dropped: remove it by hand" >&2
        exit 1
    fi
    echo "session '$name' stopped"
    ;;
  list)
    [ -f "$LEDGER" ] && cat "$LEDGER" || echo "(no active sessions)"
    ;;
  note)
    # The one way to change a lane's row. A hand edit is how the rows left
    # the form the tool used to match (#988).
    name="${1:?usage: dev-session.sh note <name> key=value [key=value ...]}"
    shift
    [ $# -gt 0 ] || { echo "usage: dev-session.sh note <name> key=value [key=value ...]" >&2; exit 2; }
    ledger_rewrite note "$LEDGER" "$name" "$@"
    ;;
  claims)
    # #1346: the pre-flight answer to "is anyone on this issue?". One command
    # reads both places a claim can live: the session ledger (rows written by
    # `start --issue`, live until `stop` drops them) and the open PRs whose
    # title or body references the issue.
    issue="${1:?usage: dev-session.sh claims <issue-number>}"
    shift
    [ $# -eq 0 ] || { echo "usage: dev-session.sh claims <issue-number>" >&2; exit 2; }
    found=0
    if [ -f "$LEDGER" ]; then
        lanes="$(python3 - "$LEDGER" "$issue" <<'PY'
import json, sys
path, issue = sys.argv[1], sys.argv[2]
try:
    rows = [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()]
except OSError:
    sys.exit(0)
for row in rows:
    if str(row.get("issue", "")) == issue:
        print(f"  lane {row.get('session', '?')} (worktree {row.get('worktree', '?')}, started {row.get('started', '?')})")
PY
)"
        if [ -n "$lanes" ]; then
            found=1
            echo "issue #$issue is claimed by live lane(s):"
            printf '%s\n' "$lanes"
        fi
    fi
    prs=""
    if command -v gh >/dev/null 2>&1; then
        tmp="$(mktemp)"
        if gh pr list --state open --limit 100 --json number,title,headRefName,body \
            </dev/null >"$tmp" 2>/dev/null && [ -s "$tmp" ]; then
            prs="$(python3 - "$tmp" "$issue" <<'PY'
import json, re, sys
path, issue = sys.argv[1], sys.argv[2]
try:
    prs = json.load(open(path, encoding="utf-8"))
except (OSError, ValueError):
    sys.exit(0)
pat = re.compile(r"#%s(?![0-9])" % re.escape(issue))
for pr in prs:
    if pat.search(pr.get("title", "")) or pat.search(pr.get("body", "") or ""):
        print(f"  PR #{pr.get('number', '?')} {pr.get('title', '')} [{pr.get('headRefName', '?')}]")
PY
)"
        fi
        rm -f "$tmp"
    fi
    if [ -n "$prs" ]; then
        found=1
        echo "issue #$issue is referenced by open PR(s):"
        printf '%s\n' "$prs"
    fi
    if [ "$found" = 0 ]; then
        echo "issue #$issue is unclaimed: no live ledger row, no open PR references it"
    fi
    if [ -z "$prs" ] && ! command -v gh >/dev/null 2>&1; then
        echo "(gh unavailable: the open-PR half of the check was skipped)" >&2
    fi
    ;;
  sweep)
    # Worktree reaper (AGENTS.md "Worktree lifecycle and disk reaping"):
    # retire merged lanes, reclaim target/ from idle ones, never touch
    # dirty or unpushed work. Dry-run by default; --apply acts.
    apply=0; idle_days=4; pressure=0; filter=()
    while [ $# -gt 0 ]; do
      case "$1" in
        --apply) apply=1 ;;
        --days) idle_days="${2:?--days needs a number}"; shift ;;
        --pressure) apply=1; idle_days=0; pressure=1 ;;
        -*) echo "unknown option: $1" >&2; exit 1 ;;
        *) filter+=("$1") ;;
      esac
      shift
    done
    now=$(date +%s)
    git -C "$REPO_ROOT" fetch origin master </dev/null >/dev/null 2>&1 \
        || echo "WARNING: fetch failed — MERGED classification uses the last-known origin/master"
    hub="$(git -C "$REPO_ROOT" worktree list --porcelain \
        | awk '$1=="worktree"{print substr($0,10); exit}')"
    current="$(git -C "$INVOKE_ROOT" rev-parse --show-toplevel 2>/dev/null || true)"
    # One lookup for all open PRs: "branch|updatedAt|number". gh failure
    # degrades to "unknown PR state" — sweep then never reaps.
    pr_map="$(gh pr list -R Amperstrand/conwrt --state open </dev/null \
        --json headRefName,updatedAt,number --limit 200 2>/dev/null \
        | python3 -c '
import json, sys
for pr in json.load(sys.stdin):
    print(pr["headRefName"] + "|" + pr["updatedAt"] + "|" + str(pr["number"]))
' || true)"
    remote_branches="$(git -C "$REPO_ROOT" for-each-ref \
        --format='%(refname:short)' refs/remotes/origin)"

    matches_filter() { # name (conwrt-<session> or <session>)
      [ ${#filter[@]} -eq 0 ] && return 0
      local n; for n in "${filter[@]}"; do
        [ "$n" = "$1" ] || [ "conwrt-$n" = "$1" ] && return 0
      done; return 1
    }

    printf '%-22s %-38s %-16s %10s  %s\n' \
        WORKTREE BRANCH STATE TARGET-MB ACTION
    git -C "$REPO_ROOT" worktree list --porcelain \
      | awk '$1=="worktree"{print substr($0,10)}' \
      | while IFS= read -r wt; do
        name="$(basename "$wt")"
        matches_filter "$name" || continue
        branch="$(git -C "$REPO_ROOT" worktree list --porcelain \
            | awk -v w="$wt" '$1=="worktree"{p=substr($0,10)} $1=="branch" && p==w{print substr($2,12); exit}')"
        mb=0
        [ -d "$wt" ] && mb=$(du -sm "$wt/target" 2>/dev/null | cut -f1 || echo 0)
        if [ ! -d "$wt" ]; then
            state=PRUNABLE; action="prune registration, drop the ledger row"
            if [ "$apply" = 1 ]; then
                git -C "$REPO_ROOT" worktree prune
                ledger_drop_worktree "$wt"
            fi
        elif [ -z "$branch" ]; then
            state=DETACHED; action="report only"
        elif [ "$wt" = "$hub" ]; then
            state=HUB; action="report only"
        elif ! status_out="$(git -C "$wt" status --porcelain 2>/dev/null)"; then
            state=UNKNOWN; action="PROTECTED (git status failed)"
        elif [ -n "$status_out" ]; then
            state=DIRTY; action="PROTECTED (uncommitted work)"
        elif [ "$branch" = "master" ] || [ "$(git -C "$REPO_ROOT" rev-parse "$branch" 2>/dev/null)" = "$(git -C "$REPO_ROOT" rev-parse origin/master 2>/dev/null)" ]; then
            state=NO-COMMITS; action="PROTECTED (fresh lane, no unique commits)"
        elif how="$(in_master "$branch")" && [ -n "$how" ]; then
            state=MERGED
            # The local tip may be merged while the remote branch moved on
            # with unmerged work: verify the remote head the same way.
            remote_merged=yes
            if printf '%s\n' "$remote_branches" | grep -qxF "origin/$branch"; then
                git -C "$REPO_ROOT" fetch origin "$branch" </dev/null >/dev/null 2>&1 || true
                remote_how="$(in_master "origin/$branch")"
                [ -n "$remote_how" ] || remote_merged=no
            fi
            if [ "$remote_merged" = no ]; then
                action="report only (remote branch ahead of merged local tip)"
            elif compgen -G "$(pid_dir "$(lane_session "$wt")")/*.pid" >/dev/null; then
                action="PROTECTED (leftover pidfiles — run stop)"
            elif [ -n "$(lane_data_files "$wt")" ]; then
                action="PROTECTED (lane-local credentials/inventory — run stop)"
            else
                action="retire (remove worktree + branch)"
                retired=0
                if [ "$apply" = 1 ] && [ "$wt" != "$current" ]; then
                    rm -rf "$wt/target" 2>/dev/null || true
                    git -C "$wt" clean -qfdx 2>/dev/null || true
                    # No --force: git re-checks cleanliness atomically at
                    # removal time, so files created after our status check
                    # abort the retirement instead of being deleted.
                    if git -C "$REPO_ROOT" worktree remove "$wt" 2>/dev/null; then
                        retired=1
                        # The worktree and the branch are two outcomes (#988):
                        # `-d` asks the hub's HEAD, which is never advanced; the
                        # `in_master` test above is the one that matters.
                        if git -C "$REPO_ROOT" branch -D "$branch" 2>/dev/null; then
                            action="RETIRED (worktree removed, branch deleted)"
                        else
                            action="RETIRED (worktree removed; branch kept: git refused)"
                        fi
                    else
                        action="retire FAILED (worktree kept: manual review)"
                    fi
                elif [ "$apply" = 1 ]; then
                    action="skip (current worktree)"
                fi
                if [ "$retired" = 1 ]; then
                    ledger_drop_worktree "$wt"
                fi
            fi
        elif ! printf '%s\n' "$remote_branches" | grep -qxF "origin/$branch"; then
            state=UNPUSHED; action="PROTECTED (branch not on remote)"
        else
            pr_line="$(printf '%s\n' "$pr_map" | awk -F'|' -v b="$branch" '$1==b{print; exit}')"
            if [ -z "$pr_line" ] && [ -z "$pr_map" ]; then
                state=UNKNOWN; action="report only (gh unavailable)"
            elif [ -z "$pr_line" ]; then
                state=NO-OPEN-PR; action="report only"
            else
                updated="$(printf '%s' "$pr_line" | cut -d'|' -f2)"
                age=$(( (now - $(date -d "$updated" +%s)) / 86400 ))
                if [ "$age" -ge "$idle_days" ]; then
                    state="IDLE-${age}d"
                    action="reap target/ (PR idle >= ${idle_days}d)"
                    if [ "$apply" = 1 ] && [ "$wt" = "$current" ]; then
                        action="skip (current worktree)"
                    elif [ "$apply" = 1 ]; then
                        rm -rf "$wt/target" 2>/dev/null || true
                        action="REAPED target/"
                    fi
                else
                    state="ACTIVE-${age}d"
                    action="leave alone"
                fi
            fi
        fi
        printf '%-22s %-38s %-16s %10s  %s\n' \
            "$name" "${branch:-—}" "$state" "$mb" "$action"
      done
    if [ "$apply" = 0 ]; then
        echo "(dry-run — pass --apply to act; --days N sets the idle threshold, default 4)"
    fi
    if [ "$pressure" = 1 ]; then
      echo "pressure mode: reaped target/ of every idle-PR lane (a resumed lane pays a rebuild, nothing more — the 2026-10-23 ENOSPC x6 runbook)"
    fi
    ;;
  *)
    sed -n '/^# Usage:/,/^set -euo pipefail/p' "${BASH_SOURCE[0]}" | sed '$d'; exit 1 ;;
esac
