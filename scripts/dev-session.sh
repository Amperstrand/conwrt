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
#   scripts/dev-session.sh start <name> [base-ref] [--issue <n>]
#                                                     # record the issue this lane
#                                                     # is on in its ledger row, so
#                                                     # `claims` can answer "is
#                                                     # anyone on it?" (#1346);
#                                                     # warns when another live row
#                                                     # already names the issue
#   scripts/dev-session.sh claims <n>                # list the live lanes and the
#                                                     # open PRs that name issue
#                                                     # <n> — the pre-flight check
#                                                     # before starting work on it;
#                                                     # "unclaimed" only when both
#                                                     # could be read, and were empty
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
ledger_add() { # name worktree ports [issue]
    # Appends the row under the lock. For a claim (--issue) the question of
    # who else holds it is asked under the same lock: asked outside it, two
    # lanes starting together were each told the other was not there (#1346).
    # What was found is left in other_claims (rows: claim_lines reads them)
    # and other_claims_note.
    mkdir -p "$(dirname "$LEDGER")"
    local issue="" rc=0
    other_claims="" other_claims_note=""
    [ -n "${4:-}" ] && issue=",\"issue\":\"$4\""
    {
      flock 9
      # A last line without its newline — a power loss, a zero-filled tail —
      # would take the new row glued onto it, where no tool reads a row.
      if [ -s "$LEDGER" ] && [ "$(tail -c 1 "$LEDGER" | od -An -tx1 | tr -d ' \n')" != "0a" ]; then
        printf '\n' >> "$LEDGER"
      fi
      # This lane's row from an earlier start, whose worktree went without a
      # stop: replaced, not doubled. Doubled, the lane could no longer be
      # noted or stopped (two rows, one expected). That is by the path, and
      # by the name for a row made by hand at another path (#999): a lane
      # made under this name at a path that is still there stops `start`
      # before this, at git.
      if [ -e "$LEDGER" ]; then
        python3 "$HERE/dev_session_ledger.py" dropgone "$LEDGER" "$1" >/dev/null 2>&1 || true
        python3 "$HERE/dev_session_ledger.py" drop "$LEDGER" worktree "$2" >/dev/null 2>&1 || true
      fi
      if [ -n "${4:-}" ]; then
        other_claims="$(python3 "$HERE/dev_session_ledger.py" find "$LEDGER" issue "$4")" || rc=$?
        case "$rc" in
          0) ;;
          3) other_claims="" ;;
          4) other_claims_note="some lines of the ledger are not rows: another lane's claim in them would not be seen" ;;
          *) other_claims="" other_claims_note="the ledger could not be read: whether another lane holds the issue is not known" ;;
        esac
      fi
      printf '{"session":"%s","worktree":"%s","ports":"%s","started":"%s"%s}\n' \
          "$1" "$2" "${3:-}" "$(date -u +%FT%TZ)" "$issue" >> "$LEDGER"
    } 9>"$(ledger_lock)"
    echo "ledger: $LEDGER"
}

# Every rewrite but `start`'s append goes through dev_session_ledger.py, which
# matches a row by its content. Up to #988 the match was a fixed string in the
# compact form `start` writes: a row that came back from a hand edit is spaced,
# was never dropped, and the next lane read a session that no longer existed.
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ledger_rewrite() { # arguments for dev_session_ledger.py
    [ -e "$LEDGER" ] || [ "$1" = note ] || return 0 # no ledger: nothing to drop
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

# Is the branch on origin/master's own line — on its tip, or on a commit
# that was its tip? The lane added nothing, however far master moved on
# since it was cut (#1376): tip equality alone read such a lane as MERGED
# the moment master moved, and the next sweep retired a lane a live session
# was working in. A lane merged by a merge commit is off that line (it is
# the merge's second parent), and is MERGED as before. A lane whose commits
# were fast-forwarded onto master is on it too: nothing tells the two
# apart, and it is reported, not retired.
on_masters_line() { # branch -> 0 when it is
    local tip line
    tip="$(git -C "$REPO_ROOT" rev-parse --verify --quiet "$1^{commit}")" || return 1
    git -C "$REPO_ROOT" merge-base --is-ancestor "$tip" origin/master 2>/dev/null || return 1
    line="$(git -C "$REPO_ROOT" rev-list --first-parent origin/master)" || return 1
    # no `grep -q` on a pipe: under pipefail its early exit is git's SIGPIPE
    case $'\n'"$line"$'\n' in *$'\n'"$tip"$'\n'*) return 0 ;; esac
    return 1
}

# The ledger row of a worktree that is gone: the canonical form and the
# pre-#213 legacy form ($REPO_ROOT/../conwrt-<name>) recorded by older
# `start` runs. Only while the directory is still gone — sweep lists the
# worktrees before it drops rows, and a lane that starts again under that
# name in between has its directory back and its fresh row written by then
# (#1372). The helper looks at the directory under the ledger lock, where
# that fresh row is written. Prints how many rows went.
ledger_drop_worktree() { # worktree
    local legacy went rc=0
    legacy="$REPO_ROOT/../$(basename "$1")"
    went="$(ledger_rewrite dropabsent "$LEDGER" "$1" "$1" "$legacy")" || rc=$?
    if [ "$rc" != 0 ]; then
        echo "WARNING: the ledger row for $1 was not dropped (is python3 there?)" >&2
        return "$rc"
    fi
    printf '%s\n' "${went:-0}"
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
        # Lane-local operator state and evidence, all gitignored. A merged
        # lane's worktree held the only copy of its config.toml and cutover
        # evidence (2026-12-23); these must be preserved, not deleted.
        "$wt/config.toml"
        "$wt/data/cutover"
        "$wt/data/bench"
        "$wt/data/fingerprints"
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
        if [ -f "$cand" ]; then
            [ -s "$cand" ] || continue
        elif [ -d "$cand" ]; then
            [ -n "$(ls -A "$cand" 2>/dev/null)" ] || continue
        else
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

# A lane name is a branch, a directory and a ledger row: a letter or a digit
# first, then letters, digits, '.', '_' and '-'. Anything else broke the row
# it was written into, and with it note, stop and claims.
lane_name_ok() { # name
    local LC_ALL=C
    case "$1" in ''|[!A-Za-z0-9]*|*[!A-Za-z0-9._-]*) return 1 ;; esac
    return 0
}

# An issue number as the ledger stores it: digits, with or without a leading
# #, one to ten of them, and not zero. Anything else is a usage error, and
# nothing was written. The C locale is the range [0-9]: in a UTF-8 one, bash's
# case lets a fullwidth digit through the not-a-digit branch.
issue_number() { # text
    local LC_ALL=C n="${1#\#}"
    case "$n" in
      ''|*[!0-9]*|??????????*) echo "ERROR: an issue number is digits (a leading # is fine), not '$1'" >&2; return 2 ;;
    esac
    n="$((10#$n))"
    [ "$n" -ge 1 ] || { echo "ERROR: there is no issue 0" >&2; return 2; }
    echo "$n"
}

# The rows of the lanes that claim an issue, one JSON object per line, in
# claim_rows_out (#1346). Status 0 says the ledger was read — with rows or
# without; 1 that it could not be, which is not the same thing. Lines that are
# not rows are said in claim_rows_note: a claim in them would not be seen.
# A read takes no lock: a lock that cannot be taken is no reason to call a
# readable ledger unreadable.
claim_rows() { # issue
    local rc=0
    claim_rows_out="" claim_rows_note=""
    [ -e "$LEDGER" ] || return 0
    claim_rows_out="$(python3 "$HERE/dev_session_ledger.py" find "$LEDGER" issue "$1")" || rc=$?
    case "$rc" in
      0|3) return 0 ;;
      4) claim_rows_note="some lines of the ledger are not rows: a claim in them would not be seen"; return 0 ;;
      *) echo "dev-session.sh: the ledger could not be read for issue $1" >&2; claim_rows_out=""; return 1 ;;
    esac
}

# The claim rows on stdin, one lane per line, with where to find the lane.
# The session named first is left out: a lane that resumes its own claim is
# not warned about itself. A row is printed as one line whatever it holds.
claim_lines() { # [session]; rows on stdin
    python3 -c '
import json, os, sys


def one(text):
    """One line of it: no control character, no override, no fold."""
    return " ".join("".join(c if c.isprintable() else " " for c in str(text)).split())


skip = sys.argv[1] if len(sys.argv) > 1 else None
for line in sys.stdin:
    if not line.strip():
        continue
    row = json.loads(line)
    session = row.get("session")
    if skip is not None and session == skip:
        continue
    session = "?" if session is None else one(session)
    wt = row.get("worktree")
    wt = "?" if wt is None else one(wt)
    gone = " [worktree gone: a stale claim?]" if wt != "?" and not os.path.isdir(wt) else ""
    pr = row.get("pr")
    pr = "" if pr is None else ", pr " + ("#" + str(pr) if str(pr).isdigit() else one(pr))
    started = row.get("started")
    started = "?" if started is None else one(started)
    print("  lane {} (worktree {}, started {}{}){}".format(session, wt, started, pr, gone))
' "$@"
}

# The open PRs that name an issue, from `gh pr list --json number,title,
# headRefName,author,body` on stdin, one per line, with where each names it.
# `#5`, `GH-5` and the `issues/5` path of this repository name it; a number
# without the # is a count, a port, a version, and another repository's #5 is
# another issue: none of them does. The lane's branch often carries the
# number (claims-1346/feat): a weaker sign, said as such. Whatever a title,
# a branch or an author login holds, one PR is one line of output. Status 4
# says the list came back as long as the limit it was asked for, so there may
# be more that were not looked at; 2 that what came back is not the list.
pr_references() { # issue limit
    python3 -c '
import json, re, sys
sys.stdout.reconfigure(errors="replace")
n, limit = sys.argv[1], int(sys.argv[2])


def one(text):
    """One line of it: no control character, no override, no fold."""
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())


after = r"(?![0-9A-Za-z_])"  # as GitHub links it: the number ends at a word
names = re.compile("|".join([
    r"(?<![0-9A-Za-z&#])#" + n + after,
    r"(?:(?<![A-Za-z0-9_-])Amperstrand/conwrt|(?<![A-Za-z0-9_./-])conwrt)#" + n + after,
    r"(?<![0-9A-Za-z])GH-" + n + after,
    r"(?:(?<![A-Za-z0-9_-])Amperstrand/conwrt|(?<![A-Za-z0-9_./-])conwrt)/issues/" + n + after,
    r"(?<![A-Za-z0-9_./-])issues/" + n + after]), re.I)
branch = re.compile(r"(?<![0-9A-Za-z])" + n + r"(?![0-9A-Za-z])", re.I)
try:
    prs = json.load(sys.stdin)
except ValueError:
    sys.exit(2)
if not isinstance(prs, list):
    sys.exit(2)
for pr in prs:
    if not isinstance(pr, dict):
        sys.exit(2)
    where = []
    for part in ("title", "body"):
        text = pr.get(part)
        if text is None:
            continue
        if not isinstance(text, str):
            sys.exit(2)
        if names.search(text):
            where.append(part)
    head = pr.get("headRefName")
    if head is not None and not isinstance(head, str):
        sys.exit(2)
    number = pr.get("number")
    if not isinstance(number, int) or isinstance(number, bool):
        sys.exit(2)
    if not where and head and branch.search(head):
        where.append("branch")
    if not where:
        continue
    author = pr.get("author")
    login = author.get("login") if isinstance(author, dict) else None
    who = one(login) if isinstance(login, str) and login else "?"
    title = one(pr.get("title") or "")
    print("  PR #{} {} [{}] ({}; in {})".format(number, title, one(head) if head else "?", who, " and ".join(where)))
sys.exit(4 if len(prs) >= limit else 0)
' "$@"
}

case "$cmd" in
  start)
    name="${1:?usage: dev-session.sh start <name> [base-ref] [--issue <n>]}"
    shift
    issue="" base="" base_set=0
    while [ $# -gt 0 ]; do
      case "$1" in
        --issue)
          [ -z "$issue" ] || { echo "ERROR: one --issue per lane; usage: dev-session.sh start <name> [base-ref] [--issue <n>]" >&2; exit 2; }
          { [ $# -ge 2 ] && [ -n "${2:-}" ]; } || { echo "ERROR: --issue needs an issue number" >&2; exit 2; }
          issue="$2"; shift 2 ;;
        -*) echo "ERROR: unknown option: $1 (usage: dev-session.sh start <name> [base-ref] [--issue <n>])" >&2; exit 2 ;;
        *)
          [ "$base_set" = 0 ] || { echo "ERROR: one base-ref only (already have '$base', got '$1')" >&2; exit 2; }
          base="$1"; base_set=1; shift ;;
      esac
    done
    base="${base:-origin/master}"
    if ! lane_name_ok "$name"; then
      echo "ERROR: a lane name starts with a letter or digit and goes on with letters, digits, '.', '_' and '-' — it is a branch, a directory and a ledger row: not '$name'" >&2
      exit 2
    fi
    if [ -n "$issue" ]; then
      issue="$(issue_number "$issue")" || exit $?
    fi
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
    ledger_add "$name" "$worktree" "" "$issue"
    # #1346: an issue carried no claim — the only trace that a lane was on it
    # was its PR, and only once the PR existed. `start --issue <n>` records
    # the claim in the lane's row so `claims <n>` can answer "is anyone on
    # it?". A lane that already holds it is said here, once this lane exists:
    # a warning, never a refusal — which lane backs off is not the tool's to
    # decide. The other lanes were read under the lock this row was written in.
    if [ -n "$issue" ]; then
        taken="$(printf '%s\n' "$other_claims" | claim_lines "$name")"
        if [ -n "$taken" ]; then
            echo "WARNING: issue #$issue is also claimed by live lane(s):" >&2
            printf '%s\n' "$taken" >&2
            echo "  coordinate before starting work on it (AGENTS.md rule 4)." >&2
        fi
        if [ -n "$other_claims_note" ]; then
            echo "WARNING: $other_claims_note" >&2
        fi
        issue_note="issue:    #$issue — in the ledger row; scripts/dev-session.sh claims $issue says who else holds it"
    else
        issue_note="issue:    none claimed — work that answers an issue claims it: start <name> --issue <n>"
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
$issue_note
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
      *) echo "ERROR: session '$name' not stopped: the ledger does not say where its lane is (one row expected, and a ledger that can be read; see any line above)" >&2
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
            echo "WARNING: lane-local credential/inventory/config/evidence in $worktree — refusing to remove:"
            while IFS= read -r f; do
                [ -n "$f" ] || continue
                if [ -d "$f" ]; then
                    echo "  $f ($(find "$f" -type f 2>/dev/null | wc -l | tr -d ' ') file(s), directory)"
                else
                    lines="$({ awk 'END{print NR}' < "$f"; } 2>/dev/null || echo "?")"
                    echo "  $f ($lines line(s))"
                fi
            done <<< "$lane_data"
            echo "These files are gitignored and would be deleted with the worktree."
            echo "Preserve data/ files in $REPO_ROOT/data/ (keep mode 0600 on device-credentials.jsonl),"
            echo "and config.toml somewhere outside the lane (or remove it if it is only a copy),"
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
    if [ ! -e "$LEDGER" ]; then echo "(no active sessions)"; else cat "$LEDGER"; fi
    ;;
  note)
    # The one way to change a lane's row. A hand edit is how the rows left
    # the form the tool used to match (#988).
    name="${1:?usage: dev-session.sh note <name> key=value [key=value ...]}"
    shift
    [ $# -gt 0 ] || { echo "usage: dev-session.sh note <name> key=value [key=value ...]" >&2; exit 2; }
    args=()
    for arg in "$@"; do
      case "$arg" in
        issue=?*) value="$(issue_number "${arg#issue=}")" || exit $?; arg="issue=$value" ;;
      esac
      args+=("$arg")
    done
    ledger_rewrite note "$LEDGER" "$name" "${args[@]}"
    ;;
  claims)
    # #1346: the pre-flight answer to "is anyone on this issue?". One command
    # reads both places a claim can live: the session ledger (rows written by
    # `start --issue`, live until `stop` drops them) and the open PRs that
    # name the issue. Each half says what it found, what it did not find, or
    # that it could not look: a lookup that failed is not an answer of none,
    # and "unclaimed" is said only when both halves were read and were empty.
    [ $# -eq 1 ] || { echo "usage: dev-session.sh claims <issue-number>" >&2; exit 2; }
    issue="$(issue_number "$1")" || exit $?
    lanes="" lanes_note="" pr_lines="" prs_note=""
    if claim_rows "$issue"; then
        lanes="$(printf '%s\n' "$claim_rows_out" | claim_lines)"
        n_lanes="$(printf '%s\n' "$lanes" | grep -c '[^[:space:]]' || true)"
        if [ -n "$claim_rows_note" ]; then
            lanes_note="  (live lanes may be missing: $claim_rows_note)"
        fi
    else
        n_lanes=unknown
        lanes_note="  (live lanes unknown: the ledger could not be read)"
    fi
    limit=200 pr_rc=0
    if command -v gh >/dev/null 2>&1; then
        prs="$(gh pr list -R Amperstrand/conwrt --state open --limit $limit </dev/null \
            --json number,title,headRefName,author,body 2>/dev/null)" || prs=""
        if [ -n "$prs" ]; then
            pr_lines="$(printf '%s' "$prs" | pr_references "$issue" "$limit")" || pr_rc=$?
        else
            pr_rc=1
        fi
    else
        pr_rc=3
    fi
    case "$pr_rc" in
      0|4)
        n_prs="$(printf '%s\n' "$pr_lines" | grep -c '[^[:space:]]' || true)"
        if [ "$pr_rc" = 4 ]; then
            prs_note="  (open PRs may be missing: the list came back at the limit of $limit)"
        fi ;;
      3)
        n_prs=unknown
        echo "(gh unavailable: the open-PR half of the check was skipped)" >&2 ;;
      *)
        n_prs=unknown
        prs_note="  (open PRs unknown: gh pr list did not answer — look by hand)" ;;
    esac
    if [ "$n_lanes" != unknown ] && [ "$n_lanes" != 0 ]; then
        echo "issue #$issue is claimed by live lane(s):"
        printf '%s\n' "$lanes"
    fi
    if [ -n "$lanes_note" ]; then
        printf '%s\n' "$lanes_note"
    fi
    if [ "$n_prs" != unknown ] && [ "$n_prs" != 0 ]; then
        echo "issue #$issue is referenced by open PR(s):"
        printf '%s\n' "$pr_lines"
    fi
    if [ -n "$prs_note" ]; then
        printf '%s\n' "$prs_note"
    fi
    if [ "$n_lanes" = 0 ] && [ "$n_prs" = 0 ] && [ -z "$lanes_note" ] && [ -z "$prs_note" ]; then
        echo "issue #$issue is unclaimed: no live ledger row, no open PR references it"
        echo "claim it: scripts/dev-session.sh start <name> --issue $issue"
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
                rows_gone="$(ledger_drop_worktree "$wt")" || true
                if [ "${rows_gone:-0}" = "0" ] && [ -d "$wt" ]; then
                    action="registration pruned; ledger row kept — the lane started again while sweeping"
                fi
            fi
        elif [ -z "$branch" ]; then
            state=DETACHED; action="report only"
        elif [ "$wt" = "$hub" ]; then
            state=HUB; action="report only"
        elif ! status_out="$(git -C "$wt" status --porcelain 2>/dev/null)"; then
            state=UNKNOWN; action="PROTECTED (git status failed)"
        elif [ -n "$status_out" ]; then
            state=DIRTY; action="PROTECTED (uncommitted work)"
        elif [ "$branch" = "master" ] || on_masters_line "$branch"; then
            state=NO-COMMITS; action="PROTECTED (no commits of its own: on origin/master's own line, however far master moved on)"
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
                action="PROTECTED (lane-local credentials/inventory/config/evidence — run stop)"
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
                    rows_gone="$(ledger_drop_worktree "$wt")" || true
                    if [ "${rows_gone:-0}" = "0" ] && [ -d "$wt" ]; then
                        action="$action; ledger row kept — the lane started again while sweeping"
                    fi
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
