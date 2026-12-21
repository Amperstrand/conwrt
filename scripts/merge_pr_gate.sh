#!/usr/bin/env bash
# merge_pr_gate.sh — merge ONE pull request by squash with its head pinned,
# then prove master's tree is the merge of that head.
#
# Gates, in this order; each one aborts before anything is merged:
#   1. --local-ref, when given: that local ref must hold the expected head
#   2. the PR's head on GitHub must be the expected head
#   3. CI: every check-run on the pinned head is complete and green
#      (success, or skipped/neutral for path-filtered legs), every page of
#      them. Zero check-runs is NOT green: an unknown commit answers with
#      none. Paid for on 2026-12-11 — a merge went through on local-gate
#      evidence alone while CI's legs ran a broader selection than the local
#      gate. A read that fails is not a tally either: it aborts.
#   4. a trial merge of the head into master must be clean
# Then `gh pr merge --squash --match-head-commit`, the PR is read back, and
# master's tree is compared with the trial merge's tree.
#
# Usage:
#   scripts/merge_pr_gate.sh --repo OWNER/NAME --pr N --head SHA \
#       [--local-ref REF] [--checkout DIR]
#     --repo       the GitHub repository; every gh call names it
#     --pr         the pull request number
#     --head       the full sha the gates ran on; the merge is pinned to it
#     --local-ref  a local ref that must hold the same sha (not checked when
#                  absent)
#     --checkout   a checkout of the repository, only fetched from (default:
#                  the one this script lives in)
#
# Verdicts, one line each: TREE_OK (the PR is merged and master is exactly the
# merge of the gated head), TREE_MOVED (the PR is merged and a sibling landed
# under it: verify by content), NOT_MERGED (GitHub's read-back says the PR is
# not merged, whatever else moved master) and READBACK_FAILED (the merge was
# requested, but the PR's state could not be read back: read it by hand before
# trusting master).
# Exit codes: 0 merged and proven; 1 not merged; 2 usage; 5 CI not green;
# 6 trial merge conflicts; 7 the remote head is not the expected one; 8 the
# local ref is not the expected one; 9 a fetch or an API read failed; 10 the
# read-back after the merge failed.
set -euo pipefail

usage() {
    echo "usage: $0 --repo OWNER/NAME --pr N --head SHA [--local-ref REF] [--checkout DIR]${1:+ - $1}" >&2
    exit 2
}
abort() { # $1 = exit code, $2 = message
    echo "ABORT: $2" >&2
    exit "$1"
}

REPO=''
PR=''
SHA=''
LOCAL_REF=''
CHECKOUT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

while [ $# -gt 0 ]; do
    case "$1" in
        --repo|--pr|--head|--local-ref|--checkout)
            [ $# -ge 2 ] || usage "$1 needs a value"
            case "$1" in
                --repo) REPO="$2" ;;
                --pr) PR="$2" ;;
                --head) SHA="$2" ;;
                --local-ref) LOCAL_REF="$2" ;;
                --checkout) CHECKOUT="$2" ;;
            esac
            shift 2 ;;
        *) usage "unknown arg: $1" ;;
    esac
done

case "$REPO" in
    */*) ;;
    *) usage "--repo must be OWNER/NAME, got '$REPO'" ;;
esac
[[ "$PR" =~ ^[0-9]+$ ]] || usage "--pr must be a number, got '$PR'"
[[ "$SHA" =~ ^[0-9a-f]{40}$ ]] || usage "--head must be a full 40-hex sha, got '$SHA'"
git -C "$CHECKOUT" rev-parse --is-inside-work-tree >/dev/null 2>&1 \
    || usage "--checkout is not a git checkout: $CHECKOUT"

cd "$CHECKOUT" || exit 9
git fetch -q origin master || abort 9 "cannot fetch origin/master in $CHECKOUT"
# The head's objects, without a local ref: GitHub serves every PR head there.
git fetch -q origin "refs/pull/$PR/head" \
    || abort 9 "cannot fetch refs/pull/$PR/head from origin"

if [ -n "$LOCAL_REF" ]; then
    cur="$(git rev-parse --verify -q "$LOCAL_REF" || true)"
    [ "$cur" = "$SHA" ] || abort 8 "local ref $LOCAL_REF holds ${cur:-nothing}, expected $SHA"
fi

remote="$(gh api "repos/$REPO/pulls/$PR" --jq .head.sha)" \
    || abort 9 "cannot read PR #$PR from $REPO"
[ "$remote" = "$SHA" ] || abort 7 "remote head $remote != $SHA"

# CI gate. Two numbers per page of check-runs: how many, and how many are not
# green (not complete, or a conclusion other than success/skipped/neutral).
# A full page means there may be more: the count is not final until a short one.
total=0
bad=0
page=1
while :; do
    out="$(gh api "repos/$REPO/commits/$SHA/check-runs?per_page=100&page=$page" \
        --jq '(.check_runs|length), ([.check_runs[] | select(.status!="completed" or (.conclusion!="success" and .conclusion!="skipped" and .conclusion!="neutral"))] | length)')" \
        || abort 9 "cannot read the check-runs of $SHA (page $page) from $REPO"
    { read -r count || true; read -r badcount || true; } <<< "$out"
    [[ "${count:-}" =~ ^[0-9]+$ && "${badcount:-}" =~ ^[0-9]+$ ]] \
        || abort 9 "unreadable check-run tally for $SHA (page $page): '$out'"
    total=$((total + count))
    bad=$((bad + badcount))
    [ "$count" -lt 100 ] && break
    page=$((page + 1))
done
if [ "$total" -lt 1 ] || [ "$bad" != "0" ]; then
    abort 5 "CI not green on $SHA (check-runs=$total not-green=$bad)"
fi

before="$(git rev-parse origin/master)"
expected_tree="$(git merge-tree --write-tree "$before" "$SHA")" && rc=0 || rc=$?
[ "$rc" -eq 0 ] || abort 6 "trial merge conflicts (rc=$rc): master=$before head=$SHA"
echo "pre: master=$before expected_tree=$expected_tree"

gh pr merge "$PR" --repo "$REPO" --squash --match-head-commit "$SHA" && mrc=0 || mrc=$?
echo "merge rc=$mrc"

# The read-back decides what the tree comparison below can claim.
rrc=0
rb="$(gh api "repos/$REPO/pulls/$PR" \
    --jq '"merged=\(.merged)", "state=\(.state) merged_at=\(.merged_at) merge_commit=\(.merge_commit_sha) merged_by=\(.merged_by.login)"')" \
    || rrc=$?
[ -n "$rb" ] && printf '%s\n' "$rb"
merged="$(printf '%s\n' "$rb" | sed -n 's/^merged=//p' | head -n 1)"

git fetch -q origin master || abort 9 "the merge was requested (rc=$mrc), but origin/master cannot be fetched to prove the tree"
after="$(git rev-parse origin/master)"
tree="$(git rev-parse "origin/master^{tree}")"
echo "post: master=$after tree=$tree"
git log --oneline -3 origin/master

case "$merged" in
    true)
        if [ "$tree" = "$expected_tree" ]; then
            echo "TREE_OK: master is exactly the merge of the gated head"
            exit 0
        fi
        echo "TREE_MOVED: a sibling landed under the merge (master=$after, tree $tree != $expected_tree) - verify by content"
        exit 0 ;;
    false)
        echo "NOT_MERGED: GitHub says PR #$PR is not merged (merge rc=$mrc, master=$after)"
        exit 1 ;;
    *)
        echo "READBACK_FAILED: merge rc=$mrc, but the state of PR #$PR could not be read back (rc=$rrc) - read it by hand before trusting master (master=$after tree=$tree)"
        exit 10 ;;
esac
