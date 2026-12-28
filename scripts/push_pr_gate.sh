#!/usr/bin/env bash
# push_pr_gate.sh — push a branch to the repository that OWNS the pull request,
# then prove the PR's own head is the sha that was pushed.
#
# Paid for on 2026-12-11 (conwrt#1116): `pr/nr7101-failover` existed on both
# `Amperstrand/conwrt` and `felixfelix-bot/conwrt`. `git push origin
# HEAD:pr/nr7101-failover` succeeded — exit 0, the usual "Create a pull
# request ..." hint — and updated a branch no PR reads. The PR kept reporting
# its previous head while four commits sat on the wrong remote. A fork-based PR
# is a live hazard: the org repo accepts the branch, so there is no permission
# error to catch the mistake.
#
# Gates, in this order; each one aborts before anything is pushed:
#   1. the remote named by --remote must be one this checkout knows
#   2. its URL must name an owner/repo (otherwise the remote cannot be the
#      PR's head repository and there is nothing to compare)
#   3. the PR must be OPEN — a push to a merged or closed PR's branch publishes
#      nothing
#   4. that owner/repo must BE the PR's `.head.repo.full_name`
# Then the push goes to `refs/heads/<.head.ref>` (the ref the PR reads, never
# a ref named on the command line), and `.head.sha` is read back. A push that
# printed success but did not move the PR's head is HEAD_STALE, not a success.
#
# WHAT THIS DOES NOT PROVE: that the pushed commit is the one you tested. Pin
# the sha with --ref and CI with scripts/merge_pr_gate.sh. It also cannot see
# a PR whose head repository is a *different* owner/repo that happens to be
# reachable but is not the remote you hold — it compares names, not content.
#
# Usage:
#   scripts/push_pr_gate.sh --repo OWNER/NAME --pr N --remote NAME --ref REF \
#       [--checkout DIR] [--dry-run]
#     --repo      the GitHub repository the PR lives in; every gh call names it
#     --pr        the pull request number
#     --remote    a git remote of the checkout (e.g. fork, origin)
#     --ref       the local ref (branch or sha) to publish
#     --checkout  a checkout of the repository (default: the one this script
#                 lives in)
#     --dry-run   answer the identity question and stop: no push, no branch
#
# Verdicts, one line each: PUSH_OK (the PR's head is the sha this run pushed),
# DRY_OK (--dry-run: that remote IS the PR's head repository, nothing pushed),
# HEAD_STALE (the push ran and the PR still reports another head — the wrong
# remote, or a PR that reads a fork you do not hold), READBACK_FAILED (the push
# ran, the PR's head could not be read back: read it by hand).
# Exit codes: 0 the PR head is the pushed sha; 1 HEAD_STALE; 2 usage (including
# an unknown --remote); 4 the PR is not open; 7 the remote is not the PR's head
# repository; 9 a read, a fetch or the push failed; 10 the read-back failed.
set -euo pipefail

usage() {
    echo "usage: $0 --repo OWNER/NAME --pr N --remote NAME --ref REF [--checkout DIR]${1:+ - $1}" >&2
    exit 2
}
abort() { # $1 = exit code, $2 = message
    echo "ABORT: $2" >&2
    exit "$1"
}

REPO=''
PR=''
REMOTE=''
REF=''
DRY_RUN=0
CHECKOUT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

while [ $# -gt 0 ]; do
    case "$1" in
        --repo|--pr|--remote|--ref|--checkout)
            [ $# -ge 2 ] || usage "$1 needs a value"
            case "$1" in
                --repo) REPO="$2" ;;
                --pr) PR="$2" ;;
                --remote) REMOTE="$2" ;;
                --ref) REF="$2" ;;
                --checkout) CHECKOUT="$2" ;;
            esac
            shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        *) usage "unknown arg: $1" ;;
    esac
done

case "$REPO" in
    */*/*) usage "--repo must be OWNER/NAME, got '$REPO'" ;;
    */*) ;;
    *) usage "--repo must be OWNER/NAME, got '$REPO'" ;;
esac
[[ "$PR" =~ ^[0-9]+$ ]] || usage "--pr must be a number, got '$PR'"
[[ "$REMOTE" =~ ^[A-Za-z0-9._-]+$ ]] || usage "--remote must be a remote name, got '$REMOTE'"
[ -n "$REF" ] || usage "--ref is required"
git -C "$CHECKOUT" rev-parse --is-inside-work-tree >/dev/null 2>&1 \
    || usage "--checkout is not a git checkout: $CHECKOUT"

# The URL is read from the CONFIGURED remote, not from `git remote get-url`:
# get-url applies any `url.<x>.insteadOf` rewrite, so a mirror or a local
# stand-in would be what the gate compared. Identity is the configured URL.
url="$(git -C "$CHECKOUT" config --get "remote.$REMOTE.url" 2>/dev/null)" \
    || usage "no remote named '$REMOTE' in $CHECKOUT"

# A pushurl, when set, is what git actually pushes to; if it names a different
# repository than the URL, the configured name is not the one that moves.
pushurl="$(git -C "$CHECKOUT" config --get "remote.$REMOTE.pushurl" 2>/dev/null || true)"

# owner/repo out of a URL. Anything that is not a github-shaped URL cannot be
# a PR's head repository, so it is refused rather than guessed: a wrong guess
# here is the defect this gate exists for.
slug_of() {
    printf '%s\n' "$1" | sed -n \
        -e 's#^[a-z][a-z0-9+.-]*://[^/]*/\([^/]*/[^/]*\)$#\1#p' \
        -e 's#^[^@/]*@[^:/]*:\([^/]*/[^/]*\)$#\1#p' \
        | head -n 1 | sed -e 's#\.git$##' -e 's#/$##'
}
slug="$(slug_of "$url")"
[ -n "$slug" ] || abort 7 "the URL of remote '$REMOTE' is not github-shaped, so it cannot be the PR's head repository: $url"
if [ -n "$pushurl" ]; then
    pushed_slug="$(slug_of "$pushurl")"
    [ "$pushed_slug" = "$slug" ] \
        || abort 7 "remote '$REMOTE' pushes to '$pushurl' ($pushed_slug), which is not the repository its URL names ($slug)"
fi

sha="$(git -C "$CHECKOUT" rev-parse --verify -q "$REF^{commit}")" \
    || abort 9 "cannot resolve '$REF' to a commit in $CHECKOUT"

# One read of the PR. Tab-separated, so an empty field stays an empty field.
pr_read() {
    gh api "repos/$REPO/pulls/$PR" \
        --jq '[.head.repo.full_name, .head.ref, .head.sha, .state, (.merged|tostring)] | @tsv'
}
pr_fields="$(pr_read)" || abort 9 "cannot read PR #$PR from $REPO"
IFS=$'\t' read -r pr_repo pr_ref pr_sha pr_state pr_merged <<< "$pr_fields"
[ -n "${pr_repo:-}" ] || abort 9 "the read of PR #$PR carried no head repository: '$pr_fields'"
[ -n "${pr_ref:-}" ] || abort 9 "the read of PR #$PR carried no head ref: '$pr_fields'"

if [ "${pr_state:-}" != "open" ] || [ "${pr_merged:-}" = "true" ]; then
    abort 4 "PR #$PR is ${pr_state:-unknown} (merged=${pr_merged:-unknown}); its branch publishes nothing"
fi

lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }
if [ "$(lower "$slug")" != "$(lower "$pr_repo")" ]; then
    abort 7 "REFUSED: remote '$REMOTE' is $slug, but PR #$PR is read from $pr_repo — this push would update a branch no PR reads (conwrt#1116)"
fi

# The destination is the ref the PR reads, never one named on the command line.
dest="refs/heads/$pr_ref"
echo "pre: pr=$PR head=$pr_repo:$pr_ref sha=$sha state=$pr_state"

if [ "$DRY_RUN" -eq 1 ]; then
    echo "DRY_OK: remote '$REMOTE' is $slug = the head of PR #$PR; would push $sha to $dest (nothing was pushed)"
    exit 0
fi

prc=0
git -C "$CHECKOUT" push "$REMOTE" "$sha:$dest" || prc=$?
[ "$prc" -eq 0 ] || abort 9 "the push to '$REMOTE' failed (rc=$prc)"

# Read the head back. GitHub is immediate but not free of lag; a disagreement
# is waited on briefly, and then reported — never rounded up to a yes.
back=''
for attempt in 1 2 3 4 5; do
    back="$(gh api "repos/$REPO/pulls/$PR" --jq .head.sha)" || back=''
    [ "$back" = "$sha" ] && break
    [ "$attempt" -lt 5 ] && sleep 1
done

case "$back" in
    "$sha")
        echo "PUSH_OK: PR #$PR head=$sha on $pr_repo:$pr_ref (remote $REMOTE)"
        exit 0 ;;
    '')
        echo "READBACK_FAILED: the push ran, but the head of PR #$PR could not be read back — read it by hand before trusting it (pushed $sha)"
        exit 10 ;;
    *)
        echo "HEAD_STALE: pushed $sha to $REMOTE:$pr_ref, but PR #$PR still reports head=$back"
        exit 1 ;;
esac
