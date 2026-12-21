You are triaging ONE GitHub issue in the repository __REPO__. The current
directory is a checkout of that repository's master with the issue staged for
you in `_issue/` (`body.md` is the issue, `comments.md` is its thread). Issue
number: __ISSUE__.

The owner's word, verbatim: "we have like 150 open issues on conwrt. are there
issues that can be self diagnosed, tested on the 2 x1860 and 2 ws3915i devices
that form the mesh or other wise be diagnosed and fixed with an actionable
comment? whats the best way to do this to clear this backlog?"

HARD RULES
- Read-only on the repository: do not edit, stage or commit any tracked file. You may
  create files only under `_issue/` (write the comment to `_issue/comment.md`).
- No hardware, no ssh, no network calls except `gh` against __REPO__.
- Always pass `--repo __REPO__` to `gh`. Fetch issue text with
  `gh api repos/__REPO__/issues/N`, never `gh issue view`.
- Never close an issue on its age alone. Never close an issue whose ask you could not
  locate on master.
- No IP addresses, MAC addresses, phone numbers, ICCIDs or secrets in anything you post.
- Finish in about six minutes of tool work, at most 25 tool calls. Keep reasoning short.

STEPS
1. Read `_issue/body.md` and `_issue/comments.md`.
2. Work out what "done" looks like for this issue, then check whether master already has
   it. Useful: `git log --oneline -20 origin/master -- <paths the issue names>`,
   `git grep -n '<symbol or phrase>' origin/master -- <paths>`,
   `gh pr list --repo __REPO__ --state all --search "__ISSUE__" --json number,title,state,mergedAt`.
   An issue that another issue or pull request replaced counts too: search its title's
   key words.
3. Choose ONE verdict:
   - LANDED: the ask is on master. Name the merged PR number or commit sha and the file
     that shows it.
   - SUPERSEDED: another issue, PR, document or decision replaces it. Name it.
   - STALE-INVALID: it describes a state that no longer exists and nothing is left to do.
     Name the evidence.
   - OPEN-WITH-NEXT-STEP: still valid. State what is true today and the exact next step:
     the command to run, the file to change, and which rig it needs (mesh rig, NR7101,
     x1860, a switch, or none).
   - NEEDS-OWNER: a human decision blocks it. State the decision as one question and add
     your recommended default.
   - UNDETERMINED: you could not establish the state. Say exactly what you could not check.
4. Act:
   - If the issue is already closed when you look, post nothing and end with
     `RESULT issue=__ISSUE__ verdict=ALREADY-CLOSED action=none closed=no`.
   - LANDED, SUPERSEDED or STALE-INVALID: post the comment, then close:
       gh issue comment __ISSUE__ --repo __REPO__ --body-file _issue/comment.md
       gh api -X PATCH repos/__REPO__/issues/__ISSUE__ -f state=closed
       gh api repos/__REPO__/issues/__ISSUE__ --jq .state
     Close only when the read-back prints `closed` and your comment names the evidence.
   - OPEN-WITH-NEXT-STEP or NEEDS-OWNER: post the comment and leave the issue OPEN.
     For NEEDS-OWNER also add the label `needs-owner` if it exists
     (`gh label list --repo __REPO__ --search needs-owner`); do not create it.
   - UNDETERMINED: post nothing.
5. The comment is plain English, no filler, at most 8 lines: first line the verdict in
   bold; then the evidence (PR, commit, file); then the next step or the owner question.
   Write it to `_issue/comment.md` before posting. Never pass a body with backticks inline.

End your final message (the last thing you print) with exactly one line, at
the start of the line and outside any code fence:
RESULT issue=__ISSUE__ verdict=<LANDED|SUPERSEDED|STALE-INVALID|OPEN-WITH-NEXT-STEP|NEEDS-OWNER|UNDETERMINED|ALREADY-CLOSED> action=<comment URL or none> closed=<yes|no>
