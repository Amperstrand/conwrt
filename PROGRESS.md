# PR957 bounded recovery
- Recovered existing isolated worktree; no prior gate edits found. Other worktrees untouched.
- Fetched PR head 6c094a1ee9a946e70015a772255c77a1a8592772 and base ea85e1e7f911c50a1dbd2a2434efb9ab385312c7.
- Scope: reset state parsing, missing/failed measurement rejection, external G3 authorization disabled.
- Offline regression tests first; no hardware or paid operations permitted. PR968 untouched.
- RED captured (20F/28P), fixes applied, 48 passed, ruff/shellcheck clean.
- REPORT.md written; committing and pushing to fork PR957 branch next.
