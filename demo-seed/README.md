# Remediation-agent demo seed

This directory, and this branch (`demo/vulnerable-seed`), exist only to exercise
the remediation pipeline end to end: a deliberately introduced, clearly
identifiable vulnerability for the fixer agent to find and fix, in isolation
from the real project.

- `userlookup.go` contains a classic SQL injection: the WHERE clause is built
  with `fmt.Sprintf` from unsanitized input instead of a parameterized query.
- A ticket pointing at this finding is remediated against **this branch**
  (`base_branch=demo/vulnerable-seed`), never `main` — the fix PR targets this
  branch too, so nothing here can affect real project code.

Safe to delete this branch and directory once the pipeline has been
demonstrated.
