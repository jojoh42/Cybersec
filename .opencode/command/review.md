---
description: Security-Review eines Pfads oder Diffs mit Werkzeugen und Gegenprüfung
agent: security-code-reviewer
---

Review $ARGUMENTS for security vulnerabilities.

1. Run the available scanners on it (semgrep, bandit for Python, gitleaks) and list their raw hits.
2. Check each hit against the code: confirmed or false positive, with a one-line reason.
3. Review the code manually for what the tools miss (access control/IDOR, business logic, auth).
4. Before reporting, re-read every finding once more and drop anything you cannot prove with file:line
   and a concrete data flow.

Write the result in German as described in your instructions.
