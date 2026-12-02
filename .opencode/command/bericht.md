---
description: Befunde in einen Bericht nach Vorlage vorlagen/bug-report.md überführen
---

Create a German report from the findings in $ARGUMENTS (or from this conversation if no file is given).
Use the structure of `vorlagen/bug-report.md` for each finding: title, severity with justification,
affected component, description, steps to reproduce, evidence, impact, remediation, references (CWE/OWASP).
Do not invent evidence; mark anything unverified as "manuell prüfen".
Save it under `reports/` (ignored by git) and show the path.
