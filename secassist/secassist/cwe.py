"""Kategorie-Check für Befunde.

Kleine lokale Modelle beschreiben eine Lücke oft richtig ("SQL Injection"), wählen aber eine unpassende
Kategorie (z. B. "Broken Access Control"). Gemessen mit secbench (Repo Heimserver) bringt eine Korrektur
anhand der eigenen Beschreibung deutlich mehr korrekte Zuordnungen. Hier wird die Kategorie nicht still
überschrieben, sondern die aus der Beschreibung abgeleitete CWE vorangestellt und das Original behalten.
"""
from __future__ import annotations

import re

# (CWE, Bezeichnung, Schlüsselwörter) – spezifischere Klassen zuerst.
CLASSES: list[tuple[str, str, tuple[str, ...]]] = [
    ("CWE-943", "NoSQL-Injection", ("nosql",)),
    ("CWE-89", "SQL-Injection", ("sql injection", "sql-injection", "sqli", "sql-injektion", "sql injektion",
                                 "sql-einschleusung")),
    ("CWE-1336", "Template-Injection", ("template injection", "template-injection", "ssti")),
    ("CWE-611", "XXE", ("xxe", "external entit", "externe entit")),
    ("CWE-918", "SSRF", ("ssrf", "server-side request forgery", "server side request forgery")),
    ("CWE-502", "Unsichere Deserialisierung", ("deserializ", "deserialis", "pickle")),
    ("CWE-78", "OS Command Injection", ("os command", "command injection", "command-injection",
                                         "befehlsinjektion", "kommandoinjektion", "call 'system'", "sxpg")),
    ("CWE-94", "Code-Injection", ("code injection", "code-injection", "codeinjektion", "eval injection",
                                  "generate subroutine pool", "insert report")),
    ("CWE-22", "Path Traversal", ("path traversal", "directory traversal", "path-traversal")),
    ("CWE-79", "Cross-Site Scripting", ("cross-site scripting", "cross site scripting", "xss")),
    ("CWE-601", "Open Redirect", ("open redirect", "offene weiterleitung")),
    ("CWE-639", "IDOR", ("idor", "insecure direct object", "direct object reference")),
    ("CWE-862", "Fehlende Autorisierung", ("missing authorization", "fehlende berechtigung",
                                           "fehlende autorisierung", "authority-check", "authority check")),
    ("CWE-798", "Zugangsdaten im Code", ("hard-coded", "hardcoded", "hard coded", "hartkodiert", "fest codiert",
                                         "fest einprogrammiert")),
    ("CWE-532", "Sensible Daten im Log", ("sensitive information in log", "message processing log",
                                           "sensible daten im log")),
]

COMPATIBLE = {
    "CWE-89": {"CWE-89", "CWE-943", "CWE-564"},
    "CWE-78": {"CWE-78", "CWE-77"},
    "CWE-94": {"CWE-94", "CWE-95"},
    "CWE-22": {"CWE-22", "CWE-23", "CWE-36", "CWE-73"},
    "CWE-639": {"CWE-639", "CWE-284", "CWE-285", "CWE-862", "CWE-863"},
    "CWE-862": {"CWE-862", "CWE-284", "CWE-285", "CWE-863"},
    "CWE-798": {"CWE-798", "CWE-259", "CWE-321"},
}


def classify(text: str) -> tuple[str, str] | None:
    t = text.lower()
    for cwe, name, words in CLASSES:
        if any(re.search(r"(?<![a-z])" + re.escape(w), t) for w in words):
            return cwe, name
    return None


def check_category(category: str, title: str, description: str) -> str:
    """Gibt die Kategorie zurück – mit vorangestellter CWE, wenn sie der Beschreibung widerspricht."""
    found = classify(f"{title} {description}")
    if not found:
        return category
    cwe, name = found
    mentioned = set(re.findall(r"CWE-\d+", category.upper().replace(" ", "-")))
    if mentioned & COMPATIBLE.get(cwe, {cwe}):
        return category
    return f"{cwe} {name} (aus der Beschreibung abgeleitet; Modell: {category})"
