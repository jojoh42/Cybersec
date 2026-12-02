// Hilfsfunktion für das OpenCode-Plugin scope-guard: blockiert Netzwerk-Werkzeuge (nmap, curl, nuclei, …) gegen Ziele außerhalb des Scopes.
// Nutzt denselben Prüfer wie Claude Code: .claude/hooks/scope_guard.py (Scope aus $SECASSIST_SCOPE
// oder .claude/scope.yaml). Im Zweifel wird blockiert ("fail closed").
import { spawnSync } from "node:child_process";
import path from "node:path";

export function checkCommand(command, projectDir, env = process.env) {
  const script = path.join(projectDir, ".claude", "hooks", "scope_guard.py");
  const res = spawnSync(env.SCOPE_GUARD_PYTHON || "python3", [script], {
    input: JSON.stringify({ tool_name: "Bash", tool_input: { command } }),
    env: { ...env, CLAUDE_PROJECT_DIR: projectDir },
    encoding: "utf8",
    timeout: 30000,
  });
  if (res.error) {
    return { allowed: false, reason: `scope_guard nicht ausführbar: ${res.error.message}` };
  }
  if (res.status === 0) return { allowed: true, reason: "" };
  return { allowed: false, reason: (res.stderr || "scope_guard: blockiert").trim() };
}
