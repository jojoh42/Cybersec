// OpenCode-Plugin: blockiert Netzwerk-Werkzeuge gegen Ziele außerhalb des Scopes.
// Die Prüfung steckt in ../lib/scope-guard-check.js (OpenCode lädt jeden Export hier als Plugin).
import { checkCommand } from "../lib/scope-guard-check.js";

export const ScopeGuard = async ({ directory }) => ({
  "tool.execute.before": async (input, output) => {
    if (input?.tool !== "bash") return;
    const command = output?.args?.command ?? "";
    const { allowed, reason } = checkCommand(command, directory);
    if (!allowed) throw new Error(reason);
  },
});
