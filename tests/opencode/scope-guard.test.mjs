// Tests für das OpenCode-Scope-Guard-Plugin:  node --test tests/opencode/
// Optional SCOPE_GUARD_PYTHON auf ein Python mit PyYAML setzen.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { checkCommand } from "../../.opencode/lib/scope-guard-check.js";
import { ScopeGuard } from "../../.opencode/plugin/scope-guard.js";

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

function envWithScope(scopeFile) {
  const env = { ...process.env };
  delete env.SECASSIST_SCOPE;
  if (scopeFile) env.SECASSIST_SCOPE = scopeFile;
  return env;
}

function writeScope() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "scope-"));
  const file = path.join(dir, "scope.yaml");
  fs.writeFileSync(file, [
    'engagement: "Test"', 'client: "intern"', 'authorized_by: "Test"', "valid_until: 2099-12-31",
    "targets:", "  hosts:", "    - staging.example.com",
  ].join("\n"));
  return file;
}

test("harmlose Befehle sind erlaubt", () => {
  assert.equal(checkCommand("ls -la && git status", repo, envWithScope()).allowed, true);
});

test("Netzwerk-Werkzeug ohne Scope-Datei wird blockiert", () => {
  const env = envWithScope(path.join(os.tmpdir(), "gibt-es-nicht.yaml"));
  const res = checkCommand("curl -sI https://example.org", repo, env);
  assert.equal(res.allowed, false);
  assert.match(res.reason, /Scope-Datei/);
});

test("Ziel im Scope erlaubt, außerhalb blockiert", () => {
  const env = envWithScope(writeScope());
  assert.equal(checkCommand("curl -sI https://staging.example.com", repo, env).allowed, true);
  const res = checkCommand("nmap -sV 8.8.8.8", repo, env);
  assert.equal(res.allowed, false);
  assert.match(res.reason, /nicht freigegeben/);
});

test("Plugin-Hook wirft bei blockierten Befehlen und ignoriert andere Werkzeuge", async () => {
  const old = process.env.SECASSIST_SCOPE;
  process.env.SECASSIST_SCOPE = path.join(os.tmpdir(), "gibt-es-nicht.yaml");
  try {
    const hooks = await ScopeGuard({ directory: repo });
    const before = hooks["tool.execute.before"];
    await assert.rejects(before({ tool: "bash" }, { args: { command: "nuclei -u https://x.example" } }),
      /scope_guard/);
    await before({ tool: "read" }, { args: { filePath: "README.md" } });
    await before({ tool: "bash" }, { args: { command: "pytest -q" } });
  } finally {
    if (old === undefined) delete process.env.SECASSIST_SCOPE; else process.env.SECASSIST_SCOPE = old;
  }
});

test("fehlendes Python blockiert (fail closed)", () => {
  const env = { ...envWithScope(), SCOPE_GUARD_PYTHON: "/gibt/es/nicht/python" };
  assert.equal(checkCommand("ls", repo, env).allowed, false);
});
