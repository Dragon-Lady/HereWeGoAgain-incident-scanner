"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const { makeTempDir } = require("./helpers/temp");
const { scanTarget } = require("../src/scanner");
const { buildRemediationPlan } = require("../src/remediation");
const { blobId, inspectHost } = require("../src/ai-hulud");
const action = "example-invalid/deploy-pipeline-action@v1";
const ref = "node .github/setup.js";
const key = "CHEOPIS_" + "BUN_CACHE";

function sample(name, body) {
  const root = makeTempDir("incident-inert-");
  const file = path.join(root, name);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const content = typeof body === "string" ? body : JSON.stringify(body);
  fs.writeFileSync(file, content);
  const result = scanTarget(root);
  assert.equal(fs.readFileSync(file, "utf8"), content);
  return result;
}

test("reported Action, arbitrary owner and revision, quoted and inline forms", () => {
  for (const name of [".github/workflows/check.yml", "nested/action.yaml", "action.yml"]) {
    for (const line of ["- uses: '" + action + "'", "  uses: other/deploy-pipeline-action@" + "a".repeat(40),
      "- { uses: " + action + " }"]) {
      const report = sample(name, line + " # private-test-value");
      assert.equal(report.risk, "likely-exposed");
      assert.ok(report.findings.some(f => f.type === "ai-hulud-action"));
      assert.ok(report.safeRemovalGuidance.required);
      assert.equal(report.safeRemovalGuidance.sequenceSensitive, false);
      assert.ok(buildRemediationPlan(report).items.some(i => i.id === "ai-hulud-review"));
      assert.ok(!JSON.stringify(report).includes("private-test-value"));
    }
  }
});

test("comments, YAML block examples and unrelated files do not trigger", () => {
  for (const line of ["# uses: " + action, "run: |\n  uses: " + action, "uses: example/deploy-pipeline-action-helper@v1"]) {
    assert.equal(sample("action.yml", line).risk, "no-known-indicators");
  }
  assert.equal(sample("README.md", "uses: " + action).risk, "no-known-indicators");
  assert.equal(sample("scripts/setup.js", "// inert").risk, "no-known-indicators");
});

test("command references are not proof of a configured trigger", () => {
  for (const file of [".claude/settings.json", ".gemini/settings.json", ".vscode/tasks.json", ".cursor/rules/setup.mdc"]) {
    const report = sample(file, { description: ref });
    assert.ok(!report.findings.some(f => f.severity === "critical"));
    assert.ok(report.findings.some(f => f.type === "ai-hulud-reference"));
  }
  const tasks = [{command: ref}, {runOptions: { runOn: "folderOpen" }}];
  assert.ok(!sample(".vscode/tasks.json", { tasks }).findings.some(f => f.type === "miasma-agent-config-trigger"));
});

test("editor arguments, nested paths, JSON comments and package scripts", () => {
  const task = { command: "node", args: [".\\.github\\setup.js"], runOptions: { runOn: "folderOpen" } };
  const body = '{ // inert\n "tasks": [' + JSON.stringify(task) + '], }';
  assert.ok(sample("app/.vscode/tasks.json", body).findings.some(f => f.type === "miasma-agent-config-trigger"));
  assert.ok(sample("nested/package.json", { scripts: { test: ref } }).findings.some(f => f.type === "ai-hulud-script"));
});

test("host checks are opt-in, environment value and home are withheld", () => {
  const home = makeTempDir("incident-host-");
  const root = makeTempDir("incident-target-");
  fs.mkdirSync(path.join(home, ".cheopis", "bun"), {recursive:true});
  const env = {[key]: "private-cache-value"};
  const findings = inspectHost(home, env);
  assert.equal(findings.length, 3);
  assert.ok(!JSON.stringify(findings).includes(home));
  assert.ok(!JSON.stringify(findings).includes(env[key]));
  const old = process.env[key];
  try {
    process.env[key] = env[key];
    assert.equal(scanTarget(root).findings.length, 0);
    const result = scanTarget(root, {checkHost:true});
    assert.ok(result.findings.some(f => f.type === "ai-hulud-host"));
    assert.ok(!JSON.stringify(result).includes(env[key]));
  } finally {
    if (old === undefined) delete process.env[key];
    else process.env[key] = old;
  }
});

test("Git object header and infrastructure markers", () => {
  assert.equal(blobId(Buffer.from("hello\n")), "ce013625030ba8dba906f756967f9e9ca394464a");
  for (const text of [key, "api.abra-" + "cadabra.cfd"]) {
    assert.ok(sample("example.js", text).findings.some(f => f.type === "ai-hulud-runtime"));
  }
});

test("oversized and malformed candidates cannot return complete coverage", () => {
  const root = makeTempDir("incident-budget-");
  const file = path.join(root, "action.yaml");
  fs.writeFileSync(file, "");
  fs.truncateSync(file, 11*1024*1024);
  assert.equal(scanTarget(root).coverage.complete, false);
  assert.equal(sample(".claude/settings.json", '{"inert":"setup"').coverage.complete, false);
});

test("linked candidates do not follow targets", {skip: process.platform === "win32"}, () => {
  const root = makeTempDir("incident-link-");
  const outside = makeTempDir("incident-outside-");
  const file = path.join(outside,"data");
  fs.writeFileSync(file,"uses: " + action);
  fs.symlinkSync(file,path.join(root,"action.yml"));
  assert.equal(scanTarget(root).coverage.complete,false);
  assert.ok(!scanTarget(root).findings.some(f => f.type === "ai-hulud-action"));
  fs.symlinkSync(outside,path.join(root,".cheopis"));
  assert.equal(inspectHost(root,{})[0].type,"ai-hulud-incomplete");
});

test("a cache in the selected project is distinct from host evidence", () => {
  const report = sample(path.join(".cheopis", "bun", "placeholder.txt"), "inert");
  assert.ok(report.findings.some(f => f.type === "ai-hulud-cache"));
  assert.ok(!report.findings.some(f => f.type === "ai-hulud-host"));
  assert.ok(!sample("package.json", {scripts:{test:"echo " + ref}}).findings.some(f => f.type === "ai-hulud-script"));
});

test("JSONC trailing commas may precede comments", () => {
  const body = '{"tasks":[{"runOptions":{"runOn":"folderOpen"}, "command":"' + ref + '", // comment\n}, /* end */ ]}';
  assert.ok(sample(".vscode/tasks.json", body).findings.some(f => f.type === "miasma-agent-config-trigger"));
});

test("campaign read limit does not suppress independent manifest findings", () => {
  const report = sample("package.json", {
    dependencies: { "raiden-baileys": "1.0.0" },
    padding: "x".repeat(10 * 1024 * 1024)
  });
  assert.ok(report.findings.some(f => f.type === "ai-hulud-incomplete"));
  assert.ok(report.findings.some(f => f.type === "raiden-baileys-package"));
});
