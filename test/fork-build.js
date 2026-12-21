"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const { scanTarget } = require("../src/scanner");

function check(name, text) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "build-review-"));
  try {
    const file = path.join(root, name);
    fs.writeFileSync(file, text);
    const report = scanTarget(root);
    assert.deepEqual(fs.readdirSync(root), [name]);
    assert.equal(fs.readFileSync(file, "utf8"), text);
    assert.equal(report.safeRemovalGuidance.sequenceSensitive, false);
    assert.equal(JSON.stringify(report).includes("private-fixture"), false);
    const hits = report.findings.filter(item => item.type.startsWith("fork-build-"));
    assert.equal(report.coverage.complete, !hits.some(item => item.type.endsWith("incomplete")));
    return hits.map(f => f.type.slice("fork-build-".length));
  } finally {
    fs.rmSync(root, {recursive: true, force: true});
  }
}

test("three distinctive names have review-only meaning", () => {
  for (const name of ["capture-secret.cjs", "cache-write-proof.cjs", "chain-audit-probe.cjs"]) {
    assert.deepEqual(check(name, "// private-fixture"), ["filename"]);
    assert.deepEqual(check(name + ".bak", "example"), []);
  }
  assert.deepEqual(check("eval-logs-50371152609-1.zip", "example"), ["artifact-name"]);
  assert.deepEqual(check("eval-logs-50371152609-10.zip", "example"), []);
});

test("manifest, command and backend context", () => {
  const cmd = "node ./scripts/capture-secret.cjs private-fixture";
  assert.deepEqual(check("package.json", JSON.stringify({scripts: {custom: cmd}})), ["script"]);
  assert.deepEqual(check("package.json", JSON.stringify({description: cmd})), []);
  assert.deepEqual(check("package.json", JSON.stringify({scripts: {build: "echo " + cmd}})), []);
  const backend = "[build-system]\nbackend-path=['.']\nbuild-backend='_audit_backend'";
  assert.deepEqual(check("pyproject.toml", backend), ["backend"]);
  assert.deepEqual(check("pyproject.toml", backend.replace("build-system", "tool.demo")), []);
  assert.deepEqual(check("pyproject.toml", backend.replace("_audit_backend", "routine")), []);
});

test("preview settings, malformed and oversized candidates", () => {
  assert.deepEqual(check("vercel.json", '{"buildCommand":"node ./build_check.mjs"}'), ["preview"]);
  assert.deepEqual(check("netlify.toml", "[context.deploy-preview]\ncommand = 'node netlify_check.mjs'"), ["preview"]);
  assert.deepEqual(check("netlify.toml", "[build]\n# command = 'node netlify_check.mjs'"), []);
  assert.deepEqual(check("vercel.json", '{"comment":"node ./build_check.mjs"}'), []);
  assert.deepEqual(check("build_check.mjs", "// sample"), []);
  assert.deepEqual(check("vercel.json", "{"), ["incomplete"]);
  assert.deepEqual(check("netlify.toml", " ".repeat(2097153)), ["incomplete"]);
});

test("a relay or ordinary environment reference alone cannot match", () => {
  const markers = "ntfy." + "sh process." + "env create" + "Cipheriv";
  assert.deepEqual(check("other.mjs", markers), ["relay"]);
  assert.deepEqual(check("README.md", markers), []);
  assert.deepEqual(check("other.mjs", "example." + markers), []);
  assert.deepEqual(check("other.mjs", "ntfy.sh process.env"), []);
});

test("consume runtime option values and join continued commands", () => {
  const script = cmd => check("package.json", JSON.stringify({scripts: {check: cmd}}));
  assert.deepEqual(script("node --require ./setup.js ./ci_env_check.mjs"), ["script"]);
  assert.deepEqual(script("node -r setup --import other ./ci_env_check.mjs"), ["script"]);
  assert.deepEqual(script("node --eval 'noop' ./ci_env_check.mjs"), []);
  assert.deepEqual(script("node -r setup ./ordinary.js ./ci_env_check.mjs"), []);
  assert.deepEqual(script("node \\\n ./ci_env_check.mjs"), ["script"]);
  assert.deepEqual(script("node \n ./ci_env_check.mjs"), []);
});

test("only direct preview context commands count", () => {
  const command = "\ncommand='node netlify_check.mjs'";
  assert.deepEqual(check("netlify.toml", "[context.deploy-preview.environment]" + command), []);
  assert.deepEqual(check("netlify.toml", "[context.deploy-preview.extra]" + command), []);
  assert.deepEqual(check("netlify.toml", '[context."my.branch"]' + command), ["preview"]);
});

test("preloaded modules execute but option data does not", () => {
  const script = option => check("package.json", JSON.stringify({
    scripts: {check: "node " + option + "./ci_env_check.mjs ./ordinary.js"}
  }));
  for (const arg of ["--import ", "--require=", "-r ", "-r", "--loader="]) {
    assert.deepEqual(script(arg), ["script"]);
  }
  assert.deepEqual(script("--env-file "), []);
});

test("direct TOML table names tolerate whitespace without including nested keys", () => {
  const command = "\ncommand='node netlify_check.mjs'";
  for (const header of ["[ build ]", "[context.deploy-preview ]", "[context. deploy-preview]", "[ context . 'branch.name' ]"]) {
    assert.deepEqual(check("netlify.toml", header + command), ["preview"]);
  }
  assert.deepEqual(check("netlify.toml", "[ context . develop . environment ]" + command), []);
});
