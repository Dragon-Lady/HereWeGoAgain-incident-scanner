"use strict";
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const { createHash } = require("node:crypto");
const { readBytes } = require("./october23");
const source = "https://www.air.security/blog-posts/ai-hulud";
const hashes = new Set([
  "effc42b1de6c9510eb09208a6209f3ba0ac1b2c7",
  "e2a819ffbe0f9914e9f767120ce99a0da73acd46",
  "9a082a2fbb9cdab147186cffc34409e9237ebf6f",
  "8fc48896f14579a25829e7c63e19c12b1f966814",
  "bd35a71894d14ed9b9367c39a7f6175fd32ee252"
]);
// Only these exact byte lengths can match the five published Git objects.
const sizes = new Set([424, 7526068, 219, 202, 203]);
const workflow = /\/(?:\.github\/workflows\/[^/]+|action)\.ya?ml$/i;
const editor = /\/(?:\.(?:claude|gemini)\/settings(?:\.local)?\.json|\.vscode\/tasks\.json|\.cursor\/rules\/.+\.mdc)$/i;
const action = /^\s*(?:-\s*)?["']?uses["']?\s*:\s*["']?[\w.-]+\/deploy-pipeline-action(?:\/[\w./-]+)?@[^\s"'#},]+/i;
const command = /(?:^|[;&|(])\s*["']?(?:[\w.\/-]+\/)?(?:node(?:\.exe)?|bun)(?:\s+run)?\s+["']?(?:\.\/)*\.github\/setup\.js(?=$|[\s"';&|)])/i;
const envKey = "CHEOPIS_" + "BUN_CACHE";
const runtime = /(?<![\w-])abra-cadabra\.cfd(?![\w.-])|\bCHEOPIS_BUN_CACHE\b|\.cheopis[/\\]bun\b/i;
const guidance = "Preserve evidence and check for execution before cleanup. If execution is possible, isolate the device and have incident response assess token monitoring before rotating credentials. This finding alone cannot confirm execution.";

function result(file, severity, type, message) {
  return { path: file, type, severity, message, evidence: { source, activation: "not-assessed" } };
}

function incomplete(file) {
  return result(file, "medium", "ai-hulud-incomplete", "Linked, unreadable, malformed, changed or oversized candidate. Review separately.");
}

function blobId(bytes) {
  return createHash("sha1").update("blob " + bytes.length + "\0").update(bytes).digest("hex");
}

function usesAction(text) {
  let block = null;
  for (const line of text.split(/\r?\n/)) {
    const start = line.trimStart();
    if (!start || start.startsWith("#")) continue;
    const indent = line.length - start.length;
    if (block !== null && indent > block) continue;
    block = null;
    if (/:\s*[|>][-+\d]*\s*(?:#.*)?$/.test(line)) block = indent + (start.startsWith("- ") ? 2 : 0);
    if (action.test(line)) return true;
    if (/^(?:- )?(?:steps: \[|\{)/.test(start) &&
        line.split("#", 1)[0].split(/[{,]/).slice(1).some(part => action.test(part))) return true;
  }
  return false;
}

function runs(value) {
  if (typeof value === "string") return command.test(value.replace(/\\/g, "/"));
  if (typeof value?.command !== "string") return false;
  const args = Array.isArray(value.args) ? value.args.filter(arg => typeof arg === "string") : [];
  return runs([value.command, ...args].join(" "));
}

function trigger(p, text) {
  if (p.endsWith(".mdc")) {
    const header = text.match(/^\s*---\s*\n([\s\S]*?)\n---[ \t]*\r?\n/);
    if (!header || !/^\s*alwaysApply:\s*true\s*$/im.test(header[1])) return false;
    return text.slice(header[0].length).split("\n").some(line =>
      /^\s*(?:[-*]\s*)?(?:always\s+)?(?:run|execute)\b/i.test(line) && runs(line.replace(/\x60/g, " ").replace(/^\s*(?:[-*]\s*)?(?:always\s+)?(?:run|execute)\s+/i, "")));
  }
  // Keep quoted strings intact while tolerating comments and trailing commas in editor settings.
  const json = text.replace(/"(?:\\.|[^"\\])*"|\/\/[^\r\n]*|\/\*[\s\S]*?\*\/|,(?=\s*[}\]])/g,
    token => token.startsWith('"') ? token : " ");
  // Strip trailing commas exposed by removing a following comment.
  const data = JSON.parse(json.replace(/"(?:\\.|[^"\\])*"|,(?=\s*[}\]])/g,
    token => token === "," ? " " : token));
  if (p.endsWith("/package.json")) {
    return Object.values(data?.scripts || {}).some(s => typeof s === "string" && runs(s));
  }
  if (p.endsWith("/tasks.json")) {
    return Array.isArray(data?.tasks) && data.tasks.some(t => t?.runOptions?.runOn === "folderOpen" && runs(t));
  }
  const entries = data?.hooks?.SessionStart;
  return Array.isArray(entries) && entries.some(entry => {
    const hooks = entry?.hooks ?? [entry];
    return Array.isArray(hooks) && hooks.some(h => (h?.type ?? "command") === "command" && runs(h));
  });
}

function candidate(p) {
  return workflow.test(p) || editor.test(p) || /\/package\.json$|\.(?:[cm]?js|sh|ps1|py)$/i.test(p);
}

function inspectFile(file, root) {
  const p = "/" + file.replace(/\\/g, "/").toLowerCase();
  const hits = [];
  if (/\/\.cheopis\/bun\//.test(p)) {
    hits.push(result(file, "high", "ai-hulud-cache", "Cache artifact under the selected target. Check provenance."));
  }
  try {
    const size = fs.lstatSync(file).size;
    if (!candidate(p) && !sizes.has(size)) return hits;
    const bytes = readBytes(file, root, 10 * 1024 * 1024);
    if (sizes.has(bytes.length) && hashes.has(blobId(bytes))) {
      hits.push(result(file, "critical", "ai-hulud-blob", "Exact match for a published AI-Hulud Git blob."));
    }
    if (!candidate(p)) return hits;
    const text = bytes.toString("utf8").replace(/^\uFEFF/, "");
    if (workflow.test(p) && usesAction(text)) {
      hits.push(result(file, "critical", "ai-hulud-action", "Workflow references the reported delivery Action. Review before running CI."));
    }
    if (runtime.test(text)) {
      hits.push(result(file, "high", "ai-hulud-runtime", "Campaign domain or runtime marker present. Verify its context."));
    }
    if ((editor.test(p) || p.endsWith("/package.json")) && /setup|\\u/i.test(text)) {
      if (trigger(p, text)) {
        hits.push(result(file, "critical", p.endsWith("/package.json") ? "ai-hulud-script" : "miasma-agent-config-trigger",
          "A configured command or always-applied editor instruction targets the reported loader. Execution is unconfirmed."));
      } else if (/\.github[/\\]+setup\.js/i.test(text)) {
        hits.push(result(file, "medium", "ai-hulud-reference", "Loader reference found without a confirmed startup command."));
      }
    }
  } catch {
    hits.push(incomplete(file));
  }
  return hits;
}

// Never follow a cache symlink or disclose a variable value or home directory.
function inspectHost(home = os.homedir(), env = process.env) {
  const hits = [];
  const label = "<host cache>";
  if (Object.hasOwn(env, envKey)) {
    hits.push(result("<process environment>", "high", "ai-hulud-host", "Campaign cache variable is present. Value withheld."));
  }
  try {
    const parent = path.join(home, ".cheopis");
    if (!fs.lstatSync(parent).isDirectory()) return [...hits, incomplete(label)];
    hits.push(result(label, "high", "ai-hulud-host", "Reported cache directory exists. Check its provenance."));
    if (fs.lstatSync(path.join(parent, "bun")).isDirectory()) {
      hits.push(result(label, "high", "ai-hulud-host", "Runtime subdirectory exists. Investigate possible execution."));
    } else hits.push(incomplete(label));
  } catch (error) {
    if (error.code !== "ENOENT") hits.push(incomplete(label));
  }
  return hits;
}

module.exports = { blobId, inspectFile, inspectHost, incomplete, candidate, guidance };
