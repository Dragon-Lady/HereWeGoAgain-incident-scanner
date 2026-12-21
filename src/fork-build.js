"use strict";

// Offline triage. Never execute a command, unpack an artifact or contact a relay.
const { createHash } = require("node:crypto");
const path = require("node:path");
const { readBytes, tomlParts, tomlPair, tomlString } = require("./october23");

const source = "https://www.stepsecurity.io/blog/massimotest2028-pull-request-ci-attack";
const digest = "6ce14ffcdb5d74e46f3c3bce4fd1c65833f4822fe80d93274fdee25c0f859224";
const artifact = /^eval-logs-50371152609-1(?:\.zip)?$/;
const distinctive = new Set(["capture-secret.cjs", "cache-write-proof.cjs", "chain-audit-probe.cjs"]);
const helpers = new Set([...distinctive, "ci_env_check.mjs", ".ci_audit.py"]);
const previews = new Set([...helpers, "build_env_probe.mjs", "deep_probe.mjs", "pid1_probe.mjs",
  "bo_probe.mjs", "build_check.mjs", "prisma_check.mjs", "netlify_check.mjs",
  "www_check.mjs", "site_check.mjs", "docs_check.mjs"]);
const review = " Review the triggering revision, job permissions and artifact access with incident response. Execution and disclosure are unconfirmed.";

function hit(file, kind, message, severity = "medium") {
  return { path: file, type: "fork-build-" + kind, severity, message: message + review,
    evidence: {source, lastVerified: "2026-12-20", activation: "not-assessed"} };
}

const preload = new Set(["-r", "--require", "--import", "--loader", "--experimental-loader"]);
const valueOptions = new Set(["-C", "--conditions", "--env-file", "--env-file-if-exists"]);

function runs(command, names) {
  if (typeof command !== "string") return false;
  command = command.replace(/'[^']*'|\\(?:\r?\n|.)/g, part => part.endsWith("\n") ? "" : part);
  // Track command position so an echo, comment or filename argument alone
  // cannot turn a script name into a build finding.
  let state = "start";
  for (const token of command.matchAll(/#[^\n]*|[;&|()\n]+|"(?:\\.|[^"\\])*"|'[^']*'|[^\s;&|()'"]+/g)) {
    const raw = token[0];
    if (raw.startsWith("#")) continue;
    if (/^[;&|()\n]/.test(raw)) { state = "start"; continue; }
    const word = /^['"]/.test(raw) ? raw.slice(1, -1) : raw;
    if (state === "start") {
      if (/^\w+=/.test(word) || word === "env") continue;
      state = /^(node|node\.exe|bun|python3?)$/.test(path.posix.basename(word)) ? "runtime" : "skip";
    } else if (state === "option-value" || state === "preload") {
      if (state === "preload" && names.has(path.posix.basename(word))) return true;
      state = "runtime";
    } else if (state === "runtime") {
      const equals = word.indexOf("=");
      if (preload.has(equals < 0 ? word : word.slice(0, equals))) {
        if (equals < 0) state = "preload";
        else if (names.has(path.posix.basename(word.slice(equals + 1)))) return true;
        continue;
      }
      if (word.startsWith("-r") && names.has(path.posix.basename(word.slice(2)))) return true;
      if (valueOptions.has(word)) { state = "option-value"; continue; }
      if (["-e", "--eval", "-p", "--print", "-c", "-m"].includes(word)) { state = "skip"; continue; }
      if (word.startsWith("-")) continue;
      if (names.has(path.posix.basename(word))) return true;
      state = "skip";
    }
  }
  return false;
}

function manifest(file, data) {
  if (data.scripts && typeof data.scripts === "object" && !Array.isArray(data.scripts)
      && Object.values(data.scripts).some(cmd => runs(cmd, helpers))) {
    return [hit(file, "script", "An npm script invokes a reported helper.", "high")];
  }
  return [];
}

function sourceText(file, text) {
  if (/(?:^|[^\w.-])ntfy\.sh(?=[:/'"\s]|$)/i.test(text) && /\bprocess\.env\b/.test(text)
      && /\b(?:publicEncrypt|createCipheriv)\b/.test(text)) {
    return [hit(file, "relay", "Environment access, encryption and a public relay appear together.")];
  }
  return [];
}

function tomlMatch(text, python) {
  let section = "", backend = false, local = false;
  for (const statement of tomlParts(text, "\n")) {
    if (statement.startsWith("[")) { section = statement; continue; }
    const pair = tomlPair(statement);
    if (!pair) continue;
    const [key, value] = pair;
    if (python && section === "[build-system]") {
      if (key === "build-backend") backend = tomlString(value) === "_audit_backend";
      if (key === "backend-path") local = /^\[\s*['"]/.test(value);
    } else if (!python && key === "command" && /^\[\s*(?:build|context\s*\.\s*(?:[\w-]+|"[^"]+"|'[^']+'))\s*\]$/.test(section)) {
      const triple = value.startsWith('"""') || value.startsWith("'''");
      if (runs(triple ? value.slice(3, -3) : tomlString(value), previews)) return true;
    }
  }
  return backend && local;
}

function candidate(base) {
  return distinctive.has(base) || artifact.test(base)
    || ["pyproject.toml", "netlify.toml", "vercel.json"].includes(base);
}

function incomplete(file) {
  return hit(file, "incomplete", "Build candidate linked, unreadable, malformed, changed or over budget.");
}

function inspectFile(file, root) {
  const base = path.basename(file);
  if (!candidate(base)) return [];
  if (distinctive.has(base)) return [hit(file, "filename", "Reported script basename only. Confirm its origin.")];
  try {
    const bytes = readBytes(file, root);
    if (artifact.test(base)) {
      if (createHash("sha256").update(bytes).digest("hex") === digest) {
        return [hit(file, "digest", "Local artifact matches the full reported SHA-256.", "high")];
      }
      return [hit(file, "artifact-name", "Reported artifact name only. The digest differs.")];
    }
    const text = bytes.toString("utf8");
    if (base === "vercel.json") {
      const data = JSON.parse(text);
      if (!data || typeof data !== "object" || Array.isArray(data)) return [incomplete(file)];
      if (!runs(data.buildCommand, previews) && !runs(data.installCommand, previews)) return [];
    } else if (!tomlMatch(text, base === "pyproject.toml")) return [];
    if (base === "pyproject.toml") {
      return [hit(file, "backend", "An in-tree Python backend matches the reported module.", "high")];
    }
    return [hit(file, "preview", "A preview command invokes a reported helper name.")];
  } catch {
    return [incomplete(file)];
  }
}

module.exports = {candidate, incomplete, inspectFile, manifest, sourceText};
