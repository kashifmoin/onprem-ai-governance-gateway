#!/usr/bin/env node
/**
 * Automated secret, credential, and hygiene leak scanner for onprem-ai-governance-gateway.
 * Fails closed on accidental keys, committed .env files, database binaries, or forbidden plaintext secrets.
 */
import fs from "node:fs";
import path from "node:path";

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "coverage"]);
const FORBIDDEN_SUFFIXES = new Set([".pem", ".key", ".p12", ".pfx", ".sqlite", ".sqlite3", ".db"]);

const SECRET_PATTERNS = [
  { label: "private-key-header", regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/ },
  { label: "openai-key", regex: /\bsk-[A-Za-z0-9]{20,}\b/ },
  { label: "github-token", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/ },
  { label: "aws-access-key", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: "slack-token", regex: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/ },
  { label: "weak-jwt-secret", regex: /JWT_SECRET\s*=\s*(?:secret|changeme|password|123456)\b/i }
];

const root = path.resolve(process.cwd());
const strict = process.argv.includes("--strict");
const findings = [];
let scannedCount = 0;

function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    const rel = path.relative(root, full).replaceAll("\\", "/");

    if (entry.isDirectory()) {
      walk(full);
      continue;
    }

    if (entry.name === ".env" || (entry.name.startsWith(".env.") && entry.name !== ".env.example")) {
      findings.push(`[committed-env] ${rel}`);
      continue;
    }

    const ext = path.extname(entry.name).toLowerCase();
    if (strict && FORBIDDEN_SUFFIXES.has(ext)) {
      findings.push(`[forbidden-artifact] ${rel}`);
      continue;
    }

    if (rel === "scripts/leak-scan.mjs") {
      scannedCount += 1;
      continue;
    }

    let text;
    try {
      text = fs.readFileSync(full, "utf8");
    } catch {
      continue;
    }

    scannedCount += 1;
    for (const rule of SECRET_PATTERNS) {
      if (rule.regex.test(text)) {
        // Allow documented regex definitions inside policyGuard.ts and test fixtures
        if (rel === "src/security/policyGuard.ts" && rule.label === "private-key-header") continue;
        findings.push(`[${rule.label}] ${rel}`);
      }
    }
  }
}

walk(root);

if (findings.length > 0) {
  console.error("LEAK SCAN FAILED:");
  for (const item of findings) {
    console.error(`  - ${item}`);
  }
  process.exit(1);
}

console.log(`LEAK SCAN PASSED: 0 findings across ${scannedCount} files.`);
