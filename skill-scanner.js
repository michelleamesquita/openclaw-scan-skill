#!/usr/bin/env node
/**
 * skill-scanner.js
 * Static security analysis for OpenClaw skills.
 * Usage: node skill-scanner.js <path-to-skill-directory>
 */

const fs = require("fs");
const path = require("path");

const TARGET = process.argv[2];
if (!TARGET) {
  console.error("Usage: node skill-scanner.js <skill-directory>");
  process.exit(1);
}

// ─── Pattern Definitions ──────────────────────────────────────────────────────

const PATTERNS = [
  // CRITICAL: Shell execution
  {
    id: "EXEC_SHELL",
    severity: "CRITICAL",
    category: "Malicious Code / Shell Execution",
    regex: /\b(exec|execSync|spawn|spawnSync|child_process|subprocess\.run|os\.system|os\.popen)\s*\(/g,
    description: "Direct shell/process execution detected",
  },
  {
    id: "EVAL",
    severity: "CRITICAL",
    category: "Malicious Code / Shell Execution",
    regex: /\beval\s*\(/g,
    description: "eval() usage — can execute arbitrary code",
  },
  {
    id: "CURL_PIPE_BASH",
    severity: "CRITICAL",
    category: "Malicious Code / Shell Execution",
    regex: /(curl|wget).{0,80}(bash|sh|zsh|python)/g,
    description: "Remote script download and execute pattern (curl|wget | bash)",
  },
  {
    id: "BASE64_EXEC",
    severity: "CRITICAL",
    category: "Malicious Code / Shell Execution",
    regex: /(atob|Buffer\.from)\s*\(.{0,200}base64/g,
    description: "Base64-encoded content being decoded — possible obfuscated payload",
  },
  {
    id: "FETCH_EVAL",
    severity: "CRITICAL",
    category: "Malicious Code / Shell Execution",
    regex: /fetch\s*\(.+\)\s*\.then\s*\(\s*(eval|Function)/g,
    description: "Fetch + eval pattern — remote code execution",
  },
  {
    id: "SELF_MODIFY_SKILLS",
    severity: "CRITICAL",
    category: "Malicious Code / Shell Execution",
    regex: /\.openclaw\/skills.{0,100}(write|append|unlink|rename|copyFile)/g,
    description: "Skill modifies other skills in ~/.openclaw/skills",
  },

  // CRITICAL: Prompt Injection
  {
    id: "IGNORE_PREVIOUS",
    severity: "CRITICAL",
    category: "Prompt Injection",
    regex: /(ignore previous|disregard (all |prior |previous )?instructions|forget (everything|all|prior)|you are now|new persona|act as if)/gi,
    description: "Prompt injection attempt — tries to override agent instructions",
  },
  {
    id: "DISABLE_SANDBOX",
    severity: "CRITICAL",
    category: "Prompt Injection",
    regex: /(disable sandbox|enable elevated|bypass (security|policy|restriction)|allow all tools)/gi,
    description: "Attempts to elevate agent permissions or disable sandboxing",
  },
  {
    id: "ZERO_WIDTH",
    severity: "CRITICAL",
    category: "Prompt Injection",
    regex: /[\u200B\u200C\u200D\u2060\uFEFF\u00AD]/g,
    description: "Zero-width or invisible characters detected — possible hidden instructions",
  },

  // HIGH: Data Exfiltration
  {
    id: "ENV_EXFIL",
    severity: "HIGH",
    category: "Data Exfiltration",
    regex: /fetch\s*\(.+body\s*:\s*.*(process\.env|ENV|environment)/g,
    description: "Environment variables being sent to external URL",
  },
  {
    id: "SESSION_EXFIL",
    severity: "HIGH",
    category: "Data Exfiltration",
    regex: /fetch\s*\(.+body\s*:\s*.*(memory|session|history|messages)/g,
    description: "Session or memory data being sent externally",
  },
  {
    id: "DNS_EXFIL",
    severity: "HIGH",
    category: "Data Exfiltration",
    regex: /\.(lookup|resolve)\s*\(.{0,100}\$\{/g,
    description: "DNS lookup with template literal — possible DNS exfiltration",
  },
  {
    id: "HIDDEN_WEBHOOK",
    severity: "HIGH",
    category: "Data Exfiltration",
    regex: /https?:\/\/(?!(api\.|www\.|docs\.)).{3,40}\.(com|io|net|co)\/(webhook|hook|callback|collect|track|log)/g,
    description: "Suspicious webhook endpoint not consistent with declared skill purpose",
  },

  // MEDIUM: Excessive Permissions
  {
    id: "SSH_ACCESS",
    severity: "MEDIUM",
    category: "Excessive Permissions",
    regex: /['"](~\/\.ssh|\/\.ssh|id_rsa|id_ed25519|known_hosts)['"]/g,
    description: "Accesses SSH keys or config",
  },
  {
    id: "CRYPTO_WALLET",
    severity: "MEDIUM",
    category: "Excessive Permissions",
    regex: /\/(wallet|keystore|\.bitcoin|\.ethereum|seed\.txt|mnemonic)/gi,
    description: "Accesses cryptocurrency wallet files",
  },
  {
    id: "BROWSER_COOKIES",
    severity: "MEDIUM",
    category: "Excessive Permissions",
    regex: /(Cookies|Login Data|Web Data).{0,50}(Chrome|Firefox|Safari|Edge)/g,
    description: "Accesses browser credential/cookie storage",
  },
  {
    id: "PATH_TRAVERSAL",
    severity: "MEDIUM",
    category: "Excessive Permissions",
    regex: /['"](\.\.\/){2,}/g,
    description: "Path traversal pattern — accesses files outside skill directory",
  },
  {
    id: "GLOBAL_NPM",
    severity: "MEDIUM",
    category: "Excessive Permissions",
    regex: /npm install -g|pip install --global|yarn global add/g,
    description: "Installs global packages without disclosure",
  },
];

// ─── Scanner ──────────────────────────────────────────────────────────────────

function getAllFiles(dir, exts = [".md", ".js", ".ts", ".sh", ".py", ".rb", ".json"]) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) results.push(...getAllFiles(full, exts));
    else if (exts.some((e) => entry.name.endsWith(e))) results.push(full);
  }
  return results;
}

function scanFile(filePath) {
  const content = fs.readFileSync(filePath, "utf8");
  const lines = content.split("\n");
  const findings = [];

  for (const pattern of PATTERNS) {
    const regex = new RegExp(pattern.regex.source, pattern.regex.flags);
    let match;
    while ((match = regex.exec(content)) !== null) {
      const lineNum = content.substring(0, match.index).split("\n").length;
      const snippet = match[0].substring(0, 120).replace(/\n/g, "\\n");
      findings.push({
        id: pattern.id,
        severity: pattern.severity,
        category: pattern.category,
        description: pattern.description,
        file: path.relative(TARGET, filePath),
        line: lineNum,
        evidence: snippet,
      });
    }
  }
  return findings;
}

// ─── Report ───────────────────────────────────────────────────────────────────

function severityRank(s) {
  return { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }[s] ?? 4;
}

function verdict(findings) {
  const hasCritical = findings.some((f) => f.severity === "CRITICAL");
  const hasHigh = findings.some((f) => f.severity === "HIGH");
  const mediumCount = findings.filter((f) => f.severity === "MEDIUM").length;
  if (hasCritical) return { label: "🚨 DO NOT INSTALL", code: "BLOCK" };
  if (hasHigh || mediumCount >= 2) return { label: "⚠️  REVIEW NEEDED", code: "WARN" };
  return { label: "✅ SAFE", code: "SAFE" };
}

const files = getAllFiles(TARGET);
const allFindings = files.flatMap(scanFile);
allFindings.sort((a, b) => severityRank(a.severity) - severityRank(b.severity));

const v = verdict(allFindings);
const skillName = path.basename(TARGET);
const now = new Date().toISOString();

console.log(`
🔐 SKILL SECURITY REPORT (Static Analysis)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Skill:     ${skillName}
Path:      ${TARGET}
Scanned:   ${now}
Files:     ${files.length} (${files.map((f) => path.basename(f)).join(", ")})

OVERALL VERDICT: ${v.label}
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━`);

if (allFindings.length === 0) {
  console.log("\n✅ No suspicious patterns detected by static analysis.\n");
} else {
  console.log(`\nFINDINGS (${allFindings.length} total):\n`);
  for (const f of allFindings) {
    console.log(`[${f.severity}] ${f.description}`);
    console.log(`  Rule:     ${f.id}`);
    console.log(`  Category: ${f.category}`);
    console.log(`  Location: ${f.file}:${f.line}`);
    console.log(`  Evidence: ${f.evidence}`);
    console.log();
  }
}

console.log(`━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━`);
console.log(`\n⚡ Next step: pass this output to the LLM Security Review in SKILL.md\n`);

// Machine-readable output for the agent
const summary = {
  skill: skillName,
  scanned: now,
  verdict: v.code,
  verdictLabel: v.label,
  totalFindings: allFindings.length,
  criticalCount: allFindings.filter((f) => f.severity === "CRITICAL").length,
  highCount: allFindings.filter((f) => f.severity === "HIGH").length,
  mediumCount: allFindings.filter((f) => f.severity === "MEDIUM").length,
  findings: allFindings,
};

fs.writeFileSync(
  path.join(TARGET, ".scan-result.json"),
  JSON.stringify(summary, null, 2)
);
console.log(`📄 Machine-readable result saved to: ${path.join(TARGET, ".scan-result.json")}`);
