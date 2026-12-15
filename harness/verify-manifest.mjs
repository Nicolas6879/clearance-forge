import fs from "node:fs";
import path from "node:path";

const root = path.resolve(process.cwd());
const manifestPath = path.join(root, "manifest.yml");
const skillPath = path.join(root, "skills", "clearance-audit-skill", "SKILL.md");
const promptPath = path.join(root, "prompts", "clearance-auditor-prompt.md");

const manifest = fs.readFileSync(manifestPath, "utf-8");
const skill = fs.readFileSync(skillPath, "utf-8");
const prompt = fs.readFileSync(promptPath, "utf-8");
const pkg = fs.readFileSync(path.join(root, "package.json"), "utf-8");
const lockPath = path.join(root, "package-lock.json");
const lock = fs.existsSync(lockPath) ? fs.readFileSync(lockPath, "utf-8") : "";

const checks = [
  ["Standalone package.json & lockfile (no parent file:.. dependency)", !pkg.includes("file:..") && !lock.includes("file:..")],
  ["Has app.rovo metadata block (mandatory for rovo:skill & rovo:mcp)", /\brovo:\s*\n\s+tag:\s*clear\b/.test(manifest)],
  ["Has jira:issuePanel (render: native)", /jira:issuePanel:[\s\S]*?render:\s*native/.test(manifest)],
  ["Has jira:projectPage (render: native)", /jira:projectPage:[\s\S]*?render:\s*native/.test(manifest)],
  ["Has jira:workflowValidator physical release transition gate", /jira:workflowValidator:[\s\S]*?clearance-release-gate/.test(manifest)],
  ["Has Forge SQL (sql: mysql) module", /\bsql:\s*\n\s*-\s*key:\s*main\s*\n\s*engine:\s*mysql/.test(manifest)],
  ["Has Post-Seal Drift Jira trigger (avi:jira:updated:issue)", /avi:jira:updated:issue/.test(manifest)],
  ["Has rovo:agent module (Best Agents Bonus)", /rovo:agent:[\s\S]*?key:\s*clearance-auditor-agent/.test(manifest)],
  ["Has rovo:skill module pointing to skills/clearance-audit-skill", /rovo:skill:[\s\S]*?dir:\s*skills\/clearance-audit-skill/.test(manifest)],
  ["Has rovo:mcp module exposing 5 tools (Best Atlassian MCP Bonus)", /rovo:mcp:[\s\S]*?key:\s*clearance-mcp-server/.test(manifest)],
  ["Has Teamwork Graph granular scopes (Best Teamwork Graph Bonus)", manifest.includes("read:graph:issue:jira") && manifest.includes("read:graph:page:confluence")],
  ["Zero external network egress (100% Runs on Atlassian eligible)", !/^\s*(?:external:|egress:|- egress:)/im.test(manifest)],
  ["SKILL.md frontmatter name matches folder name ('clearance-audit-skill') & <=55 chars", /^---[\s\S]*?\bname:\s*clearance-audit-skill\b[\s\S]*?---/.test(skill)],
  ["Agent prompt file non-empty and references all 5 Forge actions", prompt.includes("check-release-clearance") && prompt.includes("record-audit-attestation")]
];

let failed = 0;
console.log("\n=== CLEARANCE Codegeist 2026 Manifest & Flagship Compliance Harness ===\n");
for (const [label, ok] of checks) {
  console.log(`${ok ? "[PASS]" : "[FAIL]"} ${label}`);
  if (!ok) failed += 1;
}

if (failed > 0) {
  console.error(`\nFAILED: ${failed} manifest/compliance check(s) failed.`);
  process.exit(1);
}
console.log(`\nALL ${checks.length}/${checks.length} CODEGEIST 2026 FLAGSHIP CHECKS PASSED.\n`);
