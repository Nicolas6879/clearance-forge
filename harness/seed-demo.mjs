#!/usr/bin/env node
/**
 * CLEARANCE — Demo data seeder for the Codegeist 2026 judging site.
 *
 * Creates the SOP-42 Confluence page and four demo Jira issues (FIN-1..FIN-4),
 * the SOP remote links (FIN-2, FIN-4) and the reviewer comments.
 * Uses Jira REST v3 and Confluence REST v2 with native fetch. No npm dependencies.
 *
 * Default mode is --dry-run: prints the plan and makes NO network calls.
 * --apply: performs the writes against the Atlassian site.
 *
 * Required env:  JIRA_BASE_URL, JIRA_EMAIL, JIRA_API_TOKEN, PROJECT_KEY
 * Required env for --apply:  CONFLUENCE_SPACE_ID
 * Optional env: JIRA_EMAIL_2, JIRA_API_TOKEN_2 (second reviewer; must be a different user)
 *
 * Usage:
 *   node harness/seed-demo.mjs --dry-run
 *   node harness/seed-demo.mjs --apply
 */

const REQUIRED_ENV = ["JIRA_BASE_URL", "JIRA_EMAIL", "JIRA_API_TOKEN", "PROJECT_KEY"];
const APPLY_ONLY_ENV = ["CONFLUENCE_SPACE_ID"];
const SECOND_REVIEWER_ENV = ["JIRA_EMAIL_2", "JIRA_API_TOKEN_2"];

const SOP = {
  title: "SOP-42 PCI Tokenization Vault Spec",
  body:
    "<p>SOP-42: PCI Tokenization Vault Spec. Demo page for CLEARANCE judging. " +
    "Status: current.</p>"
};

const FIN4_DESCRIPTION =
  "Risk assessment: High PCI-DSS v4.0 tokenization impact. " +
  "Rollback plan: toggle vault_v4_hsm_rotation feature flag off and revert Kubernetes Helm release v4.2. " +
  "All automated CI green, regression passed, and UAT signed.";

// Logical demo issues. Jira assigns the real keys on creation; on a fresh project they are FIN-1..FIN-4.
const ISSUES = [
  {
    id: "FIN-1",
    summary: "[DEMO] Hotfix without spec or approval",
    description: "Hotfix. No Confluence spec linked. No independent approval.",
    sopLink: false,
    comment: null,
    expected: "BLOCKED 18/100"
  },
  {
    id: "FIN-2",
    summary: "[DEMO] Author self-approves change",
    description: "Risk assessment: High PCI-DSS v4.0 tokenization scope. Rollback plan: disable vault_rotation_v4 feature flag and revert Helm release. All CI green and UAT passed.",
    sopLink: true,
    comment: { by: 1, text: "Approved by myself, LGTM!" },
    expected: "BLOCKED 64/100 (raw 78 capped by CTRL-02)"
  },
  {
    id: "FIN-3",
    summary: "[DEMO] Change with explicit rejection",
    description: "Change with an explicit rejection comment.",
    sopLink: false,
    comment: { by: 1, text: "NOT approved. I reject this change until rollback and tests pass." },
    expected: "BLOCKED 18/100"
  },
  {
    id: "FIN-4",
    summary: "[DEMO] Tokenization vault v4 HSM rotation",
    description: FIN4_DESCRIPTION,
    sopLink: true,
    comment: { by: 2, text: "Approved for production release, no blockers." },
    expected: "APPROVED 100/100 (needs a second reviewer comment)"
  }
];

function parseMode(argv) {
  const apply = argv.includes("--apply");
  const dryRun = argv.includes("--dry-run");
  const unknown = argv.filter((a) => a !== "--apply" && a !== "--dry-run");
  if (unknown.length) throw new Error(`Unknown argument(s): ${unknown.join(", ")}`);
  if (apply && dryRun) throw new Error("Use either --dry-run or --apply, not both.");
  return apply ? "apply" : "dry-run";
}

function checkEnv(mode, env) {
  const missing = REQUIRED_ENV.filter((k) => !env[k]);
  if (mode === "apply") missing.push(...APPLY_ONLY_ENV.filter((k) => !env[k]));
  const secondSet = SECOND_REVIEWER_ENV.filter((k) => env[k]);
  if (secondSet.length === 1) {
    missing.push(...SECOND_REVIEWER_ENV.filter((k) => !env[k]));
  }
  return { missing: [...new Set(missing)], hasSecondReviewer: secondSet.length === 2 };
}

function normalizeBaseUrl(raw) {
  const url = new URL(raw);
  if (url.protocol !== "https:") throw new Error("JIRA_BASE_URL must start with https://");
  return url.origin;
}

function adf(text) {
  return {
    type: "doc",
    version: 1,
    content: [{ type: "paragraph", content: [{ type: "text", text }] }]
  };
}

function basicAuth(email, token) {
  return "Basic " + Buffer.from(`${email}:${token}`).toString("base64");
}

async function api(method, url, auth, body) {
  const res = await fetch(url, {
    method,
    headers: {
      Authorization: auth,
      Accept: "application/json",
      "Content-Type": "application/json"
    },
    body: body ? JSON.stringify(body) : undefined
  });
  const text = await res.text();
  if (!res.ok) {
    const snippet = text.slice(0, 300);
    throw new Error(`${method} ${new URL(url).pathname} failed: HTTP ${res.status} ${snippet}`);
  }
  return text ? JSON.parse(text) : null;
}

function printMissing(missing) {
  console.error("CLEARANCE demo seeder: missing environment variables:");
  for (const k of missing) console.error(`  - ${k}`);
  console.error("");
  console.error("Set them and retry, e.g.:");
  console.error("  JIRA_BASE_URL=https://<your-site>.atlassian.net");
  console.error("  JIRA_EMAIL=<author email>   JIRA_API_TOKEN=<API token of that user>");
  console.error("  PROJECT_KEY=FIN             CONFLUENCE_SPACE_ID=<numeric space id>  (needed for --apply)");
  console.error("  JIRA_EMAIL_2 / JIRA_API_TOKEN_2 are optional (second reviewer, different user).");
  console.error("See JUDGES_GUIDE.md section 3 for details.");
}

function printPlan(hasSecondReviewer, env) {
  console.log("DRY RUN: no network calls will be made. Planned actions:");
  console.log(`  Site: ${env.JIRA_BASE_URL}   Project: ${env.PROJECT_KEY}`);
  console.log(`  1. Create Confluence page "${SOP.title}" in space ${env.CONFLUENCE_SPACE_ID || "<CONFLUENCE_SPACE_ID not set>"} (status: current)`);
  ISSUES.forEach((issue, i) => {
    console.log(`  ${i + 2}. Create issue "${issue.summary}" (logical ${issue.id}) — expected: ${issue.expected}`);
    if (issue.sopLink) console.log(`       + remote link to ${SOP.title}`);
    if (issue.comment) {
      const who = issue.comment.by === 2 ? "second reviewer (JIRA_EMAIL_2)" : "author (JIRA_EMAIL)";
      console.log(`       + comment by ${who}: "${issue.comment.text}"`);
    }
  });
  if (!hasSecondReviewer) {
    console.log("  NOTE: JIRA_EMAIL_2 / JIRA_API_TOKEN_2 not set. FIN-4 will NOT be approved by a second user.");
  }
  console.log("Run with --apply to perform these writes.");
}

async function apply(env, hasSecondReviewer) {
  const base = normalizeBaseUrl(env.JIRA_BASE_URL);
  const auth1 = basicAuth(env.JIRA_EMAIL, env.JIRA_API_TOKEN);
  const auth2 = hasSecondReviewer ? basicAuth(env.JIRA_EMAIL_2, env.JIRA_API_TOKEN_2) : null;

  const me1 = await api("GET", `${base}/rest/api/3/myself`, auth1);
  let me2 = null;
  if (auth2) {
    me2 = await api("GET", `${base}/rest/api/3/myself`, auth2);
    if (me2.accountId === me1.accountId) {
      throw new Error("JIRA_EMAIL_2 resolves to the same Jira user as JIRA_EMAIL. The second reviewer must be a different user.");
    }
  }
  console.log(`Authenticated as author (accountId ${me1.accountId}).`);
  console.log(hasSecondReviewer ? "Second reviewer account verified (different user)." : "No second reviewer configured.");

  // 1. Confluence SOP page (REST v2)
  const page = await api("POST", `${base}/wiki/api/v2/pages`, auth1, {
    spaceId: env.CONFLUENCE_SPACE_ID,
    status: "current",
    title: SOP.title,
    body: { representation: "storage", value: SOP.body }
  });
  const links = page._links || {};
  const sopUrl = links.base && links.webui ? `${links.base}${links.webui}` : `${base}/wiki${links.webui || ""}`;
  console.log(`Created Confluence page ${page.id}: ${sopUrl}`);

  // 2. Issues
  const keys = {};
  for (const issue of ISSUES) {
    const created = await api("POST", `${base}/rest/api/3/issue`, auth1, {
      fields: {
        project: { key: env.PROJECT_KEY },
        summary: issue.summary,
        issuetype: { name: "Task" },
        description: adf(issue.description)
      }
    });
    keys[issue.id] = created.key;
    console.log(`Created ${created.key} (${issue.id}).`);
  }

  const expectedKeys = ISSUES.every((issue) => keys[issue.id] === issue.id);
  if (!expectedKeys) {
    console.warn("WARNING: created keys differ from FIN-1..FIN-4 (project already had issues?).");
    console.warn(`  Created: ${Object.entries(keys).map(([k, v]) => `${k}->${v}`).join(", ")}`);
    console.warn("  Demo expectations in JUDGES_GUIDE.md refer to FIN-1..FIN-4.");
  }

  // 3. Remote links to the SOP
  for (const issue of ISSUES.filter((i) => i.sopLink)) {
    await api("POST", `${base}/rest/api/3/issue/${keys[issue.id]}/remotelink`, auth1, {
      globalId: `clearance-demo-sop-42-${keys[issue.id]}`,
      relationship: "is specified by",
      object: { url: sopUrl, title: SOP.title }
    });
    console.log(`Linked ${SOP.title} to ${keys[issue.id]}.`);
  }

  // 4. Comments
  for (const issue of ISSUES.filter((i) => i.comment)) {
    const isSecond = issue.comment.by === 2;
    if (isSecond && !auth2) {
      console.log(`MANUAL STEP: second reviewer not configured. Ask a different Jira user to comment on ${keys[issue.id]}:`);
      console.log(`  "${issue.comment.text}"`);
      continue;
    }
    const auth = isSecond ? auth2 : auth1;
    await api("POST", `${base}/rest/api/3/issue/${keys[issue.id]}/comment`, auth, {
      body: adf(issue.comment.text)
    });
    console.log(`Commented on ${keys[issue.id]} (${isSecond ? "second reviewer" : "author"}).`);
  }

  console.log("");
  console.log("Done. Next: open the issues, check the panel results, and see JUDGES_GUIDE.md section 4.");
}

async function main() {
  const mode = parseMode(process.argv.slice(2));
  const { missing, hasSecondReviewer } = checkEnv(mode, process.env);
  if (missing.length) {
    printMissing(missing);
    process.exitCode = 1;
    return;
  }
  if (mode === "dry-run") {
    printPlan(hasSecondReviewer, process.env);
    return;
  }
  await apply(process.env, hasSecondReviewer);
}

main().catch((err) => {
  console.error(`CLEARANCE demo seeder failed: ${err.message}`);
  process.exitCode = 1;
});
