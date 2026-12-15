import test from "node:test";
import assert from "node:assert/strict";
import {
  evaluateIssueWithLedger,
  evaluateProjectReadiness,
  handlePostSealDriftEvent,
  publishAuditDossierForIssue,
  sealIssueAttestation,
  traceIssueGraph,
  updateProjectPolicySetting,
  validateReleaseTransition
} from "../src/services/orchestrator.js";
import { getProjectLedger } from "../src/services/ledger.js";

/**
 * Deterministic in-memory Forge SQL mock supporting all prepared queries used by ledger.js.
 */
function createMockSql() {
  const attestations = [];
  const policies = new Map();
  const driftEvents = [];
  let nextAttId = 1;
  let nextDriftId = 1;

  let ddlCalls = 0;

  return {
    _state: { attestations, policies, driftEvents, get ddlCalls() { return ddlCalls; } },
    async executeDDL(query) {
      const q = query.replace(/\s+/g, " ").trim().toUpperCase();
      if (!q.startsWith("CREATE TABLE")) {
        throw new Error("executeDDL only accepts DDL statements");
      }
      ddlCalls += 1;
      return { rows: [] };
    },
    prepare(query) {
      let params = [];
      return {
        bindParams(...args) {
          params = args;
          return this;
        },
        async execute() {
          const q = query.replace(/\s+/g, " ").trim().toUpperCase();
          if (q.startsWith("CREATE TABLE")) {
            throw new Error("SQL_POLICY_VIOLATION: DDL must use sql.executeDDL(), not sql.prepare()");
          }

          if (q.startsWith("SELECT PROJECT_KEY, POLICY_PACK FROM") || q.startsWith("SELECT PROJECT_KEY, POLICY_PACK,")) {
            const p = policies.get(params[0]);
            return { rows: p ? [p] : [] };
          }
          if (q.startsWith("INSERT INTO CLEARANCE_PROJECT_POLICIES")) {
            const [project_key, policy_pack, updated_by, updated_at] = params;
            policies.set(project_key, { project_key, policy_pack, updated_by, updated_at });
            return { rows: [] };
          }
          if (q.startsWith("SELECT SEAL_HASH FROM CLEARANCE_ATTESTATIONS")) {
            const matches = attestations.filter((r) => r.project_key === params[0]);
            const last = matches[matches.length - 1];
            return { rows: last ? [{ seal_hash: last.seal_hash }] : [] };
          }
          if (q.includes("FROM CLEARANCE_ATTESTATIONS WHERE ISSUE_KEY = ?")) {
            const matches = attestations.filter((r) => r.issue_key === params[0]);
            const last = matches[matches.length - 1];
            return { rows: last ? [structuredClone(last)] : [] };
          }
          if (q.includes("FROM CLEARANCE_ATTESTATIONS WHERE PROJECT_KEY = ?")) {
            const matches = attestations.filter((r) => r.project_key === params[0]).map((r) => structuredClone(r));
            return { rows: matches };
          }
          if (q.startsWith("INSERT INTO CLEARANCE_ATTESTATIONS")) {
            const [
              issue_key, project_key, policy_pack, score, verdict, evidence_hash, prev_hash, seal_hash,
              pqc_algorithm, pqc_public_key, pqc_signature,
              attested_by, attested_at, rationale, confluence_page_id, confluence_page_url
            ] = params;
            attestations.push({
              id: nextAttId++,
              issue_key, project_key, policy_pack, score, verdict, evidence_hash, prev_hash, seal_hash,
              pqc_algorithm, pqc_public_key, pqc_signature,
              attested_by, attested_at, rationale, confluence_page_id, confluence_page_url
            });
            return { rows: [] };
          }
          if (q.startsWith("UPDATE CLEARANCE_ATTESTATIONS SET CONFLUENCE_PAGE_ID")) {
            const [pageId, pageUrl, id] = params;
            const row = attestations.find((r) => r.id === id);
            if (row) {
              row.confluence_page_id = pageId;
              row.confluence_page_url = pageUrl;
            }
            return { rows: [] };
          }
          if (q.startsWith("INSERT INTO CLEARANCE_DRIFT_EVENTS")) {
            const [issue_key, project_key, sealed_evidence_hash, current_evidence_hash, detected_at] = params;
            driftEvents.push({
              id: nextDriftId++,
              issue_key, project_key, sealed_evidence_hash, current_evidence_hash, detected_at
            });
            return { rows: [] };
          }
          throw new Error("Unhandled mock SQL query: " + query);
        }
      };
    }
  };
}

function createMockForgeApi(issuesDb, { twgEnabled = true } = {}) {
  const remoteLinksCreated = [];
  const confluencePagesCreated = [];
  const driftLabelsAdded = [];
  const driftCommentsPosted = [];

  const client = {
    async requestGraph() {
      if (!twgEnabled) return { ok: false, status: 503 };
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            data: {
              graphStore: {
                issueHasConfluencePage: {
                  edges: [
                    {
                      node: {
                        id: "twg-pg-501",
                        title: "PCI-DSS Vault Architecture Spec",
                        links: { webUi: "https://site.atlassian.net/wiki/spaces/FIN/pages/501" }
                      }
                    }
                  ]
                },
                issueIsRelatedToIssue: { edges: [] }
              }
            }
          };
        }
      };
    },
    async requestJira(routeVal, opts = {}) {
      const pathStr = String(routeVal?.value ?? routeVal);
      if (pathStr.includes("/remotelink") && opts.method === "POST") {
        remoteLinksCreated.push({ path: pathStr, body: JSON.parse(opts.body) });
        return { ok: true, status: 201, async json() { return { id: 999 }; } };
      }
      if (pathStr.includes("/comment") && opts.method === "POST") {
        driftCommentsPosted.push({ path: pathStr, body: JSON.parse(opts.body) });
        return { ok: true, status: 201, async json() { return { id: "cmt-drift" }; } };
      }
      if (opts.method === "PUT" && pathStr.includes("/rest/api/3/issue/")) {
        driftLabelsAdded.push({ path: pathStr, body: JSON.parse(opts.body) });
        return { ok: true, status: 204, async json() { return {}; } };
      }
      if (pathStr.includes("/remotelink")) {
        const key = pathStr.match(/\/issue\/([^/?]+)\/remotelink/)?.[1];
        const links = issuesDb[key]?.remoteLinks || [];
        return { ok: true, status: 200, async json() { return links; } };
      }
      if (pathStr.includes("/search/jql")) {
        return {
          ok: true,
          status: 200,
          async json() {
            return { issues: Object.keys(issuesDb).map((k) => ({ key: k })) };
          }
        };
      }
      const key = pathStr.match(/\/issue\/([^/?]+)/)?.[1];
      const item = issuesDb[key];
      if (!item) return { ok: false, status: 404, async json() { return {}; } };
      return { ok: true, status: 200, async json() { return item.raw; } };
    },
    async requestConfluence(routeVal, opts = {}) {
      const pathStr = String(routeVal?.value ?? routeVal);
      if (pathStr.includes("/spaces")) {
        return {
          ok: true,
          status: 200,
          async json() { return { results: [{ id: "sp-1", key: "FIN", name: "Fintech Compliance" }] }; }
        };
      }
      if (pathStr.includes("/pages?") && (!opts.method || opts.method === "GET")) {
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              results: confluencePagesCreated.map((p, idx) => ({
                id: String(987654 + idx),
                title: p.title,
                version: { number: p._ver || 1 }
              }))
            };
          }
        };
      }
      if (pathStr.includes("/pages/") && opts.method === "PUT") {
        const body = JSON.parse(opts.body);
        const existing = confluencePagesCreated[0];
        if (existing) existing._ver = body.version?.number || 2;
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              id: body.id || "987654",
              title: body.title,
              version: { number: body.version?.number || 2 },
              _links: { base: "https://site.atlassian.net/wiki", webui: "/spaces/FIN/pages/987654" }
            };
          }
        };
      }
      if (pathStr.includes("/pages") && opts.method === "POST") {
        const body = JSON.parse(opts.body);
        body._ver = 1;
        confluencePagesCreated.push(body);
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              id: "987654",
              title: body.title,
              version: { number: 1 },
              _links: { base: "https://site.atlassian.net/wiki", webui: "/spaces/FIN/pages/987654" }
            };
          }
        };
      }
      return { ok: false, status: 404 };
    }
  };

  return {
    asUser: () => client,
    asApp: () => client,
    _created: { remoteLinksCreated, confluencePagesCreated, driftLabelsAdded, driftCommentsPosted }
  };
}

function makeIssuesFixture() {
  return {
    "FIN-10": {
      raw: {
        id: "10010",
        key: "FIN-10",
        fields: {
          project: { key: "FIN", name: "Fintech Core" },
          summary: "Enable HSM key rotation for card vault",
          description: "Risk assessment: High PCI impact. Rollback plan: disable rotation flag. CI green & UAT passed.",
          status: { name: "Ready for Release", statusCategory: { key: "indeterminate" } },
          priority: { name: "High" },
          labels: ["pci-scope"],
          creator: { accountId: "u-dev", displayName: "Dev One" },
          assignee: { accountId: "u-dev", displayName: "Dev One" },
          comment: {
            comments: [
              { id: "1", author: { accountId: "u-sec", displayName: "Sec Lead" }, body: "Approved for production release." }
            ]
          },
          issuelinks: []
        }
      },
      remoteLinks: []
    },
    "FIN-11": {
      raw: {
        id: "10011",
        key: "FIN-11",
        fields: {
          project: { key: "FIN", name: "Fintech Core" },
          summary: "Hotfix wire transfer threshold without spec",
          description: "Quick tweak to threshold.",
          status: { name: "In Progress", statusCategory: { key: "indeterminate" } },
          priority: { name: "Critical" },
          labels: [],
          creator: { accountId: "u-dev", displayName: "Dev One" },
          assignee: { accountId: "u-dev", displayName: "Dev One" },
          comment: { comments: [] },
          issuelinks: [
            {
              type: { inward: "is blocked by", outward: "blocks" },
              inwardIssue: {
                key: "SEC-77",
                fields: { summary: "Open vulnerability", status: { name: "Open", statusCategory: { key: "new" } } }
              }
            }
          ]
        }
      },
      remoteLinks: []
    }
  };
}

test("orchestrator: full end-to-end seal -> ledger chain -> post-seal drift detection -> Confluence dossier", async () => {
  const sql = createMockSql();
  const db = makeIssuesFixture();
  const forgeApi = createMockForgeApi(db, { twgEnabled: true });

  // 1. Evaluate compliant FIN-10 with live Teamwork Graph
  const ev1 = await evaluateIssueWithLedger("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(ev1.evaluation.verdict, "APPROVED");
  assert.equal(ev1.evaluation.score, 100);
  assert.equal(ev1.graph.source, "teamwork_graph_live_plus_jira");

  // 2. Seal FIN-10 into Forge SQL SHA-256 chain
  const sealed1 = await sealIssueAttestation("FIN-10", {
    attestedBy: "u-sec",
    rationale: "Passed PCI-DSS Q4 release board",
    cloudId: "cloud-1",
    forgeApi,
    sqlClient: sql
  });
  assert.equal(sealed1.ok, true);
  assert.equal(sealed1.attestation.verdict, "APPROVED");
  assert.equal(sealed1.attestation.pqc_signature_bytes, 3309);
  assert.equal(sealed1.chainIntegrity.valid, true);
  assert.equal(sealed1.chainIntegrity.pqcVerifiedCount, 1);
  assert.equal(sealed1.chainIntegrity.checkedCount, 1);

  // 3. BLOCKED FIN-11 cannot be sealed without explicit waiver rationale >= 10 chars
  const blockedAttempt = await sealIssueAttestation("FIN-11", {
    attestedBy: "u-dev",
    rationale: "ok",
    cloudId: "cloud-1",
    forgeApi,
    sqlClient: sql
  });
  assert.equal(blockedAttempt.ok, false);
  assert.equal(blockedAttempt.blocked, true);

  // 4. Sealing FIN-11 WITH explicit waiver succeeds as NON_COMPLIANT_EXCEPTION and chains onto FIN-10 seal
  const waiverSeal = await sealIssueAttestation("FIN-11", {
    attestedBy: "u-ciso",
    rationale: "Emergency CISO waiver #2026-09 approved during incident bridge",
    cloudId: "cloud-1",
    forgeApi,
    sqlClient: sql
  });
  assert.equal(waiverSeal.ok, true);
  assert.equal(waiverSeal.attestation.verdict, "NON_COMPLIANT_EXCEPTION");
  assert.equal(waiverSeal.attestation.prev_hash, sealed1.attestation.seal_hash);
  assert.equal(waiverSeal.chainIntegrity.valid, true);
  assert.equal(waiverSeal.chainIntegrity.checkedCount, 2);

  // 5. Publish Confluence Audit Dossier for FIN-10 twice -> 1st creates v1, 2nd idempotently updates to v2 (no HTTP 400!)
  const pub = await publishAuditDossierForIssue("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(pub.ok, true);
  assert.equal(pub.dossier.pageId, "987654");
  assert.equal(pub.dossier.updated, false);
  assert.equal(forgeApi._created.confluencePagesCreated.length, 1);
  assert.equal(forgeApi._created.remoteLinksCreated.length, 1);

  const pub2 = await publishAuditDossierForIssue("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(pub2.ok, true);
  assert.equal(pub2.dossier.updated, true);
  assert.equal(pub2.dossier.version, 2);
  assert.equal(forgeApi._created.remoteLinksCreated.length, 1); // no duplicate remote link created!

  // 6. Mutate FIN-10 AFTER sealing -> trigger detects DRIFT_DETECTED_POST_SEAL, logs to Forge SQL,
  //    adds `clearance-drift-detected` label, AND posts forensic drift comment to Jira!
  db["FIN-10"].raw.fields.description = "Edited silently after approval without security review!";
  const driftRes = await handlePostSealDriftEvent("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(driftRes.driftDetected, true);
  assert.equal(sql._state.driftEvents.length, 1);
  assert.equal(driftRes.jiraActions.labelAdded, true);
  assert.equal(driftRes.jiraActions.commentPosted, true);
  assert.equal(forgeApi._created.driftLabelsAdded.length, 1);
  assert.equal(forgeApi._created.driftCommentsPosted.length, 1);

  // 6b. Jira Workflow Validator physically BLOCKS transition on drifted FIN-10, ALLOWS intact FIN-11, and BLOCKS unsealed issues!
  const gateDrifted = await validateReleaseTransition("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(gateDrifted.result, false);
  assert.match(gateDrifted.errorMessage, /Post-Seal Evidence Drift/i);

  const gateIntact = await validateReleaseTransition("FIN-11", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(gateIntact.result, true);

  const postDriftAudit = await evaluateIssueWithLedger("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(postDriftAudit.evaluation.effectiveVerdict, "DRIFT_DETECTED_POST_SEAL");

  // 7. Under original FINTECH_PCI_SOC2 policy: only mutated FIN-10 drifted (FIN-11 seal stays intact)
  const projBeforePolicySwitch = await evaluateProjectReadiness("FIN", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(projBeforePolicySwitch.policyPack, "FINTECH_PCI_SOC2");
  assert.equal(projBeforePolicySwitch.counts.total, 2);
  assert.equal(projBeforePolicySwitch.counts.driftDetected, 1);
  assert.equal(projBeforePolicySwitch.chainIntegrity.valid, true);

  // Switching project policy pack to HEALTHTECH_HIPAA_FDA automatically flags both prior PCI seals for re-attestation!
  await updateProjectPolicySetting("FIN", "HEALTHTECH_HIPAA_FDA", "u-admin", sql);
  const proj = await evaluateProjectReadiness("FIN", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(proj.policyPack, "HEALTHTECH_HIPAA_FDA");
  assert.equal(proj.counts.total, 2);
  assert.equal(proj.counts.driftDetected, 2);
  assert.equal(proj.chainIntegrity.valid, true);

  // 8. Tampering a Forge SQL record directly causes chain verification to FAIL!
  sql._state.attestations[0].score = 50;
  const tamperedLedger = await getProjectLedger("FIN", sql);
  assert.equal(tamperedLedger.chainIntegrity.valid, false);
});

test("regression: generated [CLEARANCE Audit Dossier] pages are excluded from CTRL-01 so a dossier can never self-validate", async () => {
  const sql = createMockSql();
  const db = makeIssuesFixture();
  db["FIN-11"].remoteLinks = [
    {
      application: { type: "com.atlassian.confluence" },
      object: {
        title: "[CLEARANCE Audit Dossier] FIN-11 — FINTECH_PCI_SOC2",
        url: "https://site.atlassian.net/wiki/spaces/FIN/pages/999999"
      }
    }
  ];
  const forgeApi = createMockForgeApi(db, { twgEnabled: false });
  const ev = await evaluateIssueWithLedger("FIN-11", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(ev.graph.confluencePages.length, 0);
  assert.equal(ev.graph.auditDossiers.length, 1);
  assert.equal(ev.evaluation.controls.find((c) => c.code === "CTRL-01").passed, false);
  assert.ok(sql._state.ddlCalls >= 3, "DDL must be executed via sql.executeDDL()");
});

test("entrypoint: src/index.js boots cleanly without ESM/CJS Resolver constructor error and exports all handlers", async () => {
  const mod = await import("../src/index.js");
  assert.equal(typeof mod.resolverHandler, "function");
  assert.equal(typeof mod.driftTriggerHandler, "function");
  assert.equal(typeof mod.workflowValidatorHandler, "function");
  assert.equal(typeof mod.checkReleaseClearanceAction, "function");
  assert.equal(typeof mod.traceContextGraphAction, "function");
  assert.equal(typeof mod.recordAuditAttestationAction, "function");
  assert.equal(typeof mod.generateComplianceDossierAction, "function");
  assert.equal(typeof mod.listProjectReadinessAction, "function");
});

test("orchestrator: traceIssueGraph degrades gracefully when Teamwork Graph is unavailable and fuses Jira Remote Links", async () => {
  const db = makeIssuesFixture();
  db["FIN-10"].remoteLinks = [
    {
      application: { type: "com.atlassian.confluence" },
      object: { title: "Remote Linked SOP", url: "https://site.atlassian.net/wiki/spaces/FIN/pages/777" }
    }
  ];
  const forgeApi = createMockForgeApi(db, { twgEnabled: false });
  const trace = await traceIssueGraph("FIN-10", { cloudId: "cloud-1", forgeApi });
  assert.equal(trace.ok, true);
  assert.equal(trace.twgQueryStatus, "twg_http_503");
  assert.equal(trace.counts.confluencePages, 1);
  assert.ok(trace.edges.some((e) => e.relation === "DOCUMENTED_BY_SPEC"));
});
