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
import { appendAttestation, getOrCreateSitePqKeypair, getProjectLedger } from "../src/services/ledger.js";
import { extractActor, resolveActionTarget } from "../src/index.js";

/**
 * Deterministic in-memory Forge SQL mock enforcing:
 * - sql.executeDDL() required for CREATE TABLE
 * - UNIQUE(project_key, seq_num) & UNIQUE(project_key, prev_hash) concurrency guards!
 */
function createMockSql() {
  const attestations = [];
  const siteKeys = new Map();
  const policies = new Map();
  const driftEvents = [];
  let nextAttId = 1;
  let nextDriftId = 1;
  let ddlCalls = 0;

  return {
    _state: { attestations, siteKeys, policies, driftEvents, get ddlCalls() { return ddlCalls; } },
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
          if (q.startsWith("DELETE FROM CLEARANCE_SITE_KEYS")) {
            const [delKeyId, delPubKey] = params;
            const cur = siteKeys.get(delKeyId);
            if (cur && cur.pqc_public_key === delPubKey) siteKeys.delete(delKeyId);
            return { rows: [] };
          }

          if (q.includes("FROM CLEARANCE_SITE_KEYS WHERE KEY_ID = ?")) {
            const k = siteKeys.get(params[0]);
            return { rows: k ? [k] : [] };
          }
          if (q.startsWith("INSERT INTO CLEARANCE_SITE_KEYS")) {
            const [key_id, pqc_algorithm, pqc_public_key, key_fingerprint, created_at] = params;
            if (siteKeys.has(key_id)) {
              const err = new Error(`Duplicate entry '${key_id}' for key 'PRIMARY'`);
              err.code = "ER_DUP_ENTRY";
              throw err;
            }
            siteKeys.set(key_id, { key_id, pqc_algorithm, pqc_public_key, key_fingerprint, created_at });
            return { rows: [] };
          }
          if (q.includes("FROM CLEARANCE_PROJECT_POLICIES_V2 WHERE PROJECT_KEY = ?")) {
            const p = policies.get(params[0]);
            return { rows: p ? [p] : [] };
          }
          if (q.startsWith("INSERT INTO CLEARANCE_PROJECT_POLICIES_V2")) {
            const [project_key, policy_pack, confluence_space_key, allow_admin_exception, updated_by, updated_at] = params;
            policies.set(project_key, {
              project_key,
              policy_pack,
              confluence_space_key,
              allow_admin_exception,
              updated_by,
              updated_at
            });
            return { rows: [] };
          }
          if (q.includes("FROM CLEARANCE_ATTESTATIONS_V2 WHERE ISSUE_KEY = ?")) {
            const matches = attestations.filter((r) => r.issue_key === params[0]).sort((a, b) => a.seq_num - b.seq_num);
            const last = matches[matches.length - 1];
            return { rows: last ? [structuredClone(last)] : [] };
          }
          if (q.includes("FROM CLEARANCE_ATTESTATIONS_V2 WHERE PROJECT_KEY = ?") && q.includes("ORDER BY SEQ_NUM DESC LIMIT 1")) {
            const matches = attestations.filter((r) => r.project_key === params[0]).sort((a, b) => a.seq_num - b.seq_num);
            const last = matches[matches.length - 1];
            return { rows: last ? [structuredClone(last)] : [] };
          }
          if (q.includes("FROM CLEARANCE_ATTESTATIONS_V2 WHERE PROJECT_KEY = ?")) {
            const matches = attestations
              .filter((r) => r.project_key === params[0])
              .sort((a, b) => a.seq_num - b.seq_num)
              .map((r) => structuredClone(r));
            return { rows: matches };
          }
          if (q.startsWith("INSERT INTO CLEARANCE_ATTESTATIONS_V2")) {
            const [
              seq_num, issue_key, project_key, policy_pack, score, verdict, evidence_hash, prev_hash, seal_hash,
              pqc_algorithm, pqc_public_key, pqc_signature,
              attested_by, attested_at, rationale, confluence_page_id, confluence_page_url
            ] = params;

            // Enforce REAL MySQL/TiDB UNIQUE constraints to test concurrency race safety!
            if (attestations.some((r) => r.project_key === project_key && r.seq_num === seq_num)) {
              const err = new Error(`Duplicate entry '${project_key}-${seq_num}' for key 'uq_clearance_proj_seq'`);
              err.code = "ER_DUP_ENTRY";
              throw err;
            }
            if (attestations.some((r) => r.project_key === project_key && r.prev_hash === prev_hash)) {
              const err = new Error(`Duplicate entry '${project_key}-${prev_hash}' for key 'uq_clearance_proj_prev'`);
              err.code = "ER_DUP_ENTRY";
              throw err;
            }

            attestations.push({
              id: nextAttId++,
              seq_num, issue_key, project_key, policy_pack, score, verdict, evidence_hash, prev_hash, seal_hash,
              pqc_algorithm, pqc_public_key, pqc_signature,
              attested_by, attested_at, rationale, confluence_page_id, confluence_page_url
            });
            return { rows: [] };
          }
          if (q.startsWith("UPDATE CLEARANCE_ATTESTATIONS_V2 SET CONFLUENCE_PAGE_ID")) {
            const [pageId, pageUrl, id] = params;
            const row = attestations.find((r) => r.id === id);
            if (row) {
              row.confluence_page_id = pageId;
              row.confluence_page_url = pageUrl;
            }
            return { rows: [] };
          }
          if (q.startsWith("DELETE FROM CLEARANCE_DRIFT_EVENTS_V2 WHERE ISSUE_KEY = ? AND SEALED_EVIDENCE_HASH = ?")) {
            const [k, sealedH, currentH] = params;
            for (let i = driftEvents.length - 1; i >= 0; i--) {
              const d = driftEvents[i];
              if (d.issue_key === k && d.sealed_evidence_hash === sealedH && d.current_evidence_hash === currentH) driftEvents.splice(i, 1);
            }
            return { rows: [] };
          }
          if (q.startsWith("DELETE FROM CLEARANCE_DRIFT_EVENTS_V2 WHERE ISSUE_KEY = ?")) {
            const targetKey = params[0];
            for (let i = driftEvents.length - 1; i >= 0; i--) {
              if (driftEvents[i].issue_key === targetKey) driftEvents.splice(i, 1);
            }
            return { rows: [] };
          }
          if (q.startsWith("INSERT INTO CLEARANCE_DRIFT_EVENTS_V2")) {
            const [issue_key, project_key, sealed_evidence_hash, current_evidence_hash, detected_at] = params;
            if (driftEvents.some((d) => d.issue_key === issue_key && d.sealed_evidence_hash === sealed_evidence_hash && d.current_evidence_hash === current_evidence_hash)) {
              const err = new Error(`Duplicate entry '${issue_key}-${current_evidence_hash}' for key 'uq_drift_issue_hashes'`);
              err.code = "ER_DUP_ENTRY";
              throw err;
            }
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

function createMockForgeApi(
  issuesDb,
  { twgEnabled = true, twgGraphqlError = false, isProjectAdmin = true, confluencePagesDb = null, failJiraWrites = 0 } = {}
) {
  let jiraWritesToFail = failJiraWrites;
  const remoteLinksCreated = [];
  const confluencePagesCreated = [];
  const driftLabelsAdded = [];
  const driftCommentsPosted = [];

  const pagesStore = confluencePagesDb || {
    "501": {
      id: "501",
      status: "current",
      title: "PCI-DSS Vault Architecture Spec",
      version: { number: 2 },
      body: { storage: { value: "<p>Approved PCI-DSS v4.0 vault key rotation procedure.</p>" } },
      _links: { base: "https://site.atlassian.net/wiki", webui: "/spaces/FIN/pages/501" }
    },
    "777": {
      id: "777",
      status: "current",
      title: "Remote Linked SOP",
      version: { number: 1 },
      body: { storage: { value: "<p>SOP details for production change control.</p>" } },
      _links: { base: "https://site.atlassian.net/wiki", webui: "/spaces/FIN/pages/777" }
    }
  };

  const makeClient = (isApp) => ({
    async requestTeamworkGraph(query, vars = {}) {
      if (isApp) throw new Error("asApp cannot call Teamwork Graph");
      if (!twgEnabled) return { ok: false, status: 503 };
      if (twgGraphqlError) {
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              data: null,
              errors: [{ message: "Field 'atlassianUserRecentlyViewed' not enabled on sandbox tenant" }]
            };
          }
        };
      }
      if (String(query || "").includes("atlassianUserRecentlyViewed")) {
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              data: {
                atlassianUserRecentlyViewed: {
                  edges: [
                    {
                      node: {
                        __typename: "ConfluencePage",
                        id: "ari:cloud:confluence:cloud-1:page/501",
                        title: "PCI-DSS Vault Architecture Spec"
                      }
                    },
                    {
                      node: {
                        __typename: "ConfluencePage",
                        id: "ari:cloud:confluence:cloud-1:page/888",
                        title: "Unlinked Draft Runbook"
                      }
                    }
                  ]
                }
              }
            };
          }
        };
      }
      return {
        ok: true,
        status: 200,
        async json() { return { data: { atlassianTeams: { edges: [] } } }; }
      };
    },
    async requestJira(routeVal, opts = {}) {
      const pathStr = String(routeVal?.value ?? routeVal);
      if (pathStr.includes("/mypermissions")) {
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              permissions: {
                ADMINISTER_PROJECTS: { havePermission: isProjectAdmin }
              }
            };
          }
        };
      }
      if (pathStr.includes("/myself")) {
        return {
          ok: true,
          status: 200,
          async json() { return { displayName: "Sec Lead" }; }
        };
      }
      if (pathStr.includes("/remotelink") && opts.method === "POST") {
        remoteLinksCreated.push({ path: pathStr, body: JSON.parse(opts.body) });
        return { ok: true, status: 201, async json() { return { id: 999 }; } };
      }
      if (jiraWritesToFail > 0 && (opts.method === "PUT" || (opts.method === "POST" && pathStr.includes("/comment")))) {
        jiraWritesToFail -= 1;
        return { ok: false, status: 503, async json() { return {}; } };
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
            return { issues: Object.keys(issuesDb).map((k) => ({ key: k })), isLast: true };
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
          async json() {
            return {
              results: [
                { id: "sp-eo", key: "EO", name: "Employee Onboarding", type: "global" },
                { id: "sp-fin", key: "FIN", name: "Fintech Compliance", type: "global" }
              ]
            };
          }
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
      if (pathStr.match(/\/pages\/(\d+)/) && (!opts.method || opts.method === "GET")) {
        const pageId = pathStr.match(/\/pages\/(\d+)/)[1];
        const found = pagesStore[pageId];
        if (!found) return { ok: false, status: 404, async json() { return {}; } };
        return { ok: true, status: 200, async json() { return found; } };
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
  });

  return {
    asUser: () => makeClient(false),
    asApp: () => makeClient(true),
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
          duedate: "2026-12-20",
          fixVersions: [{ name: "v2.4.0" }],
          components: [{ name: "Vault" }],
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
      remoteLinks: [
        {
          application: { type: "com.atlassian.confluence" },
          object: {
            title: "PCI-DSS Vault Architecture Spec",
            url: "https://site.atlassian.net/wiki/spaces/FIN/pages/501"
          }
        }
      ]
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

test("orchestrator: full end-to-end seal -> sequential ledger -> workflow validator -> post-seal drift -> Confluence dossier in FIN (never EO!)", async () => {
  const sql = createMockSql();
  const db = makeIssuesFixture();
  const forgeApi = createMockForgeApi(db, { twgEnabled: true, isProjectAdmin: true });

  // 1. Evaluate compliant FIN-10 with live Teamwork Graph + verified Confluence page 501
  const ev1 = await evaluateIssueWithLedger("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(ev1.evaluation.verdict, "APPROVED");
  assert.equal(ev1.evaluation.score, 100);
  assert.equal(ev1.graph.source, "teamwork_graph_live_plus_jira");
  assert.equal(ev1.graph.twgNodesCount, 2); // 1 Jira issue + 1 verified Confluence spec (comments NOT inflated!)

  // 1b. Identity invariance: UI (asUser) and Trigger (asApp) MUST compute the EXACT SAME evidenceHash!
  const evApp = await evaluateIssueWithLedger("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql, useApp: true });
  assert.equal(evApp.evidenceHash, ev1.evidenceHash, "asUser and asApp MUST compute identical SHA3-256 evidenceHash");

  // 2. Seal FIN-10 -> seq_num = 1
  const sealed1 = await sealIssueAttestation("FIN-10", {
    attestedBy: "u-sec",
    rationale: "Passed PCI-DSS Q4 release board",
    cloudId: "cloud-1",
    forgeApi,
    sqlClient: sql
  });
  assert.equal(sealed1.ok, true);
  assert.equal(sealed1.attestation.seq_num, 1);
  assert.equal(sealed1.attestation.verdict, "APPROVED");
  assert.equal(sealed1.attestation.pqc_signature_bytes, 3309);
  assert.equal(sealed1.chainIntegrity.valid, true);

  // 2b. Workflow validator ALLOWS intact APPROVED FIN-10 even after status changes to Done
  //     AND strictly conforms to Forge's `{ result: true }` schema (no extra properties!)
  db["FIN-10"].raw.fields.status = { name: "Done", statusCategory: { key: "done" } };
  const gateApproved = await validateReleaseTransition("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.deepEqual(gateApproved, { result: true }, "Forge jira:workflowValidator MUST return strictly { result: true } with zero extra keys");

  // 3. BLOCKED FIN-11 rejects garbage waiver "aaaaaaaaaa"
  const junkAttempt = await sealIssueAttestation("FIN-11", {
    attestedBy: "u-ciso",
    rationale: "aaaaaaaaaa",
    cloudId: "cloud-1",
    forgeApi,
    sqlClient: sql
  });
  assert.equal(junkAttempt.ok, false);
  assert.equal(junkAttempt.blocked, true);

  // 4. Sealing FIN-11 WITH substantive Project Admin waiver succeeds as NON_COMPLIANT_EXCEPTION (#2)
  const waiverSeal = await sealIssueAttestation("FIN-11", {
    attestedBy: "u-ciso",
    rationale: "Emergency CISO waiver #2026-09 approved during incident bridge",
    cloudId: "cloud-1",
    forgeApi,
    sqlClient: sql
  });
  assert.equal(waiverSeal.ok, true);
  assert.equal(waiverSeal.attestation.seq_num, 2);
  assert.equal(waiverSeal.attestation.verdict, "NON_COMPLIANT_EXCEPTION");
  assert.equal(waiverSeal.attestation.prev_hash, sealed1.attestation.seal_hash);

  // 4b. Workflow validator REJECTS NON_COMPLIANT_EXCEPTION by default!
  const gateException = await validateReleaseTransition("FIN-11", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(gateException.result, false);
  assert.match(gateException.errorMessage, /NON_COMPLIANT_EXCEPTION/);

  // 5. Publish Confluence Audit Dossier for FIN-10 -> MUST pick space FIN (not EO!) & idempotently update to v2
  const pub = await publishAuditDossierForIssue("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(pub.ok, true);
  assert.equal(pub.dossier.spaceKey, "FIN");
  assert.equal(pub.dossier.updated, false);

  const pub2 = await publishAuditDossierForIssue("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(pub2.ok, true);
  assert.equal(pub2.dossier.updated, true);
  assert.equal(pub2.dossier.version, 2);

  // 6. Mutate FIN-10 fixVersion after sealing -> BOTH trigger AND UI panel detect DRIFT_DETECTED_POST_SEAL,
  //    AND firing 2 concurrent drift webhooks posts ONLY 1 Jira drift comment (zero duplicates)!
  db["FIN-10"].raw.fields.fixVersions = [{ name: "v2.5.0-unreviewed" }];
  const [driftRes1, driftRes2] = await Promise.all([
    handlePostSealDriftEvent("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql }),
    handlePostSealDriftEvent("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql })
  ]);
  assert.equal(driftRes1.driftDetected, true);
  assert.equal(driftRes2.driftDetected, true);
  assert.equal(forgeApi._created.driftCommentsPosted.length, 1, "Concurrent drift webhooks MUST post exactly 1 Jira alert comment");

  // 6a. Episode-based drift deduplication: revert FIN-10 back to sealed state -> clears episode,
  //     then mutate to the EXACT SAME fixVersion again -> MUST fire a fresh drift alert!
  db["FIN-10"].raw.fields.fixVersions = [{ name: "v2.4.0" }];
  const revertedRes = await handlePostSealDriftEvent("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(revertedRes.driftDetected, false);
  db["FIN-10"].raw.fields.fixVersions = [{ name: "v2.5.0-unreviewed" }];
  const secondEpisode = await handlePostSealDriftEvent("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(secondEpisode.driftDetected, true);
  assert.equal(secondEpisode.event.inserted, true, "New drift episode after returning to sealed state MUST alert again");
  assert.equal(forgeApi._created.driftCommentsPosted.length, 2);

  const postDriftUi = await evaluateIssueWithLedger("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(postDriftUi.evaluation.effectiveVerdict, "DRIFT_DETECTED_POST_SEAL");

  const gateDrifted = await validateReleaseTransition("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(gateDrifted.result, false);
  assert.match(gateDrifted.errorMessage, /Post-Seal Evidence Drift/i);

  // 7. Project readiness reports dynamic minApprovalScore & verified ledger
  const proj = await evaluateProjectReadiness("FIN", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(proj.minApprovalScore, 80);
  assert.equal(proj.counts.driftDetected, 1);
  assert.equal(proj.chainIntegrity.valid, true);

  // 8. Direct SQL tampering is caught
  sql._state.attestations[0].score = 50;
  const tamperedLedger = await getProjectLedger("FIN", sql);
  assert.equal(tamperedLedger.chainIntegrity.valid, false);
  assert.equal(tamperedLedger.chainIntegrity.errorType, "HASH_TAMPER");
});

test("security/P0: concurrent triple-click on appendAttestation NEVER forks the Forge SQL ledger", async () => {
  const sql = createMockSql();
  const payload = {
    issueKey: "TD-1",
    projectKey: "TD",
    policyPack: "FINTECH_PCI_SOC2",
    score: 100,
    verdict: "APPROVED",
    evidenceHash: "f".repeat(64),
    attestedBy: "Sec Lead [u-sec]",
    rationale: "Concurrent stress test"
  };

  // Fire 3 identical seals in the exact same tick (reproducing the blind audit's triple-click attack!)
  const results = await Promise.all([
    appendAttestation(payload, sql),
    appendAttestation(payload, sql),
    appendAttestation(payload, sql)
  ]);

  assert.equal(results.length, 3);
  const ledger = await getProjectLedger("TD", sql);
  assert.equal(ledger.records.length, 1, "Idempotent concurrent seal MUST insert exactly 1 row");
  assert.equal(ledger.records[0].seq_num, 1);
  assert.equal(ledger.chainIntegrity.valid, true);
  assert.equal(ledger.chainIntegrity.pqcVerifiedCount, 1);

  // Now fire 3 DIFFERENT issues concurrently in the same tick -> MUST serialize cleanly into #2, #3, #4 with ZERO forks!
  await Promise.all([
    appendAttestation({ ...payload, issueKey: "TD-2", evidenceHash: "1".repeat(64) }, sql),
    appendAttestation({ ...payload, issueKey: "TD-3", evidenceHash: "2".repeat(64) }, sql),
    appendAttestation({ ...payload, issueKey: "TD-4", evidenceHash: "3".repeat(64) }, sql)
  ]);

  const ledgerAfter = await getProjectLedger("TD", sql);
  assert.equal(ledgerAfter.records.length, 4);
  assert.deepEqual(ledgerAfter.records.map((r) => r.seq_num), [1, 2, 3, 4]);
  assert.equal(ledgerAfter.chainIntegrity.valid, true);
  assert.equal(ledgerAfter.chainIntegrity.pqcVerifiedCount, 4);
});

test("security/P0: non-admin user is BLOCKED from saveProjectPolicy AND BLOCKED from sealing NON_COMPLIANT_EXCEPTION", async () => {
  const sql = createMockSql();
  const db = makeIssuesFixture();
  const nonAdminApi = createMockForgeApi(db, { twgEnabled: false, isProjectAdmin: false });

  const policyAttempt = await updateProjectPolicySetting("FIN", "ISO27001_CHANGE_CONTROL", "u-dev", sql, {
    forgeApi: nonAdminApi
  });
  assert.equal(policyAttempt.ok, false);
  assert.equal(policyAttempt.forbidden, true);

  const exceptionAttempt = await sealIssueAttestation("FIN-11", {
    attestedBy: "u-dev",
    rationale: "Attempting unauthorized self override on blocked ticket",
    cloudId: "cloud-1",
    forgeApi: nonAdminApi,
    sqlClient: sql
  });
  assert.equal(exceptionAttempt.ok, false);
  assert.equal(exceptionAttempt.forbidden, true);
});

test("security/P0: fake/404 Confluence remote link fails live REST v2 verification and fails CTRL-01", async () => {
  const sql = createMockSql();
  const db = makeIssuesFixture();
  db["FIN-11"].remoteLinks = [
    {
      application: { type: "com.atlassian.confluence" },
      object: {
        title: "TOTALLY BROKEN LINK",
        url: "https://site.atlassian.net/wiki/spaces/FIN/pages/999999999"
      }
    }
  ];
  const forgeApi = createMockForgeApi(db, { twgEnabled: false });
  const ev = await evaluateIssueWithLedger("FIN-11", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(ev.graph.confluencePages.length, 0);
  assert.equal(ev.graph.unverifiedPages.length, 1);
  assert.equal(ev.graph.unverifiedPages[0].verificationStatus, "NOT_FOUND_404");
  assert.equal(ev.evaluation.controls.find((c) => c.code === "CTRL-01").passed, false);
});

test("honesty/P1: Teamwork Graph HTTP 200 with GraphQL errors reports twg_graphql_error (never twg_live)", async () => {
  const db = makeIssuesFixture();
  const forgeApi = createMockForgeApi(db, { twgEnabled: true, twgGraphqlError: true });
  const trace = await traceIssueGraph("FIN-10", { cloudId: "cloud-1", forgeApi });
  assert.equal(trace.ok, true);
  assert.equal(trace.twgQueryStatus, "twg_graphql_error");
  assert.match(trace.twgErrorMessage, /not enabled/i);
  // Still verifies the real remote link page 501 via Confluence REST v2
  assert.equal(trace.counts.confluencePages, 1);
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

test("orchestrator: traceIssueGraph degrades gracefully when Teamwork Graph is unavailable and verifies Jira Remote Links via Confluence v2", async () => {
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

test("security/P1: getOrCreateSitePqKeypair never falls back to ephemeral key when secret store throws, and anchors public key in SQL", async () => {
  const sql = createMockSql();
  const brokenStore = {
    async getSecret() { throw new Error("Forge secret storage outage"); },
    async get() { throw new Error("Forge secret storage outage"); }
  };
  await assert.rejects(
    () => getOrCreateSitePqKeypair(brokenStore, sql),
    /PQC_KEYSTORE_UNAVAILABLE/
  );

  const mem = new Map();
  const workingStore = {
    async getSecret(k) { return mem.get(k) || null; },
    async setSecret(k, v) { mem.set(k, v); },
    async get(k) { return mem.get(k) || null; },
    async set(k, v) { mem.set(k, v); }
  };
  const kp1 = await getOrCreateSitePqKeypair(workingStore, sql);
  const kp2 = await getOrCreateSitePqKeypair(workingStore, sql);
  assert.equal(kp1.publicKeyB64, kp2.publicKeyB64);
  assert.equal(sql._state.siteKeys.size, 1);
});

test("ledger/P1: secret write failure rolls back the SQL anchor row, and a second attempt succeeds", async () => {
  const sql = createMockSql();
  const mem = new Map();
  let failNextSetSecret = true;
  const flakyStore = {
    async getSecret(k) { return mem.get(k) || null; },
    async setSecret(k, v) {
      if (failNextSetSecret) {
        failNextSetSecret = false;
        throw new Error("Forge secret write outage");
      }
      mem.set(k, v);
    },
    async get(k) { return mem.get(k) || null; },
    async set(k, v) { mem.set(k, v); }
  };
  await assert.rejects(
    () => getOrCreateSitePqKeypair(flakyStore, sql),
    /PQC_KEYSTORE_UNAVAILABLE/
  );
  assert.equal(sql._state.siteKeys.size, 0, "Orphan SQL anchor row MUST be deleted after secret write failure");

  const kp = await getOrCreateSitePqKeypair(flakyStore, sql);
  assert.equal(sql._state.siteKeys.size, 1, "Second attempt MUST anchor a fresh key");
  assert.ok(kp.publicKeyB64);
  const again = await getOrCreateSitePqKeypair(flakyStore, sql);
  assert.equal(again.publicKeyB64, kp.publicKeyB64);
});

test("ledger/P1: anchor present in SQL but secret missing after retries reports PQC_KEYSTORE_ORPHANED_ANCHOR", async () => {
  const sql = createMockSql();
  sql._state.siteKeys.set("site-primary-v1", {
    key_id: "site-primary-v1",
    pqc_algorithm: "ML-DSA-65",
    pqc_public_key: "ZmFrZS1wdWJsaWMta2V5",
    key_fingerprint: "0".repeat(64),
    created_at: "2026-12-01T00:00:00.000Z"
  });
  const emptyStore = {
    async getSecret() { return null; },
    async setSecret() {},
    async get() { return null; },
    async set() {}
  };
  await assert.rejects(
    () => getOrCreateSitePqKeypair(emptyStore, sql),
    /PQC_KEYSTORE_ORPHANED_ANCHOR[\s\S]*Recovery/
  );
});

test("gate/P1: validateReleaseTransition blocks a CONDITIONAL sealed record (only APPROVED passes)", async () => {
  const sql = createMockSql();
  const db = makeIssuesFixture();
  const forgeApi = createMockForgeApi(db, { twgEnabled: false, isProjectAdmin: true });
  const ev = await evaluateIssueWithLedger("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  await appendAttestation(
    {
      issueKey: "FIN-10",
      projectKey: "FIN",
      policyPack: "FINTECH_PCI_SOC2",
      score: 70,
      verdict: "CONDITIONAL",
      evidenceHash: ev.evidenceHash,
      attestedBy: "u-sec",
      rationale: "Conditional seal under test"
    },
    sql
  );
  const gate = await validateReleaseTransition("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.deepEqual(Object.keys(gate).sort(), ["errorMessage", "result"], "Gate MUST return only result and errorMessage");
  assert.equal(gate.result, false);
  assert.equal(
    gate.errorMessage,
    "CLEARANCE Gate BLOCKED transition on FIN-10: sealed record #1 is CONDITIONAL (70/80). Resolve open controls and seal an APPROVED attestation."
  );
});

test("orchestrator: label-only seal claim (other installation's ledger) is a hint, never a verdict change", async () => {
  const sql = createMockSql();
  const db = makeIssuesFixture();
  db["FIN-10"].raw.fields.labels = ["pci-scope", "clearance-sealed"];
  const forgeApi = createMockForgeApi(db, { twgEnabled: false });
  const ev = await evaluateIssueWithLedger("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(ev.drift.status, "UNSEALED", "drift is still computed from the local ledger only");
  assert.equal(ev.drift.sealed, false);
  assert.equal(ev.evaluation.effectiveVerdict, "APPROVED");
  assert.equal(ev.ledgerHint.labelClaims, "clearance-sealed");
  assert.equal(ev.ledgerHint.verifiedHere, false);
  assert.match(ev.ledgerHint.note, /not proof/);

  db["FIN-10"].raw.fields.labels = ["pci-scope"];
  const plain = await evaluateIssueWithLedger("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(plain.ledgerHint, null, "no label, no hint");
});

test("actions/P1: explicit issueKey wins for reads, writes refuse a page/request mismatch, actor is deterministic", async () => {
  assert.equal(extractActor({}, { accountId: "acc-invoker" }), "acc-invoker");
  assert.equal(extractActor({ context: { accountId: "acc-ctx" } }), "acc-ctx");
  assert.equal(extractActor({ principal: { accountId: "acc-principal" } }), "acc-principal");
  assert.equal(extractActor({}), "rovo-agent-actor");

  const target = resolveActionTarget(
    { issueKey: "FIN-99", projectKey: "ZZZ", context: { cloudId: "cloud-9", jira: { issueKey: "FIN-10", projectKey: "FIN" } } },
    { accountId: "acc-invoker" }
  );
  assert.equal(target.issueKey, "FIN-99", "Read actions: an explicit issueKey wins over the open page");
  assert.equal(target.contextIssueKey, "FIN-10");
  assert.equal(target.issueConflict, true, "Page context and requested key disagree -> flagged");
  assert.equal(target.projectKey, "ZZZ");
  const onPage = resolveActionTarget({ context: { jira: { issueKey: "FIN-10", projectKey: "FIN" } } });
  assert.equal(onPage.issueKey, "FIN-10", "No explicit key -> the open ticket is used");
  assert.equal(onPage.issueConflict, false);
  assert.equal(target.cloudId, "cloud-9");
  assert.equal(target.actor, "acc-invoker");

  const mod = await import("../src/index.js");
  const refused = await mod.recordAuditAttestationAction(
    { issueKey: "FIN-4", rationale: "x", context: { jira: { issueKey: "FIN-1" } } },
    { accountId: "acc-invoker" }
  );
  assert.equal(refused.ok, false, "Write action refuses when page and requested ticket differ");
  assert.match(refused.error, /viewing FIN-1.*FIN-4/);

  const fallback = resolveActionTarget({ issueKey: "FIN-7" });
  assert.equal(fallback.issueKey, "FIN-7", "Single-event (legacy) calls still read inputs.issueKey");
  assert.equal(fallback.actor, "rovo-agent-actor");
});

test("security/P1: validateReleaseTransition fails CLOSED when Forge SQL ledger is unavailable (never hides drift as Unsealed)", async () => {
  const db = makeIssuesFixture();
  const forgeApi = createMockForgeApi(db, { twgEnabled: false });
  const brokenSql = {
    async executeDDL() { return { rows: [] }; },
    prepare() {
      return {
        bindParams() { return this; },
        async execute() { throw new Error("Forge SQL timeout"); }
      };
    }
  };
  const gate = await validateReleaseTransition("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: brokenSql });
  assert.equal(gate.result, false);
  assert.match(gate.errorMessage, /FAIL-CLOSED/i);
});

test("drift: failed Jira enforcement drops the episode so the next trigger retries (no silent unalerted drift, no duplicate comment)", async () => {
  const db = makeIssuesFixture();
  const sql = createMockSql();
  // The first 3 Jira writes fail with HTTP 503: the seal label PUT (swallowed), then drift label PUT + comment POST
  const forgeApi = createMockForgeApi(db, { failJiraWrites: 3 });
  const sealed = await sealIssueAttestation("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql, attestedBy: "acc-sec" });
  assert.equal(sealed.ok, true);

  db["FIN-10"].raw.fields.fixVersions = [{ name: "v9.9.9-silent-edit" }];

  const first = await handlePostSealDriftEvent("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(first.driftDetected, true);
  assert.equal(first.jiraActions.complete, false);
  assert.equal(first.retryScheduled, true);
  assert.equal(forgeApi._created.driftCommentsPosted.length, 0);
  assert.equal(sql._state.driftEvents.length, 0, "Episode row must be removed so the drift is retried");

  const second = await handlePostSealDriftEvent("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(second.driftDetected, true);
  assert.equal(second.jiraActions.complete, true);
  assert.equal(second.retryScheduled, false);
  assert.equal(forgeApi._created.driftCommentsPosted.length, 1);
  assert.equal(sql._state.driftEvents.length, 1);

  const third = await handlePostSealDriftEvent("FIN-10", { cloudId: "cloud-1", forgeApi, sqlClient: sql });
  assert.equal(third.driftDetected, true);
  assert.equal(forgeApi._created.driftCommentsPosted.length, 1, "Retry must never duplicate the alert comment");
});
