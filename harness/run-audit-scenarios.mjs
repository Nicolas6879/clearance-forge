import {
  GENESIS_HASH,
  PQC_ALGORITHM,
  computeChainSealHash,
  computeEvidenceHash,
  detectPostSealDrift,
  generatePqSigningKeypair,
  signSealWithMlDsa65,
  verifyLedgerChain
} from "../src/core/crypto.js";
import { buildConfluenceDossierHtml } from "../src/core/dossier.js";
import { evaluateClearance } from "../src/core/policies.js";

const scenarios = [
  {
    name: "1. Fintech PCI-DSS v4.0 — Fully Compliant Tokenization Release",
    policy: "FINTECH_PCI_SOC2",
    expectedVerdict: "APPROVED",
    ctx: {
      issue: {
        key: "FIN-101",
        summary: "Rotate PCI vault HSM keys",
        status: "Ready for Release",
        priority: "High",
        labels: ["pci-scope"],
        description: "Risk assessment: High PCI impact. Rollback plan: disable rotation toggle. CI green & UAT passed.",
        author: { accountId: "dev-1", displayName: "Maya Engineer" },
        assignee: { accountId: "dev-1", displayName: "Maya Engineer" },
        comments: [{ author: { accountId: "sec-2", displayName: "Carlos Security" }, body: "Approved for production." }]
      },
      graph: {
        source: "teamwork_graph_live_plus_jira",
        confluencePages: [{ id: "101", title: "PCI Vault Rotation SOP", url: "https://site/wiki/101" }],
        linkedIssues: [{ key: "SEC-12", relation: "is blocked by", status: "Done", statusCategory: "done" }]
      }
    }
  },
  {
    name: "2. Fintech SOC2 — Separation of Duties Violation (Author Self-Approved)",
    policy: "FINTECH_PCI_SOC2",
    expectedVerdict: "BLOCKED",
    ctx: {
      issue: {
        key: "FIN-102",
        summary: "Update wire settlement fee limit",
        status: "Ready",
        labels: ["pci-scope"],
        description: "Risk assessment: Medium. Rollback plan: revert config. QA passed.",
        author: { accountId: "dev-1", displayName: "Maya Engineer" },
        assignee: { accountId: "dev-1", displayName: "Maya Engineer" },
        comments: [{ author: { accountId: "dev-1", displayName: "Maya Engineer" }, body: "LGTM Approved!" }]
      },
      graph: {
        source: "teamwork_graph_live_plus_jira",
        confluencePages: [{ id: "102", title: "Settlement Spec", url: "https://site/wiki/102" }],
        linkedIssues: []
      }
    }
  },
  {
    name: "3. HealthTech FDA 21 CFR Part 11 — Missing Validation Protocol (IQ/OQ/PQ)",
    policy: "HEALTHTECH_HIPAA_FDA",
    expectedVerdict: "BLOCKED",
    ctx: {
      issue: {
        key: "MED-201",
        summary: "Update EHR dosage alert threshold",
        status: "In Review",
        labels: ["hipaa", "fda"],
        description: "HIPAA impact analyzed. Rollback plan documented.",
        author: { accountId: "eng-1", displayName: "Elena BioEng" },
        assignee: { accountId: "eng-1", displayName: "Elena BioEng" },
        comments: [{ author: { accountId: "qa-9", displayName: "Dr. Patel QA" }, body: "Approved sign-off." }]
      },
      graph: {
        source: "teamwork_graph_live_plus_jira",
        confluencePages: [{ id: "201", title: "EHR Dosage Clinical SOP", url: "https://site/wiki/201" }],
        linkedIssues: []
      }
    }
  },
  {
    name: "4. Regulated ISO-27001 — Unresolved Critical Security Blocker",
    policy: "ISO27001_CHANGE_CONTROL",
    expectedVerdict: "BLOCKED",
    ctx: {
      issue: {
        key: "OPS-301",
        summary: "Upgrade SCADA telemetry gateway firmware",
        status: "Ready",
        labels: ["iso27001"],
        description: "Risk assessment complete. Rollback plan: reflash v2.4. Validation passed.",
        author: { accountId: "ops-1", displayName: "Liam Ops" },
        assignee: { accountId: "ops-1", displayName: "Liam Ops" },
        comments: [{ author: { accountId: "ops-2", displayName: "Nora Lead" }, body: "Approved." }]
      },
      graph: {
        source: "teamwork_graph_live_plus_jira",
        confluencePages: [{ id: "301", title: "SCADA Gateway SOP", url: "https://site/wiki/301" }],
        linkedIssues: [{ key: "SEC-999", relation: "is blocked by", status: "In Progress", statusCategory: "indeterminate" }]
      }
    }
  }
];

console.log("\n=== CLEARANCE Regulated Industry End-to-End Audit Harness ===\n");

let prevHash = GENESIS_HASH;
const pqKeypair = generatePqSigningKeypair();
const chain = [];
let failed = 0;

for (let i = 0; i < scenarios.length; i++) {
  const s = scenarios[i];
  const ev = evaluateClearance(s.ctx, s.policy);
  const hash = computeEvidenceHash(s.ctx, ev);
  const pass = ev.verdict === s.expectedVerdict;
  if (!pass) failed += 1;

  const attestedAt = new Date(Date.now() + i * 1000).toISOString();
  const sealHash = computeChainSealHash({
    issueKey: ev.issueKey,
    projectKey: ev.issueKey.split("-")[0],
    policyPack: ev.policyPack,
    score: ev.score,
    verdict: ev.verdict,
    evidenceHash: hash,
    prevHash,
    attestedBy: "harness-auditor",
    attestedAt,
    rationale: s.name
  });
  const pqSig = signSealWithMlDsa65(sealHash, pqKeypair.secretKeyB64);
  chain.push({
    id: i + 1,
    issue_key: ev.issueKey,
    project_key: ev.issueKey.split("-")[0],
    policy_pack: ev.policyPack,
    score: ev.score,
    verdict: ev.verdict,
    evidence_hash: hash,
    prev_hash: prevHash,
    seal_hash: sealHash,
    pqc_algorithm: PQC_ALGORITHM,
    pqc_public_key: pqKeypair.publicKeyB64,
    pqc_signature: pqSig.signatureB64,
    attested_by: "harness-auditor",
    attested_at: attestedAt,
    rationale: s.name
  });
  prevHash = sealHash;

  console.log(`${pass ? "[PASS]" : "[FAIL]"} ${s.name}`);
  console.log(`       Verdict=${ev.verdict} (expected ${s.expectedVerdict}) · Score=${ev.score}/100 · SHA3=${hash.slice(0, 14)}… · ML-DSA-65=${pqSig.signatureBytes}B`);
}

// Scenario 5: Ledger integrity + SHA3-256 tamper + ML-DSA-65 signature forgery proof
const intact = verifyLedgerChain(chain);
const tamperedCopy = structuredClone(chain);
tamperedCopy[1].score = 100;
const tamperedCheck = verifyLedgerChain(tamperedCopy);
const forgedSigCopy = structuredClone(chain);
forgedSigCopy[0].pqc_signature = (forgedSigCopy[0].pqc_signature[0] === "A" ? "B" : "A") + forgedSigCopy[0].pqc_signature.slice(1);
const forgedSigCheck = verifyLedgerChain(forgedSigCopy);
const ledgerOk = intact.valid === true && intact.pqcVerifiedCount === chain.length && tamperedCheck.valid === false && forgedSigCheck.valid === false;
if (!ledgerOk) failed += 1;
console.log(`${ledgerOk ? "[PASS]" : "[FAIL]"} 5. Forge SQL SHA3-256 Chain + NIST FIPS 204 ML-DSA-65 Signature Integrity`);
console.log(`       Intact=${intact.valid} (${intact.pqcVerifiedCount}/${intact.checkedCount} ML-DSA-65 verified) · HashTamperCaught=${!tamperedCheck.valid} · PqcForgeryCaught=${!forgedSigCheck.valid}`);

// Scenario 6: Post-Seal Drift + Confluence Dossier Generation
const driftedCtx = structuredClone(scenarios[0].ctx);
driftedCtx.issue.description += " [UNAPPROVED LATE EDIT]";
const driftedEv = evaluateClearance(driftedCtx, "FINTECH_PCI_SOC2");
const driftedHash = computeEvidenceHash(driftedCtx, driftedEv);
const drift = detectPostSealDrift(driftedHash, chain[0]);
const dossierHtml = buildConfluenceDossierHtml({
  evaluation: driftedEv,
  evidenceHash: driftedHash,
  attestation: chain[0],
  graph: driftedCtx.graph,
  driftStatus: drift
});
const driftOk = drift.driftDetected === true && dossierHtml.includes("DRIFT_DETECTED_POST_SEAL");
if (!driftOk) failed += 1;
console.log(`${driftOk ? "[PASS]" : "[FAIL]"} 6. Post-Seal Drift Detection & Confluence Audit Dossier Generation`);
console.log(`       DriftStatus=${drift.status} · DossierBytes=${dossierHtml.length}`);

if (failed > 0) {
  console.error(`\nHARNESS FAILED: ${failed} scenario(s) failed.`);
  process.exit(1);
}
console.log("\nALL 6/6 REGULATED AUDIT SCENARIOS PASSED.\n");
