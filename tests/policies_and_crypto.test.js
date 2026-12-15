import test from "node:test";
import assert from "node:assert/strict";
import {
  GENESIS_HASH,
  PQC_ALGORITHM,
  canonicalStringify,
  computeChainSealHash,
  computeEvidenceHash,
  computeLegacyEvidenceHash,
  detectPostSealDrift,
  generatePqSigningKeypair,
  signSealWithMlDsa65,
  verifyLedgerChain,
  verifyMlDsa65Signature
} from "../src/core/crypto.js";
import { buildConfluenceDossierHtml, buildDossierTitle } from "../src/core/dossier.js";
import { evaluateClearance } from "../src/core/policies.js";

function makeCompliantChange(overrides = {}) {
  return {
    issue: {
      key: "FIN-42",
      projectKey: "FIN",
      summary: "Upgrade PCI-DSS card tokenization vault key rotation",
      status: "Ready for Release",
      priority: "High",
      labels: ["pci-scope", "qa-passed"],
      description: {
        type: "doc",
        content: [
          {
            type: "paragraph",
            content: [
              {
                type: "text",
                text: "Risk assessment: High PCI impact. Rollback plan: toggle feature flag vault_v2_rotation off and revert Helm release. All CI green and UAT signed."
              }
            ]
          }
        ]
      },
      author: { accountId: "acc-dev-1", displayName: "Alice Dev" },
      assignee: { accountId: "acc-dev-1", displayName: "Alice Dev" },
      comments: [
        {
          id: "c1",
          author: { accountId: "acc-sec-2", displayName: "Bob Security Officer" },
          body: "Peer reviewed & Approved for production release after UAT passed."
        }
      ],
      ...(overrides.issue || {})
    },
    graph: {
      source: "teamwork_graph_live_plus_jira",
      twgNodesCount: 6,
      confluencePages: [
        {
          id: "pg-1001",
          title: "SOP-42 PCI Tokenization Vault Specification",
          url: "https://demo.atlassian.net/wiki/spaces/FIN/pages/1001",
          source: "teamwork_graph_twg"
        }
      ],
      linkedIssues: [
        {
          key: "FIN-12",
          summary: "Penetration test findings",
          relation: "is blocked by",
          status: "Done",
          statusCategory: "done"
        }
      ],
      ...(overrides.graph || {})
    }
  };
}

test("evaluateClearance: fully compliant Fintech PCI/SOC2 change scores 100 and returns APPROVED", () => {
  const ctx = makeCompliantChange();
  const ev = evaluateClearance(ctx, "FINTECH_PCI_SOC2");
  assert.equal(ev.score, 100);
  assert.equal(ev.verdict, "APPROVED");
  assert.equal(ev.canSealWithoutWaiver, true);
  assert.equal(ev.failedHardGates.length, 0);
  assert.equal(ev.independentApprovers.length, 1);
  assert.equal(ev.independentApprovers[0].displayName, "Bob Security Officer");
});

test("evaluateClearance: Separation of Duties blocks self-approval even when all other controls pass", () => {
  const ctx = makeCompliantChange({
    issue: {
      comments: [
        {
          id: "c1",
          author: { accountId: "acc-dev-1", displayName: "Alice Dev" },
          body: "Approved by myself, LGTM!"
        }
      ]
    }
  });
  const ev = evaluateClearance(ctx, "FINTECH_PCI_SOC2");
  assert.equal(ev.verdict, "BLOCKED");
  assert.equal(ev.selfApprovalOnly, true);
  assert.ok(ev.score <= 64, `Expected hard-gate cap <=64, got ${ev.score}`);
  assert.ok(ev.failedHardGates.some((g) => g.code === "CTRL-02"));
});

test("evaluateClearance: unresolved blocker issue triggers CTRL-03 hard gate BLOCKED", () => {
  const ctx = makeCompliantChange({
    graph: {
      confluencePages: [{ id: "pg-1", title: "Spec", url: "https://x/wiki/pages/1" }],
      linkedIssues: [
        { key: "SEC-99", summary: "Critical CVE", relation: "is blocked by", status: "In Progress", statusCategory: "indeterminate" }
      ]
    }
  });
  const ev = evaluateClearance(ctx, "FINTECH_PCI_SOC2");
  assert.equal(ev.verdict, "BLOCKED");
  assert.equal(ev.openBlockers.length, 1);
  assert.ok(ev.failedHardGates.some((g) => g.code === "CTRL-03"));
});

test("evaluateClearance: HealthTech HIPAA/FDA enforces CTRL-05 test validation as a hard gate", () => {
  const ctx = makeCompliantChange({
    issue: {
      labels: ["hipaa"],
      description: "Risk assessment: HIPAA PHI change. Rollback plan: restore snapshot.",
      comments: [
        { id: "c1", author: { accountId: "acc-qa-9", displayName: "Dr. QA" }, body: "Approved sign-off." }
      ]
    }
  });
  const evFda = evaluateClearance(ctx, "HEALTHTECH_HIPAA_FDA");
  assert.equal(evFda.verdict, "BLOCKED");
  assert.ok(evFda.failedHardGates.some((g) => g.code === "CTRL-05"));

  // Same change under ISO27001 where CTRL-05 is not a hard gate and threshold is 75 -> score 88 -> APPROVED
  const evIso = evaluateClearance(ctx, "ISO27001_CHANGE_CONTROL");
  assert.equal(evIso.verdict, "APPROVED");
  assert.ok(evIso.score >= 75);
});

test("evaluateClearance: handles empty/null fields safely without throwing or NaN", () => {
  const ev = evaluateClearance({}, "UNKNOWN_PACK");
  assert.equal(ev.policyPack, "FINTECH_PCI_SOC2");
  assert.equal(ev.verdict, "BLOCKED");
  assert.ok(Number.isFinite(ev.score));
  assert.equal(ev.controls.length, 6);
});

test("crypto: canonicalStringify & computeEvidenceHash are deterministic AND detect 1-word edits inside Jira ADF JSON objects", () => {
  assert.equal(canonicalStringify({ b: 2, a: { d: 4, c: 3 } }), canonicalStringify({ a: { c: 3, d: 4 }, b: 2 }));
  const ctx = makeCompliantChange();
  const ev = evaluateClearance(ctx, "FINTECH_PCI_SOC2");
  const h1 = computeEvidenceHash(ctx, ev);
  const h2 = computeEvidenceHash(structuredClone(ctx), structuredClone(ev));
  assert.equal(h1, h2);
  assert.equal(h1.length, 64);

  // Regression test: mutating a Jira ADF JSON object MUST change evidenceHash (never String(obj) === '[object Object]')!
  const editedCtx = structuredClone(ctx);
  editedCtx.issue.description.content[0].content[0].text += " Silent late edit!";
  const h3 = computeEvidenceHash(editedCtx, ev);
  assert.notEqual(h1, h3, "Editing a Jira ADF object description MUST produce a different SHA3-256 evidenceHash");
});

test("crypto: verifyLedgerChain validates intact hash chain and catches single-bit tampering & broken links", () => {
  const rec1Payload = {
    issueKey: "FIN-42",
    projectKey: "FIN",
    policyPack: "FINTECH_PCI_SOC2",
    score: 100,
    verdict: "APPROVED",
    evidenceHash: "a".repeat(64),
    prevHash: GENESIS_HASH,
    attestedBy: "acc-sec-2",
    attestedAt: "2026-12-15T12:00:00.000Z",
    rationale: "Initial release seal"
  };
  const seal1 = computeChainSealHash(rec1Payload);

  const rec2Payload = {
    issueKey: "FIN-43",
    projectKey: "FIN",
    policyPack: "FINTECH_PCI_SOC2",
    score: 90,
    verdict: "APPROVED",
    evidenceHash: "b".repeat(64),
    prevHash: seal1,
    attestedBy: "acc-sec-2",
    attestedAt: "2026-12-15T12:05:00.000Z",
    rationale: "Second seal"
  };
  const seal2 = computeChainSealHash(rec2Payload);

  const rows = [
    { id: 1, ...rec1Payload, seal_hash: seal1, prev_hash: GENESIS_HASH, issue_key: rec1Payload.issueKey, project_key: rec1Payload.projectKey, policy_pack: rec1Payload.policyPack, evidence_hash: rec1Payload.evidenceHash, attested_by: rec1Payload.attestedBy, attested_at: rec1Payload.attestedAt },
    { id: 2, ...rec2Payload, seal_hash: seal2, prev_hash: seal1, issue_key: rec2Payload.issueKey, project_key: rec2Payload.projectKey, policy_pack: rec2Payload.policyPack, evidence_hash: rec2Payload.evidenceHash, attested_by: rec2Payload.attestedBy, attested_at: rec2Payload.attestedAt }
  ];

  const ok = verifyLedgerChain(rows);
  assert.equal(ok.valid, true);
  assert.equal(ok.checkedCount, 2);
  assert.equal(ok.headHash, seal2);

  // Tamper score on record #1 from 100 -> 99
  const tampered = structuredClone(rows);
  tampered[0].score = 99;
  const bad = verifyLedgerChain(tampered);
  assert.equal(bad.valid, false);
  assert.equal(bad.brokenAtId, 1);
  assert.match(bad.reason, /SEAL_HASH_MISMATCH/);

  // Break prev_hash link on record #2
  const brokenLink = structuredClone(rows);
  brokenLink[1].prev_hash = "f".repeat(64);
  const badLink = verifyLedgerChain(brokenLink);
  assert.equal(badLink.valid, false);
  assert.equal(badLink.brokenAtId, 2);
  assert.match(badLink.reason, /BROKEN_PREV_HASH_LINK/);
});

test("crypto: NIST FIPS 204 ML-DSA-65 keygen, sign, verify, and 1-bit signature forgery detection", () => {
  const kp = generatePqSigningKeypair();
  assert.equal(kp.algorithm, PQC_ALGORITHM);
  assert.equal(kp.publicKeyBytes, 1952);

  const seal = "a".repeat(64);
  const signed = signSealWithMlDsa65(seal, kp.secretKeyB64);
  assert.equal(signed.signatureBytes, 3309);
  assert.equal(verifyMlDsa65Signature(seal, signed.signatureB64, kp.publicKeyB64), true);

  // Flip 1 character in signature -> MUST fail verification
  const corruptedSig = (signed.signatureB64[0] === "A" ? "B" : "A") + signed.signatureB64.slice(1);
  assert.equal(verifyMlDsa65Signature(seal, corruptedSig, kp.publicKeyB64), false);

  // Wrong message -> MUST fail verification
  assert.equal(verifyMlDsa65Signature("b".repeat(64), signed.signatureB64, kp.publicKeyB64), false);

  // Verify ledger chain catches corrupted ML-DSA-65 signature even if SHA3-256 hash matches!
  const rowPayload = {
    issueKey: "FIN-42",
    projectKey: "FIN",
    policyPack: "FINTECH_PCI_SOC2",
    score: 100,
    verdict: "APPROVED",
    evidenceHash: "e".repeat(64),
    prevHash: GENESIS_HASH,
    attestedBy: "acc-sec-2",
    attestedAt: "2026-12-15T12:00:00.000Z",
    rationale: "PQC seal"
  };
  const validSeal = computeChainSealHash(rowPayload);
  const validSig = signSealWithMlDsa65(validSeal, kp.secretKeyB64);
  const row = {
    id: 1,
    issue_key: rowPayload.issueKey,
    project_key: rowPayload.projectKey,
    policy_pack: rowPayload.policyPack,
    score: rowPayload.score,
    verdict: rowPayload.verdict,
    evidence_hash: rowPayload.evidenceHash,
    prev_hash: GENESIS_HASH,
    seal_hash: validSeal,
    pqc_algorithm: PQC_ALGORITHM,
    pqc_public_key: kp.publicKeyB64,
    pqc_signature: validSig.signatureB64,
    attested_by: rowPayload.attestedBy,
    attested_at: rowPayload.attestedAt,
    rationale: rowPayload.rationale
  };
  const okChain = verifyLedgerChain([row]);
  assert.equal(okChain.valid, true);
  assert.equal(okChain.pqcVerifiedCount, 1);
  assert.equal(okChain.reason, "CHAIN_AND_ML_DSA_65_VERIFIED");

  const forgedRow = { ...row, pqc_signature: (validSig.signatureB64[0] === "A" ? "B" : "A") + validSig.signatureB64.slice(1) };
  const badSigChain = verifyLedgerChain([forgedRow]);
  assert.equal(badSigChain.valid, false);
  assert.match(badSigChain.reason, /PQC_SIGNATURE_INVALID/);
});

test("regression: seals created with the legacy v2.x hash do NOT raise false Post-Seal Drift, but real edits after a canonical seal still do", () => {
  const ctx = makeCompliantChange();
  const ev = evaluateClearance(ctx, "FINTECH_PCI_SOC2");
  const legacy = computeLegacyEvidenceHash(ctx, ev);
  const current = computeEvidenceHash(ctx, ev);
  assert.notEqual(legacy, current);

  const legacySeal = { evidence_hash: legacy, seal_hash: "c".repeat(64), verdict: "APPROVED" };
  const untouched = detectPostSealDrift(current, legacySeal, [legacy]);
  assert.equal(untouched.driftDetected, false);
  assert.equal(untouched.status, "SEAL_INTACT");

  // A canonical (v3) seal followed by a real ADF edit MUST still drift
  const canonicalSeal = { evidence_hash: current, seal_hash: "d".repeat(64), verdict: "APPROVED" };
  const edited = structuredClone(ctx);
  edited.issue.description.content[0].content[0].text += " late edit";
  const editedHash = computeEvidenceHash(edited, ev);
  const drifted = detectPostSealDrift(editedHash, canonicalSeal, [computeLegacyEvidenceHash(edited, ev)]);
  assert.equal(drifted.driftDetected, true);
});

test("crypto: detectPostSealDrift distinguishes SEAL_INTACT vs DRIFT_DETECTED_POST_SEAL", () => {
  const intact = detectPostSealDrift("a".repeat(64), { evidence_hash: "a".repeat(64), seal_hash: "c".repeat(64), verdict: "APPROVED" });
  assert.equal(intact.sealed, true);
  assert.equal(intact.driftDetected, false);
  assert.equal(intact.status, "SEAL_INTACT");

  const drifted = detectPostSealDrift("b".repeat(64), { evidence_hash: "a".repeat(64), seal_hash: "c".repeat(64), verdict: "APPROVED" });
  assert.equal(drifted.sealed, true);
  assert.equal(drifted.driftDetected, true);
  assert.equal(drifted.status, "DRIFT_DETECTED_POST_SEAL");
});

test("dossier: generates valid Confluence storage XHTML and safely escapes malicious XML/HTML payloads", () => {
  const ctx = makeCompliantChange({
    issue: { summary: "Deploy <script>alert(1)</script> & Tokenization" }
  });
  const ev = evaluateClearance(ctx, "FINTECH_PCI_SOC2");
  const html = buildConfluenceDossierHtml({
    evaluation: ev,
    evidenceHash: "d".repeat(64),
    attestation: null,
    graph: ctx.graph,
    driftStatus: { status: "UNSEALED" }
  });
  assert.equal(buildDossierTitle("FIN-42", "FINTECH_PCI_SOC2"), "[CLEARANCE Audit Dossier] FIN-42 — FINTECH_PCI_SOC2");
  assert.ok(!html.includes("<script>"), "Must escape raw script tags in Confluence XHTML");
  assert.ok(html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
  assert.ok(html.includes("CTRL-01"));
  assert.ok(html.includes("SOP-42 PCI Tokenization Vault Specification"));
});
