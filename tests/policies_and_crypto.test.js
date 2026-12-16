import test from "node:test";
import assert from "node:assert/strict";
import {
  GENESIS_HASH,
  PQC_ALGORITHM,
  canonicalStringify,
  computeChainSealHash,
  computeEvidenceHash,
  detectPostSealDrift,
  generatePqSigningKeypair,
  signSealWithMlDsa65,
  verifyLedgerChain,
  verifyMlDsa65Signature
} from "../src/core/crypto.js";
import { buildConfluenceDossierHtml, buildDossierTitle } from "../src/core/dossier.js";
import {
  classifyReviewComment,
  evaluateClearance,
  validateExceptionRationale
} from "../src/core/policies.js";
import { selectBestConfluenceSpace } from "../src/services/teamworkGraph.js";
import { verifyOfflineAttestationRecord } from "../harness/verify-seal.mjs";

function makeCompliantChange(overrides = {}) {
  return {
    issue: {
      key: "FIN-42",
      projectKey: "FIN",
      summary: "Upgrade PCI-DSS card tokenization vault key rotation",
      status: "Ready for Release",
      priority: "High",
      duedate: "2026-12-20",
      fixVersions: ["v2.4.0"],
      components: ["TokenizationVault"],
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
      twgQueryStatus: "twg_live",
      twgNodesCount: 3,
      confluencePages: [
        {
          id: "1001",
          pageId: "1001",
          title: "SOP-42 PCI Tokenization Vault Specification",
          url: "https://demo.atlassian.net/wiki/spaces/FIN/pages/1001",
          source: "teamwork_graph_twg",
          verified: true,
          confluenceVersion: 3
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

test("security/P0: negation-aware policy engine rejects 'NOT approved / I reject', 'NO rollback plan', 'Tests did NOT pass', AND cross-clause bypasses", () => {
  assert.equal(classifyReviewComment("NOT approved. I reject this change."), "REJECTED");
  assert.equal(classifyReviewComment("Do not ship — changes requested."), "REJECTED");
  assert.equal(classifyReviewComment("Is this approved? Not yet."), "NEUTRAL");
  assert.equal(classifyReviewComment("LGTM but tests are failing"), "REJECTED");
  assert.equal(classifyReviewComment("Approved pending security review"), "REJECTED");
  assert.equal(classifyReviewComment("Approved, however rollback is missing"), "REJECTED");
  assert.equal(classifyReviewComment("LGTM, but I haven't tested it"), "REJECTED");
  assert.equal(classifyReviewComment("Approved. Actually, wait, revert."), "REJECTED");
  assert.equal(classifyReviewComment("Aprobado, pero las pruebas fallan"), "REJECTED");
  assert.equal(classifyReviewComment("Approved - blocked by security review"), "REJECTED");
  assert.equal(classifyReviewComment("Approved, blockers remain"), "REJECTED");
  assert.equal(classifyReviewComment("Approved. Not."), "REJECTED");
  assert.equal(classifyReviewComment("Approved. Just kidding."), "REJECTED");
  assert.equal(classifyReviewComment("LGTM, hold the release"), "REJECTED");
  assert.equal(classifyReviewComment("Approved after fixing the SQL injection"), "REJECTED");
  assert.equal(classifyReviewComment("Approved if the DBA agrees"), "REJECTED");
  assert.equal(classifyReviewComment("Approved, untested"), "REJECTED");
  assert.equal(classifyReviewComment("Approved, tests are red"), "REJECTED");
  assert.equal(classifyReviewComment("Approved, issues remain"), "REJECTED");
  assert.equal(classifyReviewComment("Approved, haven't looked at the code"), "REJECTED");
  // Strict whitelist regression: all 15 adversarial caveats/conditions MUST fail closed (never APPROVED!)
  const whitelistBypasses = [
    "Approved once CI is green",
    "Approved (conditionally)",
    "Aprobado con condiciones",
    "Approved, needs another review",
    "Approved, waiting on legal",
    "Approved, will test later",
    "Approved, tests flaky",
    "Approved, coverage dropped",
    "Approved, no blockers except the CVE",
    "Approved, except the auth module",
    "Approved, minus the migration",
    "Approved, sandbox only",
    "Approved, rolled back",
    "Approved, no objections. Sike.",
    "Approved 👎",
    "Approved, tests passed initially",
    "Approved, no issues found initially"
  ];
  for (const phrase of whitelistBypasses) {
    assert.notEqual(classifyReviewComment(phrase), "APPROVED", `Whitelist MUST reject conditional/caveated comment: "${phrase}"`);
  }
  // Unrecognized extra prose returns NEUTRAL (fails closed without falsely vetoing another reviewer's approval!)
  assert.equal(classifyReviewComment("Approved, tests passed initially"), "NEUTRAL");

  // Natural legitimate approvals MUST pass cleanly
  const naturalApprovals = [
    "Approved, no blockers",
    "approved with no objections, tests are not failing",
    "Approved per SOP-42",
    "Approved for production release 4.2",
    "Approved for the production release",
    "*Approved* for production",
    "Approved for production, great work team",
    "LGTM, merged",
    "Approved, no blockers. Cheers."
  ];
  for (const okPhrase of naturalApprovals) {
    assert.equal(classifyReviewComment(okPhrase), "APPROVED", `Natural approval MUST pass: "${okPhrase}"`);
  }
  assert.equal(classifyReviewComment("LGTM, zero issues found — approved for production."), "APPROVED");
  assert.equal(classifyReviewComment("Approved for production release."), "APPROVED");

  const adversarialCtx = makeCompliantChange({
    issue: {
      labels: [],
      description: "NO rollback plan exists. Tests did NOT pass in staging. No risk assessment performed.",
      comments: [
        {
          id: "c1",
          author: { accountId: "acc-sec-2", displayName: "Bob Security Officer" },
          body: "NOT approved. I reject this change until rollback and tests are complete."
        }
      ]
    }
  });

  const ev = evaluateClearance(adversarialCtx, "FINTECH_PCI_SOC2");
  assert.equal(ev.verdict, "BLOCKED");
  assert.equal(ev.independentApprovers.length, 0);
  assert.equal(ev.independentRejections.length, 1);
  assert.equal(ev.controls.find((c) => c.code === "CTRL-02").passed, false);
  assert.equal(ev.controls.find((c) => c.code === "CTRL-04").passed, false);
  assert.equal(ev.controls.find((c) => c.code === "CTRL-05").passed, false);
  assert.equal(ev.controls.find((c) => c.code === "CTRL-06").passed, false);
});

test("security/P0: subsequent independent rejection revokes earlier approval AND spam keyword stuffing fails", () => {
  const ctx = makeCompliantChange({
    issue: {
      labels: [],
      description: "rollback rollback rollback",
      comments: [
        { id: "c1", author: { accountId: "acc-sec-2", displayName: "Bob" }, body: "Approved initially." },
        { id: "c2", author: { accountId: "acc-sec-2", displayName: "Bob" }, body: "Wait — NOT approved, I reject this after finding an issue." }
      ]
    }
  });
  const ev = evaluateClearance(ctx, "FINTECH_PCI_SOC2");
  assert.equal(ev.verdict, "BLOCKED");
  assert.equal(ev.controls.find((c) => c.code === "CTRL-02").passed, false);
  assert.equal(ev.controls.find((c) => c.code === "CTRL-04").passed, false);
});

test("security/P0: unverified/404 Confluence pages fail CTRL-01 with explicit broken link message", () => {
  const ctx = makeCompliantChange({
    graph: {
      confluencePages: [],
      unverifiedPages: [
        {
          id: "999999999",
          title: "TOTALLY BROKEN LINK",
          url: "https://demo.atlassian.net/wiki/spaces/FIN/pages/999999999",
          verified: false,
          verificationStatus: "NOT_FOUND_404"
        }
      ],
      linkedIssues: []
    }
  });
  const ev = evaluateClearance(ctx, "FINTECH_PCI_SOC2");
  assert.equal(ev.verdict, "BLOCKED");
  const ctrl01 = ev.controls.find((c) => c.code === "CTRL-01");
  assert.equal(ctrl01.passed, false);
  assert.match(ctrl01.evidence, /NOT_FOUND_404/);
});

test("security/P0: validateExceptionRationale rejects garbage waivers ('aaaaaaaaaa', short text, repeated words)", () => {
  assert.equal(validateExceptionRationale("").ok, false);
  assert.equal(validateExceptionRationale("            ").ok, false);
  assert.equal(validateExceptionRationale("aaaaaaaaaa").ok, false);
  assert.equal(validateExceptionRationale("aaaaaaaaaaaaaaa").ok, false);
  assert.equal(validateExceptionRationale("ok ok ok ok ok ok").ok, false);
  assert.equal(validateExceptionRationale("Emergency CISO override INC-2026-19 approved on incident bridge").ok, true);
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
      confluencePages: [{ id: "1", title: "Spec", url: "https://x/wiki/pages/1", verified: true }],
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

test("crypto: computeEvidenceHash excludes Jira workflow status transition but catches ADF, duedate, fixVersions & component edits", () => {
  assert.equal(canonicalStringify({ b: 2, a: { d: 4, c: 3 } }), canonicalStringify({ a: { c: 3, d: 4 }, b: 2 }));
  const ctx = makeCompliantChange();
  const ev = evaluateClearance(ctx, "FINTECH_PCI_SOC2");
  const h1 = computeEvidenceHash(ctx, ev);

  // Moving issue status from "Ready for Release" -> "Done" MUST NOT trigger false drift!
  const transitioned = structuredClone(ctx);
  transitioned.issue.status = "Done";
  assert.equal(computeEvidenceHash(transitioned, ev), h1);

  // Locale difference ("Crítica" vs "Critical") with identical priorityId MUST NOT trigger false drift!
  const spanishCtx = structuredClone(ctx);
  spanishCtx.issue.priorityId = "10000";
  spanishCtx.issue.priority = "Crítica";
  const englishCtx = structuredClone(ctx);
  englishCtx.issue.priorityId = "10000";
  englishCtx.issue.priority = "Critical";
  assert.equal(computeEvidenceHash(spanishCtx, ev), computeEvidenceHash(englishCtx, ev));

  // Editing ADF description MUST change hash
  const editedAdf = structuredClone(ctx);
  editedAdf.issue.description.content[0].content[0].text += " Silent late edit!";
  assert.notEqual(computeEvidenceHash(editedAdf, ev), h1);

  // Editing duedate, fixVersions, or components MUST change hash
  const editedDue = structuredClone(ctx);
  editedDue.issue.duedate = "2027-03-01";
  assert.notEqual(computeEvidenceHash(editedDue, ev), h1);

  const editedVer = structuredClone(ctx);
  editedVer.issue.fixVersions = ["v2.5.0-gamma"];
  assert.notEqual(computeEvidenceHash(editedVer, ev), h1);
});

test("crypto: verifyLedgerChain validates intact chain, catches tampering, broken prev_hash, forged ML-DSA-65 sig & rogue public key", () => {
  const kp = generatePqSigningKeypair();
  const rogueKp = generatePqSigningKeypair();
  assert.equal(kp.algorithm, PQC_ALGORITHM);
  assert.equal(kp.publicKeyBytes, 1952);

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
  const sig1 = signSealWithMlDsa65(seal1, kp.secretKeyB64);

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
  const sig2 = signSealWithMlDsa65(seal2, kp.secretKeyB64);

  const rows = [
    {
      id: 1, seq_num: 1, ...rec1Payload,
      seal_hash: seal1, prev_hash: GENESIS_HASH,
      pqc_algorithm: PQC_ALGORITHM, pqc_public_key: kp.publicKeyB64, pqc_signature: sig1.signatureB64,
      issue_key: rec1Payload.issueKey, project_key: rec1Payload.projectKey, policy_pack: rec1Payload.policyPack,
      evidence_hash: rec1Payload.evidenceHash, attested_by: rec1Payload.attestedBy, attested_at: rec1Payload.attestedAt
    },
    {
      id: 2, seq_num: 2, ...rec2Payload,
      seal_hash: seal2, prev_hash: seal1,
      pqc_algorithm: PQC_ALGORITHM, pqc_public_key: kp.publicKeyB64, pqc_signature: sig2.signatureB64,
      issue_key: rec2Payload.issueKey, project_key: rec2Payload.projectKey, policy_pack: rec2Payload.policyPack,
      evidence_hash: rec2Payload.evidenceHash, attested_by: rec2Payload.attestedBy, attested_at: rec2Payload.attestedAt
    }
  ];

  const ok = verifyLedgerChain(rows, { expectedPublicKeyB64: kp.publicKeyB64 });
  assert.equal(ok.valid, true);
  assert.equal(ok.pqcVerifiedCount, 2);
  assert.equal(ok.reason, "CHAIN_AND_ML_DSA_65_VERIFIED");

  // Rogue key pinning check
  const wrongKey = verifyLedgerChain(rows, { expectedPublicKeyB64: rogueKp.publicKeyB64 });
  assert.equal(wrongKey.valid, false);
  assert.equal(wrongKey.errorType, "PUBLIC_KEY_MISMATCH");

  // Tamper score -> HASH_TAMPER
  const tampered = structuredClone(rows);
  tampered[0].score = 99;
  const bad = verifyLedgerChain(tampered);
  assert.equal(bad.valid, false);
  assert.equal(bad.errorType, "HASH_TAMPER");

  // Fork prev_hash -> CHAIN_FORK
  const forked = structuredClone(rows);
  forked[1].prev_hash = GENESIS_HASH;
  const badLink = verifyLedgerChain(forked);
  assert.equal(badLink.valid, false);
  assert.equal(badLink.errorType, "CHAIN_FORK");

  // Flip 1 character in ML-DSA-65 signature -> PQC_SIGNATURE_INVALID
  const forged = structuredClone(rows);
  forged[0].pqc_signature = (sig1.signatureB64[0] === "A" ? "B" : "A") + sig1.signatureB64.slice(1);
  const badSig = verifyLedgerChain(forged);
  assert.equal(badSig.valid, false);
  assert.equal(badSig.errorType, "PQC_SIGNATURE_INVALID");
});

test("crypto: detectPostSealDrift distinguishes SEAL_INTACT vs DRIFT_DETECTED_POST_SEAL", () => {
  const intact = detectPostSealDrift("a".repeat(64), { evidence_hash: "a".repeat(64), seal_hash: "c".repeat(64), verdict: "APPROVED" });
  assert.equal(intact.driftDetected, false);
  assert.equal(intact.status, "SEAL_INTACT");

  const drifted = detectPostSealDrift("b".repeat(64), { evidence_hash: "a".repeat(64), seal_hash: "c".repeat(64), verdict: "APPROVED" });
  assert.equal(drifted.driftDetected, true);
  assert.equal(drifted.status, "DRIFT_DETECTED_POST_SEAL");
});

test("dossier: embeds FULL offline-verifiable ML-DSA-65 key & signature and escapes XSS payloads", () => {
  const kp = generatePqSigningKeypair();
  const seal = "e".repeat(64);
  const sig = signSealWithMlDsa65(seal, kp.secretKeyB64);

  const ctx = makeCompliantChange({
    issue: { summary: "Deploy <script>alert(1)</script> & Tokenization" }
  });
  const ev = evaluateClearance(ctx, "FINTECH_PCI_SOC2");
  const html = buildConfluenceDossierHtml({
    evaluation: ev,
    evidenceHash: "d".repeat(64),
    attestation: {
      seq_num: 1,
      verdict: "APPROVED",
      evidence_hash: "d".repeat(64),
      prev_hash: GENESIS_HASH,
      seal_hash: seal,
      pqc_algorithm: PQC_ALGORITHM,
      pqc_public_key: kp.publicKeyB64,
      pqc_signature: sig.signatureB64,
      attested_by: "Bob Security Officer [acc-sec-2]",
      attested_at: "2026-12-15T12:00:00.000Z",
      rationale: "Verified Q4 release"
    },
    graph: ctx.graph,
    driftStatus: { status: "SEAL_INTACT" }
  });

  assert.equal(buildDossierTitle("FIN-42", "FINTECH_PCI_SOC2"), "[CLEARANCE Audit Dossier] FIN-42 — FINTECH_PCI_SOC2");
  assert.ok(!html.includes("<script>"), "Must escape raw script tags in Confluence XHTML");
  assert.ok(html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
  const cmdMatch = html.match(/--record-b64\s+([A-Za-z0-9+/=]+)\s+--pinned-fp\s+([0-9a-f]{64})/);
  assert.ok(cmdMatch, "Must include full --record-b64 and --pinned-fp offline verify command");
  const decoded = JSON.parse(Buffer.from(cmdMatch[1], "base64").toString("utf8"));
  // Recompute real seal hash for decoded bundle and verify full offline recomputation + pinned FP
  const realSeal = computeChainSealHash(decoded);
  const realSig = signSealWithMlDsa65(realSeal, kp.secretKeyB64);
  const verified = verifyOfflineAttestationRecord(
    { ...decoded, sealHash: realSeal, pqcSignature: realSig.signatureB64 },
    { pinnedFp: cmdMatch[2] }
  );
  assert.equal(verified.valid, true);
  // Tampering any field in decoded record MUST fail offline verification!
  const tampered = verifyOfflineAttestationRecord(
    { ...decoded, score: 12, sealHash: realSeal, pqcSignature: realSig.signatureB64 },
    { pinnedFp: cmdMatch[2] }
  );
  assert.equal(tampered.valid, false);
  assert.equal(tampered.hashMatches, false);
  assert.equal(verifyMlDsa65Signature(seal, sig.signatureB64, kp.publicKeyB64), true);
});

test("spaces: selectBestConfluenceSpace avoids Employee Onboarding (EO) and picks matching project/compliance space", () => {
  const spaces = [
    { id: "1", key: "EO", name: "Employee Onboarding", type: "global" },
    { id: "2", key: "~12345", name: "Personal Space", type: "personal" },
    { id: "3", key: "DDS", name: "Software Engineering & Compliance", type: "global" },
    { id: "4", key: "FIN", name: "Fintech Core", type: "global" }
  ];
  assert.equal(selectBestConfluenceSpace(spaces, { projectKey: "FIN", projectName: "Fintech" }).key, "FIN");
  assert.equal(selectBestConfluenceSpace(spaces, { projectKey: "PLAT", projectName: "Platform" }).key, "DDS");
  assert.equal(selectBestConfluenceSpace(spaces, { preferredSpaceKey: "DDS", projectKey: "FIN" }).key, "DDS");
});

test("policy/revocation: withdrawal, revocation, no-go and explicit refusal phrases classify as REJECTED", () => {
  const revocations = [
    "I withdraw my approval",
    "Approval withdrawn",
    "approval revoked",
    "My approval is revoked",
    "Please don't ship",
    "don't merge",
    "do not deploy",
    "-1",
    "blocking this",
    "No-go",
    "not good to go",
    "I don't approve",
    "I can't approve",
    "I won't approve"
  ];
  for (const phrase of revocations) {
    assert.equal(classifyReviewComment(phrase), "REJECTED", `Revocation MUST yield REJECTED: "${phrase}"`);
  }
  // Benign phrases must survive the new revocation rules
  assert.equal(classifyReviewComment("Approved, no blockers"), "APPROVED");
  assert.equal(classifyReviewComment("Approved, no blockers. Cheers."), "APPROVED");
  assert.equal(classifyReviewComment("+1 approved"), "APPROVED");
});

test("policy/revocation: an approval followed by withdrawal from the same reviewer BLOCKS the change (CTRL-02 fails)", () => {
  const withdrawn = makeCompliantChange({
    issue: {
      comments: [
        { id: "c1", author: { accountId: "acc-sec-2", displayName: "Bob" }, body: "Approved" },
        { id: "c2", author: { accountId: "acc-sec-2", displayName: "Bob" }, body: "I withdraw my approval" }
      ]
    }
  });
  const ev = evaluateClearance(withdrawn, "FINTECH_PCI_SOC2");
  assert.equal(ev.verdict, "BLOCKED");
  assert.equal(ev.controls.find((c) => c.code === "CTRL-02").passed, false);

  const otherReviewerBlocks = makeCompliantChange({
    issue: {
      comments: [
        { id: "c1", author: { accountId: "acc-sec-2", displayName: "Bob" }, body: "Approved" },
        { id: "c2", author: { accountId: "acc-rev-3", displayName: "Eve" }, body: "Please don't ship" }
      ]
    }
  });
  const ev2 = evaluateClearance(otherReviewerBlocks, "FINTECH_PCI_SOC2");
  assert.equal(ev2.verdict, "BLOCKED");
  assert.equal(ev2.controls.find((c) => c.code === "CTRL-02").passed, false);
});

test("policy/false-neutral: legitimate approval phrasings classify as APPROVED", () => {
  const approvals = [
    "Approved. All good.",
    "Approved. Looks great",
    "Approved. Tests pass.",
    "Approved - meets PCI requirements",
    "I approve",
    "I approve this change.",
    "Approving this release.",
    "Release approved",
    "Compliance approved.",
    "Approved by the release board",
    "Approved. Gracias",
    "Approved! Great job",
    "Approved. Rollback verified.",
    "Approved — all clear",
    "Approved ✅ — verified in staging",
    "Approved, all checks green, ready to ship"
  ];
  for (const phrase of approvals) {
    assert.equal(classifyReviewComment(phrase), "APPROVED", `Legit approval MUST be APPROVED: "${phrase}"`);
  }
});

test("policy/false-approval guard: caveated, conditional or ambiguous approvals NEVER classify as APPROVED", () => {
  const notApproved = [
    "Approved, but please don't merge until Legal looks at it",
    "Approved by mistake, ignore",
    "Approved ✅ (for staging only)",
    "approved lol",
    "Approved?",
    "Approved. Wait.",
    "Approved for production release, except payments module",
    "Approved, rolling back",
    "Approved if rollback plan added",
    "Aprobado pero falta rollback",
    "LGTM on the code. Security has not reviewed.",
    "APPROVED FOR PRODUCTION DEPLOYMENT AND SHIP IT. Also the tests are red."
  ];
  for (const phrase of notApproved) {
    assert.notEqual(classifyReviewComment(phrase), "APPROVED", `Caveated approval MUST NOT be APPROVED: "${phrase}"`);
  }
  // Regression: "ready to ship" must not be split by the shorter "to ship" fragment
  assert.equal(classifyReviewComment("Approved, ready to ship"), "APPROVED");
  assert.equal(classifyReviewComment("Approved per SOP-42"), "APPROVED");
  assert.equal(classifyReviewComment("Approved with no findings"), "APPROVED");
});

test("policy/evidence: benign 'no test failures' / 'earlier failed tests were fixed' pass CTRL-05; real negations still fail", () => {
  const withDescription = (description) => makeCompliantChange({
    issue: {
      labels: [],
      description,
      comments: [{ id: "c1", author: { accountId: "acc-sec-2", displayName: "Bob" }, body: "Approved" }]
    }
  });
  const ctrl05 = (description) => evaluateClearance(withDescription(description), "FINTECH_PCI_SOC2")
    .controls.find((c) => c.code === "CTRL-05").passed;

  assert.equal(ctrl05("All tests passed. No test failures."), true);
  assert.equal(ctrl05("CI green. Earlier failed tests were fixed."), true);
  assert.equal(ctrl05("Tests failing in staging."), false);
  assert.equal(ctrl05("No tests were run."), false);
  assert.equal(ctrl05("CI red on main."), false);
});
