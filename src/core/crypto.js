import crypto from "node:crypto";

export const GENESIS_HASH = "0".repeat(64);

/**
 * Recursively sorts object keys for 100% deterministic canonical JSON serialization.
 */
export function canonicalStringify(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStringify(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(",")}}`;
}

export function sha256Hex(payload) {
  const str = typeof payload === "string" ? payload : canonicalStringify(payload);
  return crypto.createHash("sha256").update(str, "utf8").digest("hex");
}

/**
 * Computes a deterministic SHA-256 fingerprint of the regulatory evidence state
 * for a Jira change. Any later edit to summary, status, description, linked
 * Confluence specs, open blockers, or approvers changes this hash -> triggering
 * automatic Post-Seal Drift detection!
 */
export function computeEvidenceHash(changeContext, evaluation) {
  const issue = changeContext?.issue || {};
  const graph = changeContext?.graph || {};
  const canonicalPayload = {
    issueKey: issue.key || "",
    summary: String(issue.summary || "").trim(),
    status: String(issue.status || "").trim(),
    descriptionHash: sha256Hex(String(issue.descriptionText || issue.description || "")),
    policyPack: evaluation?.policyPack || "",
    score: evaluation?.score ?? 0,
    verdict: evaluation?.verdict || "",
    controls: (evaluation?.controls || []).map((c) => ({ id: c.id, passed: Boolean(c.passed) })),
    approvers: (evaluation?.independentApprovers || []).map((a) => a.accountId).sort(),
    confluencePages: (graph.confluencePages || []).map((p) => `${p.id || ""}:${p.title || ""}`).sort(),
    openBlockers: (evaluation?.openBlockers || []).map((b) => `${b.key}:${b.status}`).sort()
  };
  return sha256Hex(canonicalPayload);
}

/**
 * Computes a tamper-evident hash-chained record seal linking the current
 * attestation to the previous record's sealHash in Forge SQL.
 */
export function computeChainSealHash({
  issueKey,
  projectKey,
  policyPack,
  score,
  verdict,
  evidenceHash,
  prevHash = GENESIS_HASH,
  attestedBy,
  attestedAt,
  rationale = ""
}) {
  return sha256Hex({
    issueKey: String(issueKey || ""),
    projectKey: String(projectKey || ""),
    policyPack: String(policyPack || ""),
    score: Number(score || 0),
    verdict: String(verdict || ""),
    evidenceHash: String(evidenceHash || ""),
    prevHash: String(prevHash || GENESIS_HASH),
    attestedBy: String(attestedBy || ""),
    attestedAt: String(attestedAt || ""),
    rationale: String(rationale || "")
  });
}

/**
 * Verifies an ordered list (oldest -> newest) of Forge SQL attestation rows
 * to guarantee zero tampering or broken chain links.
 */
export function verifyLedgerChain(records = []) {
  if (!Array.isArray(records) || records.length === 0) {
    return { valid: true, checkedCount: 0, brokenAtId: null, reason: "EMPTY_LEDGER" };
  }

  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < records.length; i++) {
    const r = records[i];
    const rowPrev = r.prev_hash ?? r.prevHash ?? GENESIS_HASH;
    const rowSeal = r.seal_hash ?? r.sealHash ?? "";
    if (rowPrev !== expectedPrev) {
      return {
        valid: false,
        checkedCount: i + 1,
        brokenAtId: r.id ?? i,
        reason: `BROKEN_PREV_HASH_LINK at record ${r.id ?? i}`
      };
    }
    const recomputed = computeChainSealHash({
      issueKey: r.issue_key ?? r.issueKey,
      projectKey: r.project_key ?? r.projectKey,
      policyPack: r.policy_pack ?? r.policyPack,
      score: r.score,
      verdict: r.verdict,
      evidenceHash: r.evidence_hash ?? r.evidenceHash,
      prevHash: rowPrev,
      attestedBy: r.attested_by ?? r.attestedBy,
      attestedAt: r.attested_at ?? r.attestedAt,
      rationale: r.rationale ?? ""
    });
    if (recomputed !== rowSeal) {
      return {
        valid: false,
        checkedCount: i + 1,
        brokenAtId: r.id ?? i,
        reason: `SEAL_HASH_MISMATCH at record ${r.id ?? i} (tampering detected)`
      };
    }
    expectedPrev = rowSeal;
  }

  return {
    valid: true,
    checkedCount: records.length,
    brokenAtId: null,
    headHash: expectedPrev,
    reason: "CHAIN_VERIFIED"
  };
}

/**
 * Detects whether a Jira issue has drifted after its latest SHA-256 seal.
 */
export function detectPostSealDrift(currentEvidenceHash, latestAttestation) {
  if (!latestAttestation) {
    return { sealed: false, driftDetected: false, status: "UNSEALED" };
  }
  const sealedEvidenceHash = latestAttestation.evidence_hash ?? latestAttestation.evidenceHash;
  const drifted = Boolean(sealedEvidenceHash && currentEvidenceHash && sealedEvidenceHash !== currentEvidenceHash);
  return {
    sealed: true,
    driftDetected: drifted,
    status: drifted ? "DRIFT_DETECTED_POST_SEAL" : "SEAL_INTACT",
    sealedAt: latestAttestation.attested_at ?? latestAttestation.attestedAt ?? null,
    sealedBy: latestAttestation.attested_by ?? latestAttestation.attestedBy ?? null,
    sealedVerdict: latestAttestation.verdict ?? null,
    sealedEvidenceHash,
    currentEvidenceHash,
    sealHash: latestAttestation.seal_hash ?? latestAttestation.sealHash ?? null
  };
}
