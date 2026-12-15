import crypto from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

export const GENESIS_HASH = "0".repeat(64);
export const HASH_ALGORITHM = "SHA3-256 (NIST FIPS 202)";
export const PQC_ALGORITHM = "ML-DSA-65 (NIST FIPS 204)";

const encoder = new TextEncoder();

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

/**
 * Computes a NIST FIPS 202 SHA3-256 hex digest (quantum-resistant sponge construction).
 */
export function sha3Hex(payload) {
  const str = typeof payload === "string" ? payload : canonicalStringify(payload);
  return crypto.createHash("sha3-256").update(str, "utf8").digest("hex");
}

// Backwards-compatible alias
export const sha256Hex = sha3Hex;

/**
 * Generates a real NIST FIPS 204 ML-DSA-65 (CRYSTALS-Dilithium Level 3) post-quantum keypair.
 * Public key: 1,952 bytes | Signature: 3,309 bytes.
 */
export function generatePqSigningKeypair(seed = undefined) {
  const { publicKey, secretKey } = seed ? ml_dsa65.keygen(seed) : ml_dsa65.keygen();
  return {
    algorithm: PQC_ALGORITHM,
    publicKeyB64: Buffer.from(publicKey).toString("base64"),
    secretKeyB64: Buffer.from(secretKey).toString("base64"),
    publicKeyBytes: publicKey.length,
    secretKeyBytes: secretKey.length
  };
}

/**
 * Signs a canonical seal hash using NIST FIPS 204 ML-DSA-65.
 */
export function signSealWithMlDsa65(sealHash, secretKeyB64) {
  const msg = encoder.encode(`CLEARANCE-FIPS204-V1:${String(sealHash)}`);
  const sk = new Uint8Array(Buffer.from(secretKeyB64, "base64"));
  const sig = ml_dsa65.sign(msg, sk);
  return {
    algorithm: PQC_ALGORITHM,
    signatureB64: Buffer.from(sig).toString("base64"),
    signatureBytes: sig.length
  };
}

/**
 * Cryptographically verifies a NIST FIPS 204 ML-DSA-65 signature over a seal hash.
 */
export function verifyMlDsa65Signature(sealHash, signatureB64, publicKeyB64) {
  try {
    if (!sealHash || !signatureB64 || !publicKeyB64) return false;
    const msg = encoder.encode(`CLEARANCE-FIPS204-V1:${String(sealHash)}`);
    const sig = new Uint8Array(Buffer.from(signatureB64, "base64"));
    const pk = new Uint8Array(Buffer.from(publicKeyB64, "base64"));
    if (pk.length !== 1952 || sig.length !== 3309) return false;
    return Boolean(ml_dsa65.verify(sig, msg, pk));
  } catch {
    return false;
  }
}

const INTERNAL_SYSTEM_LABELS = new Set(["clearance-drift-detected", "clearance-sealed"]);

function isClearanceSystemComment(body) {
  const raw = typeof body === "string" ? body : canonicalStringify(body ?? "");
  return raw.includes("[CLEARANCE DRIFT ALERT]");
}

/**
 * Extracts a canonical numeric page ID from either a Confluence ARI, URL, or raw ID
 * so Teamwork Graph and Jira Remote Link always produce the EXACT SAME hash!
 */
export function canonicalPageKey(page) {
  const rawId = String(page?.pageId || page?.id || "").trim();
  const ariMatch = rawId.match(/\/(?:page|content)\/(\d+)$/i);
  const urlMatch = String(page?.url || "").match(/\/pages\/(\d+)|pageId=(\d+)/i);
  const idPart = ariMatch?.[1] || urlMatch?.[1] || urlMatch?.[2] || rawId;
  const titlePart = String(page?.title || "").trim();
  const verPart = page?.confluenceVersion ? `@v${page.confluenceVersion}` : "";
  return `${idPart}:${titlePart}${verPart}`;
}

/**
 * Computes a deterministic, identity-invariant SHA3-256 fingerprint of the regulatory
 * evidence state for a Jira change.
 *
 * Intentionally EXCLUDES `issue.status` so transitioning an approved, sealed change
 * from "Ready for Release" -> "Done" does NOT trigger false Post-Seal Drift.
 * Intentionally INCLUDES summary, description (canonical ADF), priority, duedate,
 * fixVersions, components, non-system labels, non-system comments, verified Confluence
 * specs + versions, open blockers, and control outcomes so ANY silent scope or evidence
 * tampering is caught identically by BOTH the UI Panel and the background Jira Trigger!
 */
export function computeEvidenceHash(changeContext, evaluation) {
  const issue = changeContext?.issue || {};
  const graph = changeContext?.graph || {};
  const descPayload = issue.descriptionText !== undefined
    ? String(issue.descriptionText)
    : canonicalStringify(issue.description ?? "");
  const commentsPayload = canonicalStringify(
    (issue.comments || [])
      .filter((c) => !isClearanceSystemComment(c.body))
      .map((c) => ({
        author: c.author?.accountId || c.authorId || "",
        body: c.body ?? ""
      }))
  );
  const verifiedPages = (graph.confluencePages || []).filter(
    (p) => p?.verified !== false && !/\[CLEARANCE Audit Dossier\]/i.test(String(p?.title || ""))
  );

  const canonicalPayload = {
    issueKey: issue.key || "",
    summary: String(issue.summary || "").trim(),
    // Hash locale-independent priorityId when available (so Spanish "Crítica" === English "Critical" across asUser/asApp!)
    priority: String(issue.priorityId || issue.priority || "").trim(),
    duedate: String(issue.duedate || "").trim(),
    fixVersions: [...(issue.fixVersions || [])].map((v) => String(v)).sort(),
    components: [...(issue.components || [])].map((c) => String(c)).sort(),
    labels: [...(issue.labels || [])]
      .map((l) => String(l))
      .filter((l) => !INTERNAL_SYSTEM_LABELS.has(l.toLowerCase()))
      .sort(),
    descriptionHash: sha3Hex(descPayload),
    commentsHash: sha3Hex(commentsPayload),
    policyPack: evaluation?.policyPack || "",
    score: evaluation?.score ?? 0,
    verdict: evaluation?.verdict || "",
    controls: (evaluation?.controls || []).map((c) => ({ id: c.id, passed: Boolean(c.passed) })),
    approvers: (evaluation?.independentApprovers || []).map((a) => a.accountId).sort(),
    confluencePages: verifiedPages.map(canonicalPageKey).sort(),
    openBlockers: (evaluation?.openBlockers || []).map((b) => `${b.key}:${b.status}`).sort()
  };
  return sha3Hex(canonicalPayload);
}

/**
 * Legacy (v2.x) evidence fingerprint helper kept for backward-compatibility tests.
 */
export function computeLegacyEvidenceHash(changeContext, evaluation) {
  const issue = changeContext?.issue || {};
  const graph = changeContext?.graph || {};
  return sha3Hex({
    issueKey: issue.key || "",
    summary: String(issue.summary || "").trim(),
    status: String(issue.status || "").trim(),
    descriptionHash: sha3Hex(String(issue.descriptionText || issue.description || "")),
    policyPack: evaluation?.policyPack || "",
    score: evaluation?.score ?? 0,
    verdict: evaluation?.verdict || "",
    controls: (evaluation?.controls || []).map((c) => ({ id: c.id, passed: Boolean(c.passed) })),
    approvers: (evaluation?.independentApprovers || []).map((a) => a.accountId).sort(),
    confluencePages: (graph.confluencePages || []).map((p) => `${p.id || ""}:${p.title || ""}`).sort(),
    openBlockers: (evaluation?.openBlockers || []).map((b) => `${b.key}:${b.status}`).sort()
  });
}

/**
 * Computes a tamper-evident SHA3-256 hash-chained record seal linking the current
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
  return sha3Hex({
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
 * Verifies an ordered list (oldest -> newest) of Forge SQL attestation rows:
 * 1. Validates contiguous sequence (if seq_num present) & SHA3-256 prev_hash -> seal_hash continuity.
 * 2. Validates recomputed SHA3-256 seal_hash (catches SQL row tampering).
 * 3. Cryptographically verifies every NIST FIPS 204 ML-DSA-65 signature (and optional expectedSitePublicKey).
 */
export function verifyLedgerChain(records = [], { expectedPublicKeyB64 = null } = {}) {
  if (!Array.isArray(records) || records.length === 0) {
    return {
      valid: true,
      checkedCount: 0,
      pqcVerifiedCount: 0,
      hashAlgorithm: HASH_ALGORITHM,
      pqcAlgorithm: PQC_ALGORITHM,
      brokenAtId: null,
      errorType: null,
      reason: "EMPTY_LEDGER"
    };
  }

  let expectedPrev = GENESIS_HASH;
  let pqcVerifiedCount = 0;

  for (let i = 0; i < records.length; i++) {
    const r = records[i];
    const rowNum = r.seq_num ?? r.seqNum ?? r.id ?? (i + 1);
    const rowPrev = r.prev_hash ?? r.prevHash ?? GENESIS_HASH;
    const rowSeal = r.seal_hash ?? r.sealHash ?? "";

    if (rowPrev !== expectedPrev) {
      return {
        valid: false,
        checkedCount: i + 1,
        pqcVerifiedCount,
        hashAlgorithm: HASH_ALGORITHM,
        pqcAlgorithm: PQC_ALGORITHM,
        brokenAtId: rowNum,
        errorType: "CHAIN_FORK",
        reason: `BROKEN_PREV_HASH_LINK at record #${rowNum}`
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
        pqcVerifiedCount,
        hashAlgorithm: HASH_ALGORITHM,
        pqcAlgorithm: PQC_ALGORITHM,
        brokenAtId: rowNum,
        errorType: "HASH_TAMPER",
        reason: `SEAL_HASH_MISMATCH at record #${rowNum} (row tampering detected)`
      };
    }

    const pqcSig = r.pqc_signature ?? r.pqcSignature ?? null;
    const pqcPub = r.pqc_public_key ?? r.pqcPublicKey ?? null;
    if (pqcSig || pqcPub) {
      if (expectedPublicKeyB64 && pqcPub !== expectedPublicKeyB64) {
        return {
          valid: false,
          checkedCount: i + 1,
          pqcVerifiedCount,
          hashAlgorithm: HASH_ALGORITHM,
          pqcAlgorithm: PQC_ALGORITHM,
          brokenAtId: rowNum,
          errorType: "PUBLIC_KEY_MISMATCH",
          reason: `PQC_PUBLIC_KEY_MISMATCH at record #${rowNum} (signed by unknown key)`
        };
      }
      const sigValid = verifyMlDsa65Signature(rowSeal, pqcSig, pqcPub);
      if (!sigValid) {
        return {
          valid: false,
          checkedCount: i + 1,
          pqcVerifiedCount,
          hashAlgorithm: HASH_ALGORITHM,
          pqcAlgorithm: PQC_ALGORITHM,
          brokenAtId: rowNum,
          errorType: "PQC_SIGNATURE_INVALID",
          reason: `PQC_SIGNATURE_INVALID at record #${rowNum} (ML-DSA-65 verification failed)`
        };
      }
      pqcVerifiedCount += 1;
    }

    expectedPrev = rowSeal;
  }

  return {
    valid: true,
    checkedCount: records.length,
    pqcVerifiedCount,
    hashAlgorithm: HASH_ALGORITHM,
    pqcAlgorithm: PQC_ALGORITHM,
    brokenAtId: null,
    errorType: null,
    headHash: expectedPrev,
    reason: pqcVerifiedCount === records.length ? "CHAIN_AND_ML_DSA_65_VERIFIED" : "CHAIN_VERIFIED"
  };
}

/**
 * Detects whether a Jira issue has drifted after its latest SHA3-256 + ML-DSA-65 seal.
 */
export function detectPostSealDrift(currentEvidenceHash, latestAttestation, legacyEvidenceHashes = []) {
  if (!latestAttestation) {
    return { sealed: false, driftDetected: false, status: "UNSEALED" };
  }
  const sealedEvidenceHash = latestAttestation.evidence_hash ?? latestAttestation.evidenceHash;
  const matchesLegacy = (legacyEvidenceHashes || []).includes(sealedEvidenceHash);
  const drifted = Boolean(
    sealedEvidenceHash && currentEvidenceHash &&
    sealedEvidenceHash !== currentEvidenceHash &&
    !matchesLegacy
  );
  return {
    sealed: true,
    driftDetected: drifted,
    status: drifted ? "DRIFT_DETECTED_POST_SEAL" : "SEAL_INTACT",
    sealedAt: latestAttestation.attested_at ?? latestAttestation.attestedAt ?? null,
    sealedBy: latestAttestation.attested_by ?? latestAttestation.attestedBy ?? null,
    sealedVerdict: latestAttestation.verdict ?? null,
    sealedEvidenceHash,
    currentEvidenceHash,
    sealHash: latestAttestation.seal_hash ?? latestAttestation.sealHash ?? null,
    pqcAlgorithm: latestAttestation.pqc_algorithm ?? latestAttestation.pqcAlgorithm ?? PQC_ALGORITHM
  };
}
