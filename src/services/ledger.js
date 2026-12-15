import {
  GENESIS_HASH,
  PQC_ALGORITHM,
  computeChainSealHash,
  generatePqSigningKeypair,
  signSealWithMlDsa65,
  verifyLedgerChain
} from "../core/crypto.js";
import { DEFAULT_POLICY_PACK, resolvePolicyPack } from "../core/policies.js";

/**
 * v2 Fork-Proof Sequential Ledger Table:
 * - `seq_num` provides contiguous per-project audit numbering (#1, #2, #3...) with zero TiDB AUTO_ID_CACHE jumps.
 * - `UNIQUE KEY uq_clearance_proj_seq (project_key, seq_num)` and `UNIQUE KEY uq_clearance_proj_prev (project_key, prev_hash)`
 *   mathematically guarantee at the database engine level that concurrent requests can NEVER fork the hash chain!
 */
export const DDL_ATTESTATIONS = `
CREATE TABLE IF NOT EXISTS clearance_attestations_v2 (
  id INT PRIMARY KEY AUTO_INCREMENT,
  seq_num INT NOT NULL,
  issue_key VARCHAR(64) NOT NULL,
  project_key VARCHAR(32) NOT NULL,
  policy_pack VARCHAR(64) NOT NULL,
  score INT NOT NULL,
  verdict VARCHAR(32) NOT NULL,
  evidence_hash CHAR(64) NOT NULL,
  prev_hash CHAR(64) NOT NULL,
  seal_hash CHAR(64) NOT NULL,
  pqc_algorithm VARCHAR(64) NOT NULL,
  pqc_public_key TEXT NOT NULL,
  pqc_signature TEXT NOT NULL,
  attested_by VARCHAR(128) NOT NULL,
  attested_at VARCHAR(40) NOT NULL,
  rationale VARCHAR(500) NOT NULL,
  confluence_page_id VARCHAR(64) NULL,
  confluence_page_url VARCHAR(512) NULL,
  UNIQUE KEY uq_clearance_proj_seq (project_key, seq_num),
  UNIQUE KEY uq_clearance_proj_prev (project_key, prev_hash)
);
`;

export const DDL_PROJECT_POLICIES = `
CREATE TABLE IF NOT EXISTS clearance_project_policies_v2 (
  project_key VARCHAR(32) PRIMARY KEY,
  policy_pack VARCHAR(64) NOT NULL,
  confluence_space_key VARCHAR(64) NULL,
  allow_admin_exception TINYINT(1) NOT NULL DEFAULT 0,
  updated_by VARCHAR(128) NOT NULL,
  updated_at VARCHAR(40) NOT NULL
);
`;

export const DDL_DRIFT_EVENTS = `
CREATE TABLE IF NOT EXISTS clearance_drift_events (
  id INT PRIMARY KEY AUTO_INCREMENT,
  issue_key VARCHAR(64) NOT NULL,
  project_key VARCHAR(32) NOT NULL,
  sealed_evidence_hash CHAR(64) NOT NULL,
  current_evidence_hash CHAR(64) NOT NULL,
  detected_at VARCHAR(40) NOT NULL
);
`;

let schemaInitialized = false;
let fallbackProcessKeypair = null;

async function getForgeSql() {
  const mod = await import("@forge/sql");
  const sqlObj = mod?.sql || mod?.default?.sql || mod?.default;
  return { sql: sqlObj };
}

function isDuplicateKeyError(err) {
  const msg = String(err?.context?.debug?.sqlMessage || err?.context?.debug?.message || err?.message || "");
  const code = String(err?.context?.debug?.code || err?.code || "");
  return (
    code === "ER_DUP_ENTRY" ||
    code === "1062" ||
    /duplicate entry|unique constraint|uq_clearance_proj/i.test(msg)
  );
}

/**
 * Loads or generates a per-installation NIST FIPS 204 ML-DSA-65 signing keypair.
 * Private key is persisted inside Atlassian Forge's encrypted secret storage (`storage.setSecret`)
 * so it never leaves Atlassian and is never written to SQL or logs.
 */
export async function getOrCreateSitePqKeypair(secretStore = null) {
  const SK_KEY = "clearance_mldsa65_secret_v1";
  const PK_KEY = "clearance_mldsa65_public_v1";

  if (secretStore) {
    let secretKeyB64 = await secretStore.getSecret(SK_KEY);
    let publicKeyB64 = await secretStore.get(PK_KEY);
    if (!secretKeyB64 || !publicKeyB64) {
      const kp = generatePqSigningKeypair();
      await secretStore.setSecret(SK_KEY, kp.secretKeyB64);
      await secretStore.set(PK_KEY, kp.publicKeyB64);
      secretKeyB64 = kp.secretKeyB64;
      publicKeyB64 = kp.publicKeyB64;
    }
    return { algorithm: PQC_ALGORITHM, secretKeyB64, publicKeyB64 };
  }

  try {
    const apiMod = await import("@forge/api");
    const storage = apiMod?.storage || apiMod?.default?.storage;
    let secretKeyB64 = await storage.getSecret(SK_KEY);
    let publicKeyB64 = await storage.get(PK_KEY);
    if (!secretKeyB64 || !publicKeyB64) {
      const kp = generatePqSigningKeypair();
      await storage.setSecret(SK_KEY, kp.secretKeyB64);
      await storage.set(PK_KEY, kp.publicKeyB64);
      secretKeyB64 = kp.secretKeyB64;
      publicKeyB64 = kp.publicKeyB64;
    }
    return { algorithm: PQC_ALGORITHM, secretKeyB64, publicKeyB64 };
  } catch {
    if (!fallbackProcessKeypair) {
      fallbackProcessKeypair = generatePqSigningKeypair();
    }
    return fallbackProcessKeypair;
  }
}

export async function ensureSchema(sqlClient = null) {
  if (schemaInitialized && !sqlClient) return;
  const client = sqlClient || (await getForgeSql()).sql;
  const runDdl = async (ddl) => {
    if (typeof client.executeDDL === "function") {
      return client.executeDDL(ddl);
    }
    return client.prepare(ddl).execute();
  };
  await runDdl(DDL_ATTESTATIONS);
  await runDdl(DDL_PROJECT_POLICIES);
  await runDdl(DDL_DRIFT_EVENTS);
  if (!sqlClient) schemaInitialized = true;
}

export async function getProjectPolicySettings(projectKey, sqlClient = null) {
  const cleanKey = String(projectKey || "").trim().toUpperCase();
  const fallbackPack = resolvePolicyPack(DEFAULT_POLICY_PACK);
  if (!cleanKey) {
    return { policy: fallbackPack, confluenceSpaceKey: null, allowAdminException: false };
  }
  await ensureSchema(sqlClient);
  const client = sqlClient || (await getForgeSql()).sql;
  const res = await client
    .prepare(
      `SELECT project_key, policy_pack, confluence_space_key, allow_admin_exception, updated_by, updated_at
       FROM clearance_project_policies_v2
       WHERE project_key = ?
       LIMIT 1`
    )
    .bindParams(cleanKey)
    .execute();
  const row = res?.rows?.[0];
  return {
    policy: resolvePolicyPack(row?.policy_pack || DEFAULT_POLICY_PACK),
    confluenceSpaceKey: row?.confluence_space_key || null,
    allowAdminException: Boolean(Number(row?.allow_admin_exception || 0))
  };
}

export async function getProjectPolicy(projectKey, sqlClient = null) {
  const settings = await getProjectPolicySettings(projectKey, sqlClient);
  return settings.policy;
}

export async function setProjectPolicy(
  projectKey,
  policyPackId,
  updatedBy = "system",
  sqlClient = null,
  { confluenceSpaceKey = undefined, allowAdminException = undefined } = {}
) {
  const cleanKey = String(projectKey || "").trim().toUpperCase();
  if (!cleanKey) throw new Error("projectKey is required.");
  const current = await getProjectPolicySettings(cleanKey, sqlClient).catch(() => ({
    policy: resolvePolicyPack(DEFAULT_POLICY_PACK),
    confluenceSpaceKey: null,
    allowAdminException: false
  }));
  const pack = policyPackId ? resolvePolicyPack(policyPackId) : current.policy;
  const nextSpace = confluenceSpaceKey !== undefined
    ? (String(confluenceSpaceKey || "").trim() || null)
    : current.confluenceSpaceKey;
  const nextAllowExc = allowAdminException !== undefined
    ? (allowAdminException ? 1 : 0)
    : (current.allowAdminException ? 1 : 0);

  const now = new Date().toISOString();
  await ensureSchema(sqlClient);
  const client = sqlClient || (await getForgeSql()).sql;
  await client
    .prepare(
      `INSERT INTO clearance_project_policies_v2
        (project_key, policy_pack, confluence_space_key, allow_admin_exception, updated_by, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE
         policy_pack = VALUES(policy_pack),
         confluence_space_key = VALUES(confluence_space_key),
         allow_admin_exception = VALUES(allow_admin_exception),
         updated_by = VALUES(updated_by),
         updated_at = VALUES(updated_at)`
    )
    .bindParams(cleanKey, pack.id, nextSpace, nextAllowExc, String(updatedBy || "system").slice(0, 128), now)
    .execute();

  return {
    projectKey: cleanKey,
    policyPack: pack.id,
    policyName: pack.name,
    confluenceSpaceKey: nextSpace,
    allowAdminException: Boolean(nextAllowExc),
    updatedBy,
    updatedAt: now
  };
}

export async function getLatestAttestation(issueKey, sqlClient = null) {
  const cleanKey = String(issueKey || "").trim().toUpperCase();
  if (!cleanKey) return null;
  await ensureSchema(sqlClient);
  const client = sqlClient || (await getForgeSql()).sql;
  const res = await client
    .prepare(
      `SELECT id, seq_num, issue_key, project_key, policy_pack, score, verdict, evidence_hash, prev_hash, seal_hash,
              pqc_algorithm, pqc_public_key, pqc_signature,
              attested_by, attested_at, rationale, confluence_page_id, confluence_page_url
       FROM clearance_attestations_v2
       WHERE issue_key = ?
       ORDER BY seq_num DESC
       LIMIT 1`
    )
    .bindParams(cleanKey)
    .execute();
  return res?.rows?.[0] || null;
}

export async function getProjectLedger(projectKey, sqlClient = null, secretStore = null) {
  const cleanKey = String(projectKey || "").trim().toUpperCase();
  await ensureSchema(sqlClient);
  const client = sqlClient || (await getForgeSql()).sql;
  const [res, kp] = await Promise.all([
    client
      .prepare(
        `SELECT id, seq_num, issue_key, project_key, policy_pack, score, verdict, evidence_hash, prev_hash, seal_hash,
                pqc_algorithm, pqc_public_key, pqc_signature,
                attested_by, attested_at, rationale, confluence_page_id, confluence_page_url
         FROM clearance_attestations_v2
         WHERE project_key = ?
         ORDER BY seq_num ASC`
      )
      .bindParams(cleanKey)
      .execute(),
    getOrCreateSitePqKeypair(secretStore).catch(() => null)
  ]);
  const rows = res?.rows || [];
  return {
    projectKey: cleanKey,
    records: rows,
    sitePublicKeyB64: kp?.publicKeyB64 || null,
    chainIntegrity: verifyLedgerChain(rows, { expectedPublicKeyB64: kp?.publicKeyB64 || null })
  };
}

/**
 * Concurrency-safe append into the Forge SQL SHA3-256 + NIST FIPS 204 ML-DSA-65 ledger.
 * Uses UNIQUE(project_key, seq_num) + UNIQUE(project_key, prev_hash) with idempotent
 * deduplication and atomic retry so rapid multi-clicks can NEVER fork the hash chain.
 */
export async function appendAttestation(
  {
    issueKey,
    projectKey,
    policyPack,
    score,
    verdict,
    evidenceHash,
    attestedBy,
    rationale = "",
    confluencePageId = null,
    confluencePageUrl = null
  },
  sqlClient = null,
  secretStore = null
) {
  const cleanIssue = String(issueKey || "").trim().toUpperCase();
  const cleanProj = String(projectKey || cleanIssue.split("-")[0] || "").trim().toUpperCase();
  if (!cleanIssue || !cleanProj) throw new Error("Valid issueKey and projectKey are required.");

  await ensureSchema(sqlClient);
  const client = sqlClient || (await getForgeSql()).sql;
  const kp = await getOrCreateSitePqKeypair(secretStore);
  const cleanRationale = String(rationale || "Verified via Clearance Readiness Gate").slice(0, 500);
  const cleanActor = String(attestedBy || "unknown-actor").slice(0, 128);

  const MAX_ATTEMPTS = 4;
  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
    const headRes = await client
      .prepare(
        `SELECT id, seq_num, issue_key, project_key, policy_pack, score, verdict, evidence_hash, prev_hash, seal_hash,
                pqc_algorithm, pqc_public_key, pqc_signature,
                attested_by, attested_at, rationale, confluence_page_id, confluence_page_url
         FROM clearance_attestations_v2
         WHERE project_key = ?
         ORDER BY seq_num DESC
         LIMIT 1`
      )
      .bindParams(cleanProj)
      .execute();

    const head = headRes?.rows?.[0] || null;

    // Idempotent double/triple-click guard: if head already sealed this exact state, return it cleanly!
    if (
      head &&
      head.issue_key === cleanIssue &&
      head.evidence_hash === evidenceHash &&
      head.policy_pack === policyPack &&
      head.verdict === verdict
    ) {
      return {
        ...head,
        pqc_signature_bytes: Buffer.from(String(head.pqc_signature || ""), "base64").length,
        deduplicated: true
      };
    }

    const nextSeq = Number(head?.seq_num || 0) + 1;
    const prevHash = head?.seal_hash || GENESIS_HASH;
    const attestedAt = new Date().toISOString();

    const sealHash = computeChainSealHash({
      issueKey: cleanIssue,
      projectKey: cleanProj,
      policyPack,
      score,
      verdict,
      evidenceHash,
      prevHash,
      attestedBy: cleanActor,
      attestedAt,
      rationale: cleanRationale
    });

    const pqSig = signSealWithMlDsa65(sealHash, kp.secretKeyB64);

    try {
      await client
        .prepare(
          `INSERT INTO clearance_attestations_v2
            (seq_num, issue_key, project_key, policy_pack, score, verdict, evidence_hash, prev_hash, seal_hash,
             pqc_algorithm, pqc_public_key, pqc_signature,
             attested_by, attested_at, rationale, confluence_page_id, confluence_page_url)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .bindParams(
          nextSeq,
          cleanIssue,
          cleanProj,
          policyPack,
          Number(score),
          verdict,
          evidenceHash,
          prevHash,
          sealHash,
          pqSig.algorithm,
          kp.publicKeyB64,
          pqSig.signatureB64,
          cleanActor,
          attestedAt,
          cleanRationale,
          confluencePageId,
          confluencePageUrl
        )
        .execute();

      return {
        seq_num: nextSeq,
        issue_key: cleanIssue,
        project_key: cleanProj,
        policy_pack: policyPack,
        score: Number(score),
        verdict,
        evidence_hash: evidenceHash,
        prev_hash: prevHash,
        seal_hash: sealHash,
        pqc_algorithm: pqSig.algorithm,
        pqc_public_key: kp.publicKeyB64,
        pqc_signature: pqSig.signatureB64,
        pqc_signature_bytes: pqSig.signatureBytes,
        attested_by: cleanActor,
        attested_at: attestedAt,
        rationale: cleanRationale,
        confluence_page_id: confluencePageId,
        confluence_page_url: confluencePageUrl,
        deduplicated: false
      };
    } catch (err) {
      if (isDuplicateKeyError(err) && attempt < MAX_ATTEMPTS) {
        // Concurrent request won the race on (project_key, seq_num/prev_hash) — loop to deduplicate or re-chain cleanly!
        continue;
      }
      throw err;
    }
  }

  throw new Error("Unable to append attestation after concurrent retries. Please retry.");
}

export async function recordDriftEvent(
  { issueKey, projectKey, sealedEvidenceHash, currentEvidenceHash },
  sqlClient = null
) {
  await ensureSchema(sqlClient);
  const client = sqlClient || (await getForgeSql()).sql;
  const detectedAt = new Date().toISOString();
  await client
    .prepare(
      `INSERT INTO clearance_drift_events
        (issue_key, project_key, sealed_evidence_hash, current_evidence_hash, detected_at)
       VALUES (?, ?, ?, ?, ?)`
    )
    .bindParams(
      String(issueKey).toUpperCase(),
      String(projectKey).toUpperCase(),
      sealedEvidenceHash,
      currentEvidenceHash,
      detectedAt
    )
    .execute();
  return { issueKey, projectKey, sealedEvidenceHash, currentEvidenceHash, detectedAt };
}

export async function attachDossierToLatestAttestation(issueKey, pageId, pageUrl, sqlClient = null) {
  await ensureSchema(sqlClient);
  const client = sqlClient || (await getForgeSql()).sql;
  const latest = await getLatestAttestation(issueKey, client);
  if (!latest?.id) return null;
  await client
    .prepare("UPDATE clearance_attestations_v2 SET confluence_page_id = ?, confluence_page_url = ? WHERE id = ?")
    .bindParams(String(pageId), String(pageUrl), latest.id)
    .execute();
  return { ...latest, confluence_page_id: String(pageId), confluence_page_url: String(pageUrl) };
}
