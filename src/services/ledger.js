import {
  GENESIS_HASH,
  PQC_ALGORITHM,
  computeChainSealHash,
  generatePqSigningKeypair,
  signSealWithMlDsa65,
  verifyLedgerChain
} from "../core/crypto.js";
import { DEFAULT_POLICY_PACK, resolvePolicyPack } from "../core/policies.js";

export const DDL_ATTESTATIONS = `
CREATE TABLE IF NOT EXISTS clearance_attestations (
  id INT PRIMARY KEY AUTO_INCREMENT,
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
  confluence_page_url VARCHAR(512) NULL
);
`;

export const DDL_PROJECT_POLICIES = `
CREATE TABLE IF NOT EXISTS clearance_project_policies (
  project_key VARCHAR(32) PRIMARY KEY,
  policy_pack VARCHAR(64) NOT NULL,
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
    // Fallback for local unit tests / harness when Forge secret storage runtime is absent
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

export async function getProjectPolicy(projectKey, sqlClient = null) {
  const cleanKey = String(projectKey || "").trim().toUpperCase();
  if (!cleanKey) return resolvePolicyPack(DEFAULT_POLICY_PACK);
  await ensureSchema(sqlClient);
  const client = sqlClient || (await getForgeSql()).sql;
  const res = await client
    .prepare("SELECT project_key, policy_pack, updated_by, updated_at FROM clearance_project_policies WHERE project_key = ? LIMIT 1")
    .bindParams(cleanKey)
    .execute();
  const row = res?.rows?.[0];
  return resolvePolicyPack(row?.policy_pack || DEFAULT_POLICY_PACK);
}

export async function setProjectPolicy(projectKey, policyPackId, updatedBy = "system", sqlClient = null) {
  const cleanKey = String(projectKey || "").trim().toUpperCase();
  if (!cleanKey) throw new Error("projectKey is required.");
  const pack = resolvePolicyPack(policyPackId);
  const now = new Date().toISOString();
  await ensureSchema(sqlClient);
  const client = sqlClient || (await getForgeSql()).sql;
  await client
    .prepare(
      `INSERT INTO clearance_project_policies (project_key, policy_pack, updated_by, updated_at)
       VALUES (?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE policy_pack = VALUES(policy_pack), updated_by = VALUES(updated_by), updated_at = VALUES(updated_at)`
    )
    .bindParams(cleanKey, pack.id, String(updatedBy || "system").slice(0, 128), now)
    .execute();
  return { projectKey: cleanKey, policyPack: pack.id, policyName: pack.name, updatedBy, updatedAt: now };
}

export async function getLatestAttestation(issueKey, sqlClient = null) {
  const cleanKey = String(issueKey || "").trim().toUpperCase();
  if (!cleanKey) return null;
  await ensureSchema(sqlClient);
  const client = sqlClient || (await getForgeSql()).sql;
  const res = await client
    .prepare(
      `SELECT id, issue_key, project_key, policy_pack, score, verdict, evidence_hash, prev_hash, seal_hash,
              pqc_algorithm, pqc_public_key, pqc_signature,
              attested_by, attested_at, rationale, confluence_page_id, confluence_page_url
       FROM clearance_attestations
       WHERE issue_key = ?
       ORDER BY id DESC
       LIMIT 1`
    )
    .bindParams(cleanKey)
    .execute();
  return res?.rows?.[0] || null;
}

export async function getProjectLedger(projectKey, sqlClient = null) {
  const cleanKey = String(projectKey || "").trim().toUpperCase();
  await ensureSchema(sqlClient);
  const client = sqlClient || (await getForgeSql()).sql;
  const res = await client
    .prepare(
      `SELECT id, issue_key, project_key, policy_pack, score, verdict, evidence_hash, prev_hash, seal_hash,
              pqc_algorithm, pqc_public_key, pqc_signature,
              attested_by, attested_at, rationale, confluence_page_id, confluence_page_url
       FROM clearance_attestations
       WHERE project_key = ?
       ORDER BY id ASC`
    )
    .bindParams(cleanKey)
    .execute();
  const rows = res?.rows || [];
  return {
    projectKey: cleanKey,
    records: rows,
    chainIntegrity: verifyLedgerChain(rows)
  };
}

/**
 * Appends a tamper-evident SHA3-256 hash-chained + NIST FIPS 204 ML-DSA-65 post-quantum signed
 * attestation record into Forge SQL.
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

  const [headRes, kp] = await Promise.all([
    client
      .prepare("SELECT seal_hash FROM clearance_attestations WHERE project_key = ? ORDER BY id DESC LIMIT 1")
      .bindParams(cleanProj)
      .execute(),
    getOrCreateSitePqKeypair(secretStore)
  ]);

  const prevHash = headRes?.rows?.[0]?.seal_hash || GENESIS_HASH;
  const attestedAt = new Date().toISOString();
  const cleanRationale = String(rationale || "Verified via Clearance Readiness Gate").slice(0, 500);
  const cleanActor = String(attestedBy || "unknown-actor").slice(0, 128);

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

  await client
    .prepare(
      `INSERT INTO clearance_attestations
        (issue_key, project_key, policy_pack, score, verdict, evidence_hash, prev_hash, seal_hash,
         pqc_algorithm, pqc_public_key, pqc_signature,
         attested_by, attested_at, rationale, confluence_page_id, confluence_page_url)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .bindParams(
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
    confluence_page_url: confluencePageUrl
  };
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
    .prepare("UPDATE clearance_attestations SET confluence_page_id = ?, confluence_page_url = ? WHERE id = ?")
    .bindParams(String(pageId), String(pageUrl), latest.id)
    .execute();
  return { ...latest, confluence_page_id: String(pageId), confluence_page_url: String(pageUrl) };
}
