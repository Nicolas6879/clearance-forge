import { GENESIS_HASH, computeChainSealHash, verifyLedgerChain } from "../core/crypto.js";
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

async function getForgeSql() {
  const mod = await import("@forge/sql");
  return mod;
}

/**
 * Ensures Forge SQL tables exist idempotently before reads/writes.
 */
export async function ensureSchema(sqlClient = null) {
  if (schemaInitialized && !sqlClient) return;
  const client = sqlClient || (await getForgeSql()).sql;
  await client.prepare(DDL_ATTESTATIONS).execute();
  await client.prepare(DDL_PROJECT_POLICIES).execute();
  await client.prepare(DDL_DRIFT_EVENTS).execute();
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
 * Appends a tamper-evident SHA-256 hash-chained attestation record for a project.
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
  sqlClient = null
) {
  const cleanIssue = String(issueKey || "").trim().toUpperCase();
  const cleanProj = String(projectKey || cleanIssue.split("-")[0] || "").trim().toUpperCase();
  if (!cleanIssue || !cleanProj) throw new Error("Valid issueKey and projectKey are required.");

  await ensureSchema(sqlClient);
  const client = sqlClient || (await getForgeSql()).sql;

  const headRes = await client
    .prepare("SELECT seal_hash FROM clearance_attestations WHERE project_key = ? ORDER BY id DESC LIMIT 1")
    .bindParams(cleanProj)
    .execute();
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

  await client
    .prepare(
      `INSERT INTO clearance_attestations
        (issue_key, project_key, policy_pack, score, verdict, evidence_hash, prev_hash, seal_hash,
         attested_by, attested_at, rationale, confluence_page_id, confluence_page_url)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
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
