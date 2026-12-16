import {
  GENESIS_HASH,
  PQC_ALGORITHM,
  computeChainSealHash,
  generatePqSigningKeypair,
  sha3Hex,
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

export const DDL_SITE_KEYS = `
CREATE TABLE IF NOT EXISTS clearance_site_keys (
  key_id VARCHAR(32) PRIMARY KEY,
  pqc_algorithm VARCHAR(64) NOT NULL,
  pqc_public_key TEXT NOT NULL,
  key_fingerprint CHAR(64) NOT NULL,
  created_at VARCHAR(40) NOT NULL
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
CREATE TABLE IF NOT EXISTS clearance_drift_events_v2 (
  id INT PRIMARY KEY AUTO_INCREMENT,
  issue_key VARCHAR(64) NOT NULL,
  project_key VARCHAR(32) NOT NULL,
  sealed_evidence_hash CHAR(64) NOT NULL,
  current_evidence_hash CHAR(64) NOT NULL,
  detected_at VARCHAR(40) NOT NULL,
  UNIQUE KEY uq_drift_issue_hashes (issue_key, sealed_evidence_hash, current_evidence_hash)
);
`;

const SITE_KEY_ID = "site-primary-v1";
const SK_KEY = "clearance_mldsa65_secret_v1";
const PK_KEY = "clearance_mldsa65_public_v1";

let schemaInitialized = false;
let localTestKeypair = null;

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
    /duplicate entry|unique constraint|uq_clearance_proj|primary/i.test(msg)
  );
}

function isForgeProductionRuntime() {
  return Boolean(globalThis.__forge_fetch__ || process.env.FORGE_APP_ID);
}

async function resolveSecretStore(secretStore) {
  if (secretStore) return secretStore;
  const apiMod = await import("@forge/api");
  const storage = apiMod?.storage || apiMod?.default?.storage;
  if (!storage || typeof storage.getSecret !== "function") {
    return null;
  }
  return storage;
}

/**
 * Loads or atomically initializes the site's pinned NIST FIPS 204 ML-DSA-65 signing keypair.
 * - Secret key lives ONLY in Forge encrypted secret storage (`storage.setSecret`).
 * - Authoritative public key is atomically anchored in `clearance_site_keys` (`PRIMARY KEY`)
 *   so two concurrent first-ever seals NEVER split-brain into two keys!
 * - In Forge runtime, NEVER silently falls back to an ephemeral in-memory key if storage fails;
 *   throws `PQC_KEYSTORE_UNAVAILABLE` instead!
 */
export async function getOrCreateSitePqKeypair(secretStore = null, sqlClient = null) {
  const store = await resolveSecretStore(secretStore).catch(() => null);

  // Outside Forge runtime (pure local Node unit tests without a secretStore mock)
  if (!store || (!secretStore && !isForgeProductionRuntime())) {
    if (!secretStore && isForgeProductionRuntime()) {
      throw new Error("PQC_KEYSTORE_UNAVAILABLE: Forge encrypted secret storage is unavailable.");
    }
    if (!localTestKeypair) {
      localTestKeypair = generatePqSigningKeypair();
    }
    return {
      algorithm: PQC_ALGORITHM,
      secretKeyB64: localTestKeypair.secretKeyB64,
      publicKeyB64: localTestKeypair.publicKeyB64,
      keyFingerprint: sha3Hex(localTestKeypair.publicKeyB64)
    };
  }

  let secretKeyB64;
  let publicKeyB64;
  try {
    secretKeyB64 = await store.getSecret(SK_KEY);
    publicKeyB64 = await store.get(PK_KEY);
  } catch (err) {
    throw new Error(`PQC_KEYSTORE_UNAVAILABLE: Unable to read Forge secret storage (${err?.message || "storage error"}).`);
  }

  // Always cross-check against the SQL-anchored site key when Forge SQL is available!
  const useSqlAnchor = Boolean(sqlClient || isForgeProductionRuntime());
  let client = null;
  let anchoredRow = null;
  if (useSqlAnchor) {
    await ensureSchema(sqlClient);
    client = sqlClient || (await getForgeSql()).sql;
    const anchoredRes = await client
      .prepare("SELECT pqc_public_key, key_fingerprint FROM clearance_site_keys WHERE key_id = ? LIMIT 1")
      .bindParams(SITE_KEY_ID)
      .execute();
    anchoredRow = anchoredRes?.rows?.[0] || null;
  }

  if (secretKeyB64 && publicKeyB64) {
    const fp = sha3Hex(publicKeyB64);
    if (anchoredRow && anchoredRow.pqc_public_key !== publicKeyB64) {
      throw new Error("PQC_KEYSTORE_INTEGRITY_MISMATCH: Secret store public key does not match SQL-anchored site key.");
    }
    if (useSqlAnchor && !anchoredRow) {
      // Backfill SQL anchor for keys initialized prior to clearance_site_keys
      await client
        .prepare(
          `INSERT INTO clearance_site_keys (key_id, pqc_algorithm, pqc_public_key, key_fingerprint, created_at)
           VALUES (?, ?, ?, ?, ?)`
        )
        .bindParams(SITE_KEY_ID, PQC_ALGORITHM, publicKeyB64, fp, new Date().toISOString())
        .execute()
        .catch((err) => {
          if (!isDuplicateKeyError(err)) throw err;
        });
    }
    return {
      algorithm: PQC_ALGORITHM,
      secretKeyB64,
      publicKeyB64,
      keyFingerprint: fp
    };
  }

  // First-time key generation: INSERT INTO clearance_site_keys FIRST (PRIMARY KEY atomically elects
  // exactly ONE winning worker) — NEVER overwrite secret storage before winning the SQL PRIMARY KEY!
  const candidate = generatePqSigningKeypair();
  const fingerprint = sha3Hex(candidate.publicKeyB64);

  if (useSqlAnchor) {
    // Step 1: atomically claim the SQL PRIMARY KEY anchor (exactly one winner).
    try {
      await client
        .prepare(
          `INSERT INTO clearance_site_keys (key_id, pqc_algorithm, pqc_public_key, key_fingerprint, created_at)
           VALUES (?, ?, ?, ?, ?)`
        )
        .bindParams(SITE_KEY_ID, PQC_ALGORITHM, candidate.publicKeyB64, fingerprint, new Date().toISOString())
        .execute();
    } catch (err) {
      if (isDuplicateKeyError(err)) {
        // Concurrent worker won the PRIMARY KEY lock — wait briefly and read the winner's keypair!
        let anchorSeen = false;
        for (let retry = 0; retry < 4; retry++) {
          const [winnerRes, existingSk, existingPk] = await Promise.all([
            client
              .prepare("SELECT pqc_public_key, key_fingerprint FROM clearance_site_keys WHERE key_id = ? LIMIT 1")
              .bindParams(SITE_KEY_ID)
              .execute(),
            store.getSecret(SK_KEY),
            store.get(PK_KEY)
          ]);
          const anchoredPub = winnerRes?.rows?.[0]?.pqc_public_key;
          if (anchoredPub) anchorSeen = true;
          if (existingSk && anchoredPub && existingPk === anchoredPub) {
            return {
              algorithm: PQC_ALGORITHM,
              secretKeyB64: existingSk,
              publicKeyB64: anchoredPub,
              keyFingerprint: sha3Hex(anchoredPub)
            };
          }
          await new Promise((r) => setTimeout(r, 80));
        }
        if (anchorSeen) {
          throw new Error(
            "PQC_KEYSTORE_ORPHANED_ANCHOR: clearance_site_keys holds a site key anchor but its ML-DSA-65 secret is missing from Forge secret storage. " +
            "Recovery: (1) check clearance_attestations_v2 for rows using that pqc_public_key; (2) if none exist, run DELETE FROM clearance_site_keys WHERE key_id = 'site-primary-v1' and retry the seal so a new keypair is anchored; " +
            "(3) if attestations exist, restore the original secret in Forge secret storage instead of deleting the anchor."
          );
        }
        throw new Error("PQC_KEYSTORE_CONFLICT: Anchored site key exists but winning secret key is not yet visible.");
      }
      throw new Error(`PQC_KEYSTORE_UNAVAILABLE: Failed to anchor ML-DSA-65 keypair (${err?.message || "unknown"}).`);
    }

    // Step 2: we won the anchor — persist the secret + public key. On failure, roll back OUR anchor row so the
    // ledger is not left unusable (an anchor without a secret would block every future first-time init).
    try {
      await store.setSecret(SK_KEY, candidate.secretKeyB64);
      await store.set(PK_KEY, candidate.publicKeyB64);
    } catch (err) {
      const rolledBack = await client
        .prepare("DELETE FROM clearance_site_keys WHERE key_id = ? AND pqc_public_key = ?")
        .bindParams(SITE_KEY_ID, candidate.publicKeyB64)
        .execute()
        .then(() => true, () => false);
      throw new Error(
        `PQC_KEYSTORE_UNAVAILABLE: Failed to persist ML-DSA-65 secret after anchoring (${err?.message || "storage error"}). ` +
        (rolledBack
          ? "Anchor row rolled back; retry the seal."
          : "Anchor row rollback FAILED; a PQC_KEYSTORE_ORPHANED_ANCHOR state may follow, see recovery steps.")
      );
    }
    return {
      algorithm: PQC_ALGORITHM,
      secretKeyB64: candidate.secretKeyB64,
      publicKeyB64: candidate.publicKeyB64,
      keyFingerprint: fingerprint
    };
  }

  await store.setSecret(SK_KEY, candidate.secretKeyB64);
  await store.set(PK_KEY, candidate.publicKeyB64);
  return {
    algorithm: PQC_ALGORITHM,
    secretKeyB64: candidate.secretKeyB64,
    publicKeyB64: candidate.publicKeyB64,
    keyFingerprint: fingerprint
  };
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
  await runDdl(DDL_SITE_KEYS);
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
    getOrCreateSitePqKeypair(secretStore, client)
  ]);
  const rows = res?.rows || [];
  return {
    projectKey: cleanKey,
    records: rows,
    sitePublicKeyB64: kp.publicKeyB64,
    siteKeyFingerprint: kp.keyFingerprint,
    chainIntegrity: verifyLedgerChain(rows, { expectedPublicKeyB64: kp.publicKeyB64 })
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
  const kp = await getOrCreateSitePqKeypair(secretStore, client);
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
  try {
    await client
      .prepare(
        `INSERT INTO clearance_drift_events_v2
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
    return { inserted: true, issueKey, projectKey, sealedEvidenceHash, currentEvidenceHash, detectedAt };
  } catch (err) {
    if (isDuplicateKeyError(err)) {
      return { inserted: false, deduplicated: true, issueKey, projectKey, sealedEvidenceHash, currentEvidenceHash, detectedAt };
    }
    throw err;
  }
}

/**
 * Removes ONE drift episode row (exact issue + sealed hash + current hash) so the next Jira trigger retries
 * enforcement when the label/comment write failed after the episode had been recorded.
 */
export async function deleteDriftEvent({ issueKey, sealedEvidenceHash, currentEvidenceHash }, sqlClient = null) {
  await ensureSchema(sqlClient);
  const client = sqlClient || (await getForgeSql()).sql;
  await client
    .prepare("DELETE FROM clearance_drift_events_v2 WHERE issue_key = ? AND sealed_evidence_hash = ? AND current_evidence_hash = ?")
    .bindParams(String(issueKey).toUpperCase(), sealedEvidenceHash, currentEvidenceHash)
    .execute();
  return { deleted: true };
}

export async function clearOpenDriftEvents(issueKey, sqlClient = null) {
  await ensureSchema(sqlClient);
  const client = sqlClient || (await getForgeSql()).sql;
  await client
    .prepare("DELETE FROM clearance_drift_events_v2 WHERE issue_key = ?")
    .bindParams(String(issueKey).toUpperCase())
    .execute();
  return { cleared: true, issueKey: String(issueKey).toUpperCase() };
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
