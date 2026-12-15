import { computeEvidenceHash, computeLegacyEvidenceHash, detectPostSealDrift } from "../core/crypto.js";
import { buildConfluenceDossierHtml, buildDossierTitle } from "../core/dossier.js";
import { POLICY_PACKS, evaluateClearance, resolvePolicyPack } from "../core/policies.js";
import {
  appendAttestation,
  attachDossierToLatestAttestation,
  getLatestAttestation,
  getProjectLedger,
  getProjectPolicy,
  recordDriftEvent,
  setProjectPolicy
} from "./ledger.js";
import {
  applyDriftActionToJira,
  fetchChangeContext,
  fetchCurrentUserLabel,
  fetchProjectIssueKeys,
  publishConfluenceDossier
} from "./teamworkGraph.js";

export async function evaluateIssueWithLedger(
  issueKey,
  { policyPack = null, cloudId = null, forgeApi = undefined, sqlClient = null, useApp = false } = {}
) {
  const changeContext = await fetchChangeContext(issueKey, cloudId, forgeApi, { useApp });
  const projectKey = changeContext.issue.projectKey;
  const resolvedPack = policyPack
    ? resolvePolicyPack(policyPack)
    : await getProjectPolicy(projectKey, sqlClient).catch(() => resolvePolicyPack(null));

  const evaluation = evaluateClearance(changeContext, resolvedPack.id);
  const evidenceHash = computeEvidenceHash(changeContext, evaluation);
  const latestAttestation = await getLatestAttestation(changeContext.issue.key, sqlClient).catch(() => null);
  const drift = detectPostSealDrift(evidenceHash, latestAttestation, [
    computeLegacyEvidenceHash(changeContext, evaluation)
  ]);

  const effectiveVerdict = drift.driftDetected ? "DRIFT_DETECTED_POST_SEAL" : evaluation.verdict;

  return {
    ok: true,
    issueKey: changeContext.issue.key,
    projectKey,
    evaluation: {
      ...evaluation,
      effectiveVerdict
    },
    evidenceHash,
    drift,
    latestAttestation,
    graph: changeContext.graph,
    availablePolicies: Object.values(POLICY_PACKS).map((p) => ({ id: p.id, name: p.name, industry: p.industry }))
  };
}

export async function traceIssueGraph(
  issueKey,
  { cloudId = null, forgeApi = undefined } = {}
) {
  const ctx = await fetchChangeContext(issueKey, cloudId, forgeApi);
  const nodes = [
    { id: ctx.issue.key, type: "JiraIssue", label: `${ctx.issue.key}: ${ctx.issue.summary}`, status: ctx.issue.status }
  ];
  const edges = [];

  for (const page of ctx.graph.confluencePages) {
    const nodeId = `confluence:${page.id || page.title}`;
    nodes.push({ id: nodeId, type: "ConfluencePage", label: page.title, url: page.url, source: page.source });
    edges.push({ from: ctx.issue.key, to: nodeId, relation: "DOCUMENTED_BY_SPEC" });
  }
  for (const li of ctx.graph.linkedIssues) {
    nodes.push({ id: li.key, type: "JiraIssue", label: `${li.key}: ${li.summary}`, status: li.status, source: li.source });
    edges.push({ from: ctx.issue.key, to: li.key, relation: li.relation });
  }
  if (ctx.issue.author?.accountId) {
    nodes.push({ id: `user:${ctx.issue.author.accountId}`, type: "Person", label: ctx.issue.author.displayName, role: "Author" });
    edges.push({ from: `user:${ctx.issue.author.accountId}`, to: ctx.issue.key, relation: "AUTHORED" });
  }
  if (ctx.issue.assignee?.accountId && ctx.issue.assignee.accountId !== ctx.issue.author?.accountId) {
    nodes.push({ id: `user:${ctx.issue.assignee.accountId}`, type: "Person", label: ctx.issue.assignee.displayName, role: "Assignee" });
    edges.push({ from: `user:${ctx.issue.assignee.accountId}`, to: ctx.issue.key, relation: "ASSIGNED_TO" });
  }

  return {
    ok: true,
    issueKey: ctx.issue.key,
    projectKey: ctx.issue.projectKey,
    graphSource: ctx.graph.source,
    twgQueryStatus: ctx.graph.twgQueryStatus,
    counts: {
      nodes: nodes.length,
      edges: edges.length,
      confluencePages: ctx.graph.confluencePages.length,
      linkedIssues: ctx.graph.linkedIssues.length
    },
    nodes,
    edges
  };
}

export async function sealIssueAttestation(
  issueKey,
  {
    policyPack = null,
    rationale = "",
    attestedBy = "clearance-user",
    cloudId = null,
    forgeApi = undefined,
    sqlClient = null
  } = {}
) {
  const report = await evaluateIssueWithLedger(issueKey, { policyPack, cloudId, forgeApi, sqlClient });
  const { evaluation, evidenceHash, projectKey } = report;
  const cleanRationale = String(rationale || "").trim();

  // Zero-trust guardrail: BLOCKED changes cannot be sealed without explicit written waiver (>=10 chars)
  if (evaluation.verdict === "BLOCKED" && cleanRationale.length < 10) {
    return {
      ok: false,
      blocked: true,
      issueKey: report.issueKey,
      verdict: evaluation.verdict,
      score: evaluation.score,
      failedHardGates: evaluation.failedHardGates,
      error: `Cannot seal BLOCKED change ${report.issueKey} (${evaluation.score}/100). Close failed hard gates (${evaluation.failedHardGates.map((g) => g.code).join(", ")}) or supply an explicit waiver rationale (>= 10 characters).`
    };
  }

  const finalVerdict = evaluation.verdict === "BLOCKED" ? "NON_COMPLIANT_EXCEPTION" : evaluation.verdict;
  const record = await appendAttestation(
    {
      issueKey: report.issueKey,
      projectKey,
      policyPack: evaluation.policyPack,
      score: evaluation.score,
      verdict: finalVerdict,
      evidenceHash,
      attestedBy: await fetchCurrentUserLabel(attestedBy, forgeApi),
      rationale: cleanRationale || `Verified ${evaluation.score}/100 under ${evaluation.policyPack}`
    },
    sqlClient
  );

  const ledger = await getProjectLedger(projectKey, sqlClient);

  return {
    ok: true,
    issueKey: report.issueKey,
    projectKey,
    attestation: record,
    chainIntegrity: ledger.chainIntegrity
  };
}

export async function publishAuditDossierForIssue(
  issueKey,
  {
    spaceKey = null,
    policyPack = null,
    cloudId = null,
    forgeApi = undefined,
    sqlClient = null
  } = {}
) {
  const report = await evaluateIssueWithLedger(issueKey, { policyPack, cloudId, forgeApi, sqlClient });
  const title = buildDossierTitle(report.issueKey, report.evaluation.policyPack);
  const htmlBody = buildConfluenceDossierHtml({
    evaluation: report.evaluation,
    evidenceHash: report.evidenceHash,
    attestation: report.latestAttestation,
    graph: report.graph,
    driftStatus: report.drift
  });

  const published = await publishConfluenceDossier(
    { issueKey: report.issueKey, title, htmlBody, spaceKey },
    forgeApi
  );

  if (report.latestAttestation) {
    await attachDossierToLatestAttestation(report.issueKey, published.pageId, published.url, sqlClient).catch(() => null);
  }

  return {
    ok: true,
    issueKey: report.issueKey,
    dossier: published,
    evidenceHash: report.evidenceHash,
    verdict: report.evaluation.effectiveVerdict
  };
}

export async function evaluateProjectReadiness(
  projectKey,
  { policyPack = null, limit = 12, cloudId = null, forgeApi = undefined, sqlClient = null } = {}
) {
  const cleanProj = String(projectKey || "").trim().toUpperCase();
  const activePolicy = policyPack
    ? resolvePolicyPack(policyPack)
    : await getProjectPolicy(cleanProj, sqlClient).catch(() => resolvePolicyPack(null));

  const [issueKeys, ledger] = await Promise.all([
    fetchProjectIssueKeys(cleanProj, limit, forgeApi),
    getProjectLedger(cleanProj, sqlClient).catch(() => ({
      projectKey: cleanProj,
      records: [],
      chainIntegrity: { valid: true, checkedCount: 0, reason: "EMPTY_LEDGER" }
    }))
  ]);

  const audits = await Promise.all(
    issueKeys.map(async (k) => {
      try {
        const res = await evaluateIssueWithLedger(k, {
          policyPack: activePolicy.id,
          cloudId,
          forgeApi,
          sqlClient
        });
        return {
          issueKey: res.issueKey,
          summary: res.evaluation.summary,
          status: res.evaluation.status,
          score: res.evaluation.score,
          verdict: res.evaluation.effectiveVerdict,
          sealed: res.drift.sealed,
          driftDetected: res.drift.driftDetected,
          failedHardGates: res.evaluation.failedHardGates.map((g) => g.code),
          confluenceSpecsCount: res.evaluation.graphSummary.confluencePagesCount,
          sealHashShort: res.latestAttestation?.seal_hash ? res.latestAttestation.seal_hash.slice(0, 12) : null
        };
      } catch (err) {
        return { issueKey: k, summary: "Audit unavailable", status: "Error", score: 0, verdict: "ERROR", error: err.message };
      }
    })
  );

  // Tag older attestations for the same issue as superseded so auditors see active vs historical seals cleanly
  const latestByIssue = new Map();
  for (const r of ledger.records) {
    latestByIssue.set(r.issue_key, r.id);
  }
  const annotatedRecords = [...ledger.records]
    .reverse()
    .slice(0, 12)
    .map((r) => ({
      ...r,
      superseded: latestByIssue.get(r.issue_key) !== r.id
    }));

  const activeExceptions = Array.from(latestByIssue.values()).filter((id) => {
    const rec = ledger.records.find((r) => r.id === id);
    return rec && (rec.verdict === "NON_COMPLIANT_EXCEPTION" || rec.verdict === "WAIVER_SEALED");
  }).length;

  const counts = {
    total: audits.length,
    approved: audits.filter((a) => a.verdict === "APPROVED").length,
    conditional: audits.filter((a) => a.verdict === "CONDITIONAL").length,
    blocked: audits.filter((a) => a.verdict === "BLOCKED").length,
    driftDetected: audits.filter((a) => a.verdict === "DRIFT_DETECTED_POST_SEAL").length,
    activeExceptions
  };

  return {
    ok: true,
    projectKey: cleanProj,
    policyPack: activePolicy.id,
    policyName: activePolicy.name,
    industry: activePolicy.industry,
    counts,
    chainIntegrity: ledger.chainIntegrity,
    issues: audits,
    recentAttestations: annotatedRecords,
    availablePolicies: Object.values(POLICY_PACKS).map((p) => ({ id: p.id, name: p.name, industry: p.industry }))
  };
}

export async function updateProjectPolicySetting(projectKey, policyPackId, actor = "project-admin", sqlClient = null) {
  return setProjectPolicy(projectKey, policyPackId, actor, sqlClient);
}

/**
 * Jira Workflow Validator (`jira:workflowValidator`): physically blocks Jira transitions
 * (e.g. -> Done / Ready for Release) unless the issue holds an intact, non-drifted
 * quantum-safe ML-DSA-65 attestation in Forge SQL.
 */
export async function validateReleaseTransition(
  issueKey,
  { cloudId = null, forgeApi = undefined, sqlClient = null } = {}
) {
  const cleanKey = String(issueKey || "").trim().toUpperCase();
  if (!cleanKey) {
    return { result: false, errorMessage: "CLEARANCE Release Gate: missing Jira issue key." };
  }
  try {
    const report = await evaluateIssueWithLedger(cleanKey, {
      cloudId,
      forgeApi,
      sqlClient,
      useApp: true
    });
    const ev = report.evaluation;
    if (report.drift.driftDetected) {
      return {
        result: false,
        errorMessage: `CLEARANCE Gate BLOCKED transition on ${cleanKey}: Post-Seal Evidence Drift detected (${report.drift.sealedEvidenceHash?.slice(0, 10)} -> ${report.drift.currentEvidenceHash?.slice(0, 10)}). Re-verify controls and record a fresh ML-DSA-65 seal.`
      };
    }
    if (!report.latestAttestation) {
      const gaps = ev.failedHardGates.length
        ? ` Failed hard gates: ${ev.failedHardGates.map((g) => g.code).join(", ")}.`
        : "";
      return {
        result: false,
        errorMessage: `CLEARANCE Gate BLOCKED transition on ${cleanKey}: unsealed change (${ev.verdict}, ${ev.score}/100).${gaps} Seal a quantum-safe ML-DSA-65 attestation in Clearance Readiness Gate first.`
      };
    }
    return {
      result: true,
      sealHash: report.latestAttestation.seal_hash,
      verdict: report.latestAttestation.verdict
    };
  } catch (err) {
    return {
      result: false,
      errorMessage: `CLEARANCE Release Gate verification failed on ${cleanKey}: ${err.message}`
    };
  }
}

export async function handlePostSealDriftEvent(
  issueKey,
  { cloudId = null, forgeApi = undefined, sqlClient = null } = {}
) {
  const latest = await getLatestAttestation(issueKey, sqlClient).catch(() => null);
  if (!latest) {
    return { checked: true, sealed: false, driftDetected: false };
  }
  const changeContext = await fetchChangeContext(issueKey, cloudId, forgeApi, { useApp: true });
  const report = await evaluateIssueWithLedger(issueKey, {
    policyPack: latest.policy_pack,
    cloudId,
    forgeApi,
    sqlClient,
    useApp: true
  });
  if (report.drift.driftDetected) {
    const [evt, jiraActions] = await Promise.all([
      recordDriftEvent(
        {
          issueKey: report.issueKey,
          projectKey: report.projectKey,
          sealedEvidenceHash: report.drift.sealedEvidenceHash,
          currentEvidenceHash: report.drift.currentEvidenceHash
        },
        sqlClient
      ),
      applyDriftActionToJira(
        {
          issueKey: report.issueKey,
          sealedEvidenceHash: report.drift.sealedEvidenceHash,
          currentEvidenceHash: report.drift.currentEvidenceHash,
          existingLabels: changeContext.issue.labels || [],
          existingComments: changeContext.issue.comments || []
        },
        forgeApi
      )
    ]);
    return { checked: true, sealed: true, driftDetected: true, event: evt, jiraActions };
  }
  return { checked: true, sealed: true, driftDetected: false };
}
