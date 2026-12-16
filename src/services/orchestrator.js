import { computeEvidenceHash, detectPostSealDrift } from "../core/crypto.js";
import { buildConfluenceDossierHtml, buildDossierTitle } from "../core/dossier.js";
import {
  POLICY_PACKS,
  evaluateClearance,
  resolvePolicyPack,
  validateExceptionRationale
} from "../core/policies.js";
import {
  appendAttestation,
  attachDossierToLatestAttestation,
  clearOpenDriftEvents,
  deleteDriftEvent,
  getLatestAttestation,
  getProjectLedger,
  getProjectPolicySettings,
  recordDriftEvent,
  setProjectPolicy
} from "./ledger.js";
import {
  applyDriftActionToJira,
  checkProjectAdminPermission,
  fetchChangeContext,
  fetchCurrentUserLabel,
  fetchProjectIssueKeys,
  listConfluenceSpaces,
  markIssueSealedInJira,
  publishConfluenceDossier
} from "./teamworkGraph.js";

export async function evaluateIssueWithLedger(
  issueKey,
  { policyPack = null, cloudId = null, forgeApi = undefined, sqlClient = null, useApp = false } = {}
) {
  const changeContext = await fetchChangeContext(issueKey, cloudId, forgeApi, { useApp });
  const projectKey = changeContext.issue.projectKey;
  const settings = await getProjectPolicySettings(projectKey, sqlClient).catch(() => ({
    policy: resolvePolicyPack(null),
    confluenceSpaceKey: null,
    allowAdminException: false
  }));
  const resolvedPack = policyPack ? resolvePolicyPack(policyPack) : settings.policy;

  const evaluation = evaluateClearance(changeContext, resolvedPack.id);
  const evidenceHash = computeEvidenceHash(changeContext, evaluation);

  let latestAttestation = null;
  let ledgerError = null;
  try {
    latestAttestation = await getLatestAttestation(changeContext.issue.key, sqlClient);
  } catch (err) {
    ledgerError = String(err?.message || "Forge SQL ledger unreadable");
  }

  const drift = ledgerError
    ? { sealed: false, driftDetected: false, status: "LEDGER_UNAVAILABLE", error: ledgerError }
    : detectPostSealDrift(evidenceHash, latestAttestation);

  // Forge SQL is per installation (Jira and Confluence each have their own ledger). When this installation has
  // no record but the ticket carries a CLEARANCE label, say so instead of a bare "UNSEALED". Informational only:
  // labels are editable by anyone, so this NEVER changes `drift`, the verdict or the workflow gate.
  const labelsLower = (changeContext.issue.labels || []).map((l) => String(l).toLowerCase());
  const labelClaim = labelsLower.includes("clearance-drift-detected")
    ? "clearance-drift-detected"
    : (labelsLower.includes("clearance-sealed") ? "clearance-sealed" : null);
  const ledgerHint = !ledgerError && !latestAttestation && labelClaim
    ? {
        labelClaims: labelClaim,
        verifiedHere: false,
        note: `The ticket carries the '${labelClaim}' label, but this installation's ledger has no record for it. Forge SQL is per installation: the ledger lives in the Jira installation. Open the CLEARANCE panel in Jira to verify the seal. This label is not proof.`
      }
    : null;

  const effectiveVerdict = ledgerError
    ? "LEDGER_UNAVAILABLE"
    : (drift.driftDetected ? "DRIFT_DETECTED_POST_SEAL" : evaluation.verdict);

  return {
    ok: true,
    issueKey: changeContext.issue.key,
    projectKey,
    projectName: changeContext.issue.projectName || "",
    ledgerUnavailable: Boolean(ledgerError),
    ledgerError,
    projectSettings: {
      policyPack: settings.policy.id,
      confluenceSpaceKey: settings.confluenceSpaceKey,
      allowAdminException: settings.allowAdminException
    },
    issueContext: {
      authorId: changeContext.issue.author?.accountId || null,
      assigneeId: changeContext.issue.assignee?.accountId || null,
      labels: changeContext.issue.labels || [],
      comments: changeContext.issue.comments || []
    },
    evaluation: {
      ...evaluation,
      effectiveVerdict
    },
    evidenceHash,
    drift,
    ledgerHint,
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
    const nodeId = `confluence:${page.pageId || page.id || page.title}`;
    nodes.push({
      id: nodeId,
      type: "ConfluencePage",
      label: page.title,
      url: page.url,
      source: page.source,
      verified: page.verified,
      version: page.confluenceVersion || null
    });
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
    twgQueryType: ctx.graph.twgQueryType || null,
    twgErrorMessage: ctx.graph.twgErrorMessage || null,
    counts: {
      nodes: nodes.length,
      edges: edges.length,
      confluencePages: ctx.graph.confluencePages.length,
      unverifiedPages: (ctx.graph.unverifiedPages || []).length,
      twgSuggestedPages: (ctx.graph.twgSuggestedPages || []).length,
      twgTeams: (ctx.graph.twgTeams || []).length,
      linkedIssues: ctx.graph.linkedIssues.length
    },
    nodes,
    edges,
    twgSuggestedPages: ctx.graph.twgSuggestedPages || [],
    twgTeams: ctx.graph.twgTeams || [],
    unverifiedPages: ctx.graph.unverifiedPages || []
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
    sqlClient = null,
    secretStore = null
  } = {}
) {
  const report = await evaluateIssueWithLedger(issueKey, { policyPack, cloudId, forgeApi, sqlClient });
  const { evaluation, evidenceHash, projectKey } = report;
  const cleanRationale = String(rationale || "").trim();

  let storedRationale = cleanRationale || `Verified ${evaluation.score}/100 under ${evaluation.policyPack}`;

  // Zero-trust guardrail for BLOCKED changes:
  // 1) Require substantive rationale (>=15 chars, >=3 distinct words, >=6 unique chars — blocks "aaaaaaaaaa")
  // 2) Require Jira Project Administrator role (ADMINISTER_PROJECTS)
  if (evaluation.verdict === "BLOCKED") {
    const rationaleCheck = validateExceptionRationale(cleanRationale);
    if (!rationaleCheck.ok) {
      return {
        ok: false,
        blocked: true,
        issueKey: report.issueKey,
        verdict: evaluation.verdict,
        score: evaluation.score,
        failedHardGates: evaluation.failedHardGates,
        error: `Cannot seal BLOCKED change ${report.issueKey} (${evaluation.score}/100). Close failed hard gates (${evaluation.failedHardGates.map((g) => g.code).join(", ")}) or provide a substantive Project Admin exception rationale: ${rationaleCheck.reason}`
      };
    }

    const perm = await checkProjectAdminPermission(projectKey, forgeApi);
    if (!perm.isAdmin) {
      return {
        ok: false,
        blocked: true,
        forbidden: true,
        issueKey: report.issueKey,
        verdict: evaluation.verdict,
        score: evaluation.score,
        failedHardGates: evaluation.failedHardGates,
        error: `Access denied: only Jira Project Administrators (ADMINISTER_PROJECTS on ${projectKey}) may record a NON_COMPLIANT_EXCEPTION override on a BLOCKED change.`
      };
    }

    const isSelfOverride = Boolean(
      attestedBy &&
      (attestedBy === report.issueContext?.authorId || attestedBy === report.issueContext?.assigneeId)
    );
    storedRationale = isSelfOverride
      ? `[ADMIN SELF-OVERRIDE] ${rationaleCheck.clean}`
      : `[ADMIN EXCEPTION] ${rationaleCheck.clean}`;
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
      rationale: storedRationale
    },
    sqlClient,
    secretStore
  );

  // Remove any stale clearance-drift-detected label, clear resolved drift episodes, and mark issue as clearance-sealed
  const [, , ledger] = await Promise.all([
    markIssueSealedInJira(report.issueKey, forgeApi),
    clearOpenDriftEvents(report.issueKey, sqlClient).catch(() => null),
    getProjectLedger(projectKey, sqlClient, secretStore)
  ]);

  return {
    ok: true,
    issueKey: report.issueKey,
    projectKey,
    deduplicated: Boolean(record.deduplicated),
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

  const preferredSpaceKey = spaceKey || report.projectSettings?.confluenceSpaceKey || null;
  const published = await publishConfluenceDossier(
    {
      issueKey: report.issueKey,
      projectKey: report.projectKey,
      projectName: report.projectName,
      title,
      htmlBody,
      spaceKey: preferredSpaceKey
    },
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
  { policyPack = null, limit = 12, cloudId = null, forgeApi = undefined, sqlClient = null, secretStore = null } = {}
) {
  const cleanProj = String(projectKey || "").trim().toUpperCase();
  const settings = await getProjectPolicySettings(cleanProj, sqlClient).catch(() => ({
    policy: resolvePolicyPack(null),
    confluenceSpaceKey: null,
    allowAdminException: false
  }));
  const activePolicy = policyPack ? resolvePolicyPack(policyPack) : settings.policy;

  const [issueSearch, ledger, spaces] = await Promise.all([
    fetchProjectIssueKeys(cleanProj, limit, forgeApi),
    getProjectLedger(cleanProj, sqlClient, secretStore).catch(() => ({
      projectKey: cleanProj,
      records: [],
      chainIntegrity: { valid: true, checkedCount: 0, pqcVerifiedCount: 0, reason: "EMPTY_LEDGER" }
    })),
    listConfluenceSpaces(forgeApi).catch(() => [])
  ]);

  const issueKeys = issueSearch.keys || [];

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

  // Tag older attestations for the same issue as superseded using contiguous seq_num
  const latestByIssue = new Map();
  for (const r of ledger.records) {
    latestByIssue.set(r.issue_key, r.seq_num ?? r.id);
  }
  const annotatedRecords = [...ledger.records]
    .reverse()
    .slice(0, 15)
    .map((r) => ({
      ...r,
      superseded: latestByIssue.get(r.issue_key) !== (r.seq_num ?? r.id)
    }));

  const activeExceptions = Array.from(latestByIssue.entries()).filter(([k, seq]) => {
    const rec = ledger.records.find((r) => r.issue_key === k && (r.seq_num ?? r.id) === seq);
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
    minApprovalScore: activePolicy.minApprovalScore,
    industry: activePolicy.industry,
    confluenceSpaceKey: settings.confluenceSpaceKey,
    allowAdminException: settings.allowAdminException,
    hasMoreIssues: Boolean(issueSearch.hasMore),
    totalProjectIssues: issueSearch.totalCount,
    counts,
    siteKeyFingerprint: ledger.siteKeyFingerprint || null,
    chainIntegrity: ledger.chainIntegrity,
    issues: audits,
    recentAttestations: annotatedRecords,
    availableSpaces: spaces,
    availablePolicies: Object.values(POLICY_PACKS).map((p) => ({ id: p.id, name: p.name, industry: p.industry }))
  };
}

export async function updateProjectPolicySetting(
  projectKey,
  policyPackId,
  actor = "project-admin",
  sqlClient = null,
  { forgeApi = undefined, confluenceSpaceKey = undefined, allowAdminException = undefined } = {}
) {
  const perm = await checkProjectAdminPermission(projectKey, forgeApi);
  if (!perm.isAdmin) {
    return {
      ok: false,
      forbidden: true,
      error: `Access denied: only Jira Project Administrators (ADMINISTER_PROJECTS on ${projectKey}) may change project compliance policy or Confluence space settings.`
    };
  }

  const saved = await setProjectPolicy(projectKey, policyPackId, actor, sqlClient, {
    confluenceSpaceKey,
    allowAdminException
  });
  return { ok: true, saved };
}

/**
 * Jira Workflow Validator (`jira:workflowValidator`): physically blocks Jira transitions
 * (e.g. -> Done / Ready for Release) once attached in Project Settings -> Workflows,
 * unless the issue holds an intact, non-drifted, compliant NIST FIPS 204 ML-DSA-65 attestation in Forge SQL.
 * Rejects NON_COMPLIANT_EXCEPTION by default unless the project explicitly enables allowAdminException.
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
    if (report.ledgerUnavailable) {
      return {
        result: false,
        errorMessage: `CLEARANCE Gate FAIL-CLOSED on ${cleanKey}: Forge SQL ledger unavailable (${report.ledgerError}). Transition blocked until audit ledger is reachable.`
      };
    }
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
    const sealedVerdict = report.latestAttestation.verdict;
    const sealedSeq = report.latestAttestation.seq_num ?? report.latestAttestation.id;
    if (sealedVerdict === "CONDITIONAL") {
      // Gate passes ONLY APPROVED seals (or explicitly enabled admin exceptions); CONDITIONAL never passes.
      return {
        result: false,
        errorMessage: `CLEARANCE Gate BLOCKED transition on ${cleanKey}: sealed record #${sealedSeq} is CONDITIONAL (${report.latestAttestation.score}/${report.evaluation.minApprovalScore}). Resolve open controls and seal an APPROVED attestation.`
      };
    }
    const isException = sealedVerdict === "NON_COMPLIANT_EXCEPTION" || sealedVerdict === "WAIVER_SEALED";
    if (!isException && sealedVerdict !== "APPROVED") {
      return {
        result: false,
        errorMessage: `CLEARANCE Gate BLOCKED transition on ${cleanKey}: sealed record #${sealedSeq} has unrecognized verdict "${sealedVerdict}". Seal an APPROVED attestation.`
      };
    }
    if (isException && !report.projectSettings?.allowAdminException) {
      return {
        result: false,
        errorMessage: `CLEARANCE Gate BLOCKED transition on ${cleanKey}: sealed record #${report.latestAttestation.seq_num ?? report.latestAttestation.id} is a NON_COMPLIANT_EXCEPTION. Resolve failed hard gates for a compliant APPROVED seal (or enable admin exception releases in project policy).`
      };
    }
    // Forge jira:workflowValidator strictly requires ONLY `{ result: boolean, errorMessage?: string }` —
    // extra keys cause Jira to reject the transition with "unexpected response format"!
    return { result: true };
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
  const report = await evaluateIssueWithLedger(issueKey, {
    policyPack: latest.policy_pack,
    cloudId,
    forgeApi,
    sqlClient,
    useApp: true
  });
  if (report.drift.driftDetected) {
    // Atomically deduplicate concurrent Jira webhook firings via UNIQUE(issue_key, sealed_evidence_hash, current_evidence_hash)
    const evt = await recordDriftEvent(
      {
        issueKey: report.issueKey,
        projectKey: report.projectKey,
        sealedEvidenceHash: report.drift.sealedEvidenceHash,
        currentEvidenceHash: report.drift.currentEvidenceHash
      },
      sqlClient
    );
    let jiraActions = { labelAdded: false, commentPosted: false, deduplicated: true };
    let retryScheduled = false;
    if (evt.inserted) {
      let enforcementError = null;
      try {
        jiraActions = await applyDriftActionToJira(
          {
            issueKey: report.issueKey,
            sealedEvidenceHash: report.drift.sealedEvidenceHash,
            currentEvidenceHash: report.drift.currentEvidenceHash,
            existingLabels: report.issueContext?.labels || [],
            existingComments: report.issueContext?.comments || []
          },
          forgeApi
        );
      } catch (err) {
        enforcementError = err;
        jiraActions = { labelAdded: false, commentPosted: false, complete: false, error: String(err?.message || err).slice(0, 160) };
      }
      // The episode row is the dedupe key, so if Jira enforcement did not fully land, drop it: the next
      // Jira trigger (or UI refresh) re-detects the drift and retries instead of leaving it silently unalerted.
      // Already-present label/comment are detected by the apply step, so a retry never duplicates them.
      if (enforcementError || jiraActions.complete === false) {
        await deleteDriftEvent(
          {
            issueKey: report.issueKey,
            sealedEvidenceHash: report.drift.sealedEvidenceHash,
            currentEvidenceHash: report.drift.currentEvidenceHash
          },
          sqlClient
        ).catch(() => null);
        retryScheduled = true;
      }
    }
    return { checked: true, sealed: true, driftDetected: true, event: evt, jiraActions, retryScheduled };
  }
  // Issue reverted back to its exact sealed evidence hash:
  // 1) Clear open drift episodes in SQL so any FUTURE recurrence of the same edit alerts again!
  // 2) Automatically restore `clearance-sealed` label if `clearance-drift-detected` is still present.
  await clearOpenDriftEvents(report.issueKey, sqlClient).catch(() => null);
  const hasStaleDriftLabel = (report.issueContext?.labels || []).some(
    (l) => String(l).toLowerCase() === "clearance-drift-detected"
  );
  if (hasStaleDriftLabel) {
    await markIssueSealedInJira(report.issueKey, forgeApi).catch(() => null);
  }
  return { checked: true, sealed: true, driftDetected: false, labelRestored: hasStaleDriftLabel };
}
