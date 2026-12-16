import ResolverPkg from "@forge/resolver";
import {
  evaluateIssueWithLedger,
  evaluateProjectReadiness,
  handlePostSealDriftEvent,
  publishAuditDossierForIssue,
  sealIssueAttestation,
  traceIssueGraph,
  updateProjectPolicySetting,
  validateReleaseTransition
} from "./services/orchestrator.js";

const Resolver = typeof ResolverPkg === "function"
  ? ResolverPkg
  : (typeof ResolverPkg?.default === "function" ? ResolverPkg.default : ResolverPkg?.default?.default);

function extractActionInputs(event) {
  return event?.payload || event?.context?.extension?.inputs || event?.inputs || event || {};
}

/**
 * Forge Rovo/MCP action handlers receive `(payload, context)`:
 * - payload = the LLM-dictated inputs (issueKey, projectKey, policyPack, ...) plus `payload.context`
 *   carrying the DETERMINISTIC Jira/cloud context ({ cloudId, moduleKey, jira: { issueKey, projectKey } }).
 * - context.accountId = the user who invoked the agent.
 * Read actions: an explicit issueKey wins, the open page is the fallback. The write action
 * (record-audit-attestation) refuses when the two disagree, so an injected or mistaken key can never seal
 * a ticket other than the one the user is looking at. Actor always comes from context.accountId.
 */
export function extractActor(payload, context = null) {
  return context?.accountId || payload?.context?.accountId || payload?.principal?.accountId || "rovo-agent-actor";
}

export function extractCloudId(payload, context = null) {
  return payload?.context?.cloudId || context?.cloudId || null;
}

export function resolveActionTarget(payload, context = null) {
  const inputs = extractActionInputs(payload);
  const ctxIssue = payload?.context?.jira?.issueKey || null;
  const ctxProject = payload?.context?.jira?.projectKey || null;
  const reqIssue = inputs.issueKey || null;
  const reqProject = inputs.projectKey || null;
  return {
    // Read-only actions: the ticket the user explicitly asked for wins; the open page is the fallback
    // ("check this ticket"). Result payloads echo the issue key, so a mismatch is always visible.
    issueKey: reqIssue || ctxIssue,
    projectKey: reqProject || ctxProject,
    // Write actions use these: the deterministic page context wins over LLM-dictated input.
    contextIssueKey: ctxIssue,
    // True when the user is on one ticket but the model asked about another.
    issueConflict: Boolean(ctxIssue && reqIssue && ctxIssue !== reqIssue),
    actor: extractActor(payload, context),
    cloudId: extractCloudId(payload, context)
  };
}

function formatErr(err) {
  const detail = err?.context?.debug?.sqlMessage || err?.context?.debug?.message || err?.message || "Unexpected Forge error";
  return String(detail);
}

// ============================================================================
// 1. Native Forge UI Resolver (jira:issuePanel & jira:projectPage)
// ============================================================================
const resolver = new Resolver();

resolver.define("getIssueClearance", async ({ payload, context }) => {
  const issueKey = payload?.issueKey || context?.extension?.issue?.key;
  if (!issueKey) return { ok: false, error: "No Jira issue key found in context." };
  try {
    return await evaluateIssueWithLedger(issueKey, {
      policyPack: payload?.policyPack || null,
      cloudId: context?.cloudId || null
    });
  } catch (err) {
    return { ok: false, error: formatErr(err) };
  }
});

resolver.define("sealAttestation", async ({ payload, context }) => {
  const issueKey = payload?.issueKey || context?.extension?.issue?.key;
  if (!issueKey) return { ok: false, error: "No Jira issue key provided." };
  try {
    return await sealIssueAttestation(issueKey, {
      policyPack: payload?.policyPack || null,
      rationale: payload?.rationale || "",
      attestedBy: context?.accountId || "jira-user",
      cloudId: context?.cloudId || null
    });
  } catch (err) {
    console.error("sealAttestation error:", err);
    return { ok: false, error: formatErr(err) };
  }
});

resolver.define("publishDossier", async ({ payload, context }) => {
  const issueKey = payload?.issueKey || context?.extension?.issue?.key;
  if (!issueKey) return { ok: false, error: "No Jira issue key provided." };
  try {
    return await publishAuditDossierForIssue(issueKey, {
      spaceKey: payload?.spaceKey || null,
      policyPack: payload?.policyPack || null,
      cloudId: context?.cloudId || null
    });
  } catch (err) {
    return { ok: false, error: formatErr(err) };
  }
});

resolver.define("getProjectReadiness", async ({ payload, context }) => {
  const projectKey = payload?.projectKey || context?.extension?.project?.key;
  if (!projectKey) return { ok: false, error: "No Jira project key found in context." };
  try {
    return await evaluateProjectReadiness(projectKey, {
      policyPack: payload?.policyPack || null,
      cloudId: context?.cloudId || null
    });
  } catch (err) {
    return { ok: false, error: formatErr(err) };
  }
});

resolver.define("saveProjectPolicy", async ({ payload, context }) => {
  const projectKey = payload?.projectKey || context?.extension?.project?.key;
  if (!projectKey) {
    return { ok: false, error: "projectKey is required." };
  }
  try {
    return await updateProjectPolicySetting(
      projectKey,
      payload?.policyPack || null,
      context?.accountId || "project-admin",
      null,
      {
        confluenceSpaceKey: payload?.confluenceSpaceKey,
        allowAdminException: payload?.allowAdminException
      }
    );
  } catch (err) {
    return { ok: false, error: formatErr(err) };
  }
});

export const resolverHandler = resolver.getDefinitions();

// ============================================================================
// 2. Post-Seal Drift Detection Trigger (avi:jira:updated:issue)
// ============================================================================
export async function driftTriggerHandler(event) {
  const issueKey = event?.issue?.key;
  if (!issueKey) return { checked: false, reason: "NO_ISSUE_KEY" };
  try {
    return await handlePostSealDriftEvent(issueKey, { cloudId: event?.context?.cloudId || null });
  } catch (err) {
    console.error("Post-seal drift check failed:", err);
    return { checked: false, error: err.message };
  }
}

// ============================================================================
// 2b. Jira Workflow Transition Validator (jira:workflowValidator)
// ============================================================================
export async function workflowValidatorHandler({ issue, context }) {
  const issueKey = issue?.key;
  if (!issueKey) {
    return { result: false, errorMessage: "CLEARANCE Release Gate: missing Jira issue key." };
  }
  return validateReleaseTransition(issueKey, { cloudId: context?.cloudId || null });
}

// ============================================================================
// 3. Rovo Agent + Rovo Skill + Atlassian MCP (rovo:mcp) Action Handlers
// ============================================================================
export async function checkReleaseClearanceAction(payload, context = null) {
  const inputs = extractActionInputs(payload);
  const target = resolveActionTarget(payload, context);
  try {
    return await evaluateIssueWithLedger(target.issueKey, {
      policyPack: inputs.policyPack || null,
      cloudId: target.cloudId
    });
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

export async function traceContextGraphAction(payload, context = null) {
  const target = resolveActionTarget(payload, context);
  try {
    return await traceIssueGraph(target.issueKey, { cloudId: target.cloudId });
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

export async function recordAuditAttestationAction(payload, context = null) {
  const inputs = extractActionInputs(payload);
  const target = resolveActionTarget(payload, context);
  if (target.issueConflict) {
    return {
      ok: false,
      error: `Refusing to seal: you are viewing ${target.contextIssueKey} but the request names ${inputs.issueKey}. Open ${inputs.issueKey} and ask again, so the attestation is recorded on the ticket you are actually looking at.`
    };
  }
  try {
    return await sealIssueAttestation(target.contextIssueKey || target.issueKey, {
      policyPack: inputs.policyPack || null,
      rationale: inputs.rationale || "",
      attestedBy: target.actor,
      cloudId: target.cloudId
    });
  } catch (err) {
    return { ok: false, error: formatErr(err) };
  }
}

export async function generateComplianceDossierAction(payload, context = null) {
  const inputs = extractActionInputs(payload);
  const target = resolveActionTarget(payload, context);
  try {
    return await publishAuditDossierForIssue(target.issueKey, {
      spaceKey: inputs.spaceKey || null,
      policyPack: inputs.policyPack || null,
      cloudId: target.cloudId
    });
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

export async function listProjectReadinessAction(payload, context = null) {
  const inputs = extractActionInputs(payload);
  const target = resolveActionTarget(payload, context);
  try {
    return await evaluateProjectReadiness(target.projectKey, {
      policyPack: inputs.policyPack || null,
      cloudId: target.cloudId
    });
  } catch (err) {
    return { ok: false, error: err.message };
  }
}
