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

function extractActor(event) {
  return event?.principal?.accountId || event?.context?.accountId || "rovo-agent-actor";
}

function extractCloudId(event) {
  return event?.context?.cloudId || null;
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
export async function checkReleaseClearanceAction(event) {
  const inputs = extractActionInputs(event);
  try {
    return await evaluateIssueWithLedger(inputs.issueKey, {
      policyPack: inputs.policyPack || null,
      cloudId: extractCloudId(event)
    });
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

export async function traceContextGraphAction(event) {
  const inputs = extractActionInputs(event);
  try {
    return await traceIssueGraph(inputs.issueKey, { cloudId: extractCloudId(event) });
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

export async function recordAuditAttestationAction(event) {
  const inputs = extractActionInputs(event);
  try {
    return await sealIssueAttestation(inputs.issueKey, {
      policyPack: inputs.policyPack || null,
      rationale: inputs.rationale || "",
      attestedBy: extractActor(event),
      cloudId: extractCloudId(event)
    });
  } catch (err) {
    return { ok: false, error: formatErr(err) };
  }
}

export async function generateComplianceDossierAction(event) {
  const inputs = extractActionInputs(event);
  try {
    return await publishAuditDossierForIssue(inputs.issueKey, {
      spaceKey: inputs.spaceKey || null,
      policyPack: inputs.policyPack || null,
      cloudId: extractCloudId(event)
    });
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

export async function listProjectReadinessAction(event) {
  const inputs = extractActionInputs(event);
  try {
    return await evaluateProjectReadiness(inputs.projectKey, {
      policyPack: inputs.policyPack || null,
      cloudId: extractCloudId(event)
    });
  } catch (err) {
    return { ok: false, error: err.message };
  }
}
