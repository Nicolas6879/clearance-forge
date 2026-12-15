export const POLICY_PACKS = {
  FINTECH_PCI_SOC2: {
    id: "FINTECH_PCI_SOC2",
    name: "Fintech · PCI-DSS v4.0 & SOC2 Type II",
    industry: "Financial Services & Payments",
    minApprovalScore: 80,
    requireLinkedSpec: true,
    requireSeparationOfDuties: true,
    requireZeroOpenBlockers: true,
    requireRollbackPlan: true,
    requireTestEvidence: true,
    requireRiskAssessment: true,
    weights: {
      CTRL_01_LINKED_SPEC: 20,
      CTRL_02_SEPARATION_OF_DUTIES: 22,
      CTRL_03_ZERO_OPEN_BLOCKERS: 18,
      CTRL_04_ROLLBACK_PLAN: 15,
      CTRL_05_TEST_EVIDENCE: 15,
      CTRL_06_RISK_CLASSIFICATION: 10
    },
    clauses: {
      CTRL_01_LINKED_SPEC: "PCI-DSS v4.0 §6.5.1 · SOC2 CC8.1",
      CTRL_02_SEPARATION_OF_DUTIES: "PCI-DSS v4.0 §6.5.2 · SOC2 CC5.2",
      CTRL_03_ZERO_OPEN_BLOCKERS: "SOC2 CC7.1 · CC8.1",
      CTRL_04_ROLLBACK_PLAN: "PCI-DSS v4.0 §6.5.1 · SOC2 A1.2",
      CTRL_05_TEST_EVIDENCE: "PCI-DSS v4.0 §6.5.3 · SOC2 CC8.1",
      CTRL_06_RISK_CLASSIFICATION: "PCI-DSS v4.0 §12.3.1 · SOC2 CC3.2"
    },
    hardGates: [
      "CTRL_01_LINKED_SPEC",
      "CTRL_02_SEPARATION_OF_DUTIES",
      "CTRL_03_ZERO_OPEN_BLOCKERS"
    ]
  },
  HEALTHTECH_HIPAA_FDA: {
    id: "HEALTHTECH_HIPAA_FDA",
    name: "HealthTech · HIPAA & FDA 21 CFR Part 11",
    industry: "Healthcare & Life Sciences",
    minApprovalScore: 85,
    requireLinkedSpec: true,
    requireSeparationOfDuties: true,
    requireZeroOpenBlockers: true,
    requireRollbackPlan: true,
    requireTestEvidence: true,
    requireRiskAssessment: true,
    weights: {
      CTRL_01_LINKED_SPEC: 20,
      CTRL_02_SEPARATION_OF_DUTIES: 22,
      CTRL_03_ZERO_OPEN_BLOCKERS: 16,
      CTRL_04_ROLLBACK_PLAN: 12,
      CTRL_05_TEST_EVIDENCE: 18,
      CTRL_06_RISK_CLASSIFICATION: 12
    },
    clauses: {
      CTRL_01_LINKED_SPEC: "FDA 21 CFR §11.10(e) · HIPAA §164.312",
      CTRL_02_SEPARATION_OF_DUTIES: "FDA 21 CFR §11.10(g) · §11.50",
      CTRL_03_ZERO_OPEN_BLOCKERS: "FDA 21 CFR §820.30(i)",
      CTRL_04_ROLLBACK_PLAN: "HIPAA §164.308(a)(7) Contingency",
      CTRL_05_TEST_EVIDENCE: "FDA 21 CFR §11.10(a) IQ/OQ/PQ",
      CTRL_06_RISK_CLASSIFICATION: "HIPAA §164.308(a)(1) Risk Analysis"
    },
    hardGates: [
      "CTRL_01_LINKED_SPEC",
      "CTRL_02_SEPARATION_OF_DUTIES",
      "CTRL_03_ZERO_OPEN_BLOCKERS",
      "CTRL_05_TEST_EVIDENCE"
    ]
  },
  ISO27001_CHANGE_CONTROL: {
    id: "ISO27001_CHANGE_CONTROL",
    name: "Regulated Ops · ISO/IEC 27001:2022 A.8.32",
    industry: "Manufacturing, Energy & Regulated Ops",
    minApprovalScore: 75,
    requireLinkedSpec: true,
    requireSeparationOfDuties: true,
    requireZeroOpenBlockers: true,
    requireRollbackPlan: true,
    requireTestEvidence: true,
    requireRiskAssessment: false,
    weights: {
      CTRL_01_LINKED_SPEC: 22,
      CTRL_02_SEPARATION_OF_DUTIES: 22,
      CTRL_03_ZERO_OPEN_BLOCKERS: 20,
      CTRL_04_ROLLBACK_PLAN: 16,
      CTRL_05_TEST_EVIDENCE: 12,
      CTRL_06_RISK_CLASSIFICATION: 8
    },
    clauses: {
      CTRL_01_LINKED_SPEC: "ISO/IEC 27001:2022 A.8.32",
      CTRL_02_SEPARATION_OF_DUTIES: "ISO/IEC 27001:2022 A.5.3",
      CTRL_03_ZERO_OPEN_BLOCKERS: "ISO/IEC 27001:2022 A.8.8",
      CTRL_04_ROLLBACK_PLAN: "ISO/IEC 27001:2022 A.8.32(c)",
      CTRL_05_TEST_EVIDENCE: "ISO/IEC 27001:2022 A.8.29",
      CTRL_06_RISK_CLASSIFICATION: "ISO/IEC 27001:2022 Clause 6.1.2"
    },
    hardGates: [
      "CTRL_02_SEPARATION_OF_DUTIES",
      "CTRL_03_ZERO_OPEN_BLOCKERS"
    ]
  }
};

export const DEFAULT_POLICY_PACK = "FINTECH_PCI_SOC2";

export function resolvePolicyPack(packId) {
  const key = String(packId || DEFAULT_POLICY_PACK).trim().toUpperCase();
  return POLICY_PACKS[key] || POLICY_PACKS[DEFAULT_POLICY_PACK];
}

const APPROVAL_SIGNAL_RE = /\b(approved|lgtm|sign[- ]?off|signed off|clearance granted|peer reviewed|qa passed|verified for release|aprobado|visto bueno)\b/i;
const ROLLBACK_SIGNAL_RE = /\b(rollback|roll[- ]?back|revert plan|backout|back[- ]?out|fallback plan|feature flag off|reversi[oó]n|plan de contingencia)\b/i;
const TEST_SIGNAL_RE = /\b(test(?:s|ed|ing)? pass(?:ed|ing)?|qa verified|uat signed|ci green|regression pass|unit test|integration test|iq\/oq\/pq|validation protocol|pruebas aprobadas)\b/i;
const RISK_SIGNAL_RE = /\b(risk(?: level| score| assessment)?|impact analysis|blast radius|low risk|medium risk|high risk|critical risk|phi|pii|pci scope|hipaa impact|an[aá]lisis de riesgo)\b/i;

function flattenText(input) {
  if (!input) return "";
  if (typeof input === "string") return input;
  if (Array.isArray(input)) return input.map(flattenText).join(" ");
  if (typeof input === "object") {
    const parts = [];
    if (typeof input.text === "string") parts.push(input.text);
    if (Array.isArray(input.content)) parts.push(flattenText(input.content));
    return parts.join(" ");
  }
  return String(input);
}

function isDoneStatus(statusName = "", statusCategory = "") {
  const cat = String(statusCategory || "").toLowerCase();
  if (cat === "done") return true;
  return /\b(done|closed|resolved|released|completed|verified)\b/i.test(String(statusName || ""));
}

/**
 * Deterministic regulatory readiness evaluator.
 * Evaluates a normalized ChangeContext (built from Teamwork Graph + Jira + Confluence)
 * against a strict regulated industry policy pack.
 */
export function evaluateClearance(changeContext, policyPackId = DEFAULT_POLICY_PACK) {
  const policy = resolvePolicyPack(policyPackId);
  const issue = changeContext?.issue || {};
  const graph = changeContext?.graph || {};

  const rawLinkedPages = Array.isArray(graph.confluencePages) ? graph.confluencePages : [];
  // Defense-in-depth: never let a generated CLEARANCE Audit Dossier self-validate CTRL-01
  const linkedPages = rawLinkedPages.filter((p) => !/\[CLEARANCE Audit Dossier\]/i.test(String(p?.title || "")));
  const linkedIssues = Array.isArray(graph.linkedIssues) ? graph.linkedIssues : [];
  const comments = Array.isArray(issue.comments) ? issue.comments : [];
  const labels = Array.isArray(issue.labels) ? issue.labels.map((l) => String(l).toLowerCase()) : [];

  const bodyText = [
    issue.summary || "",
    flattenText(issue.description),
    ...comments.map((c) => flattenText(c.body)),
    ...linkedPages.map((p) => `${p.title || ""} ${p.excerpt || ""}`)
  ].join("\n");

  const authorId = issue.author?.accountId || issue.reporter?.accountId || null;
  const assigneeId = issue.assignee?.accountId || null;
  const implementerIds = new Set([authorId, assigneeId].filter(Boolean));

  // Detect independent human approvers (comments with approval signal or explicit approvers list)
  const approversMap = new Map();
  for (const explicit of (issue.approvers || [])) {
    const id = explicit?.accountId || explicit?.id;
    if (id) {
      approversMap.set(id, {
        accountId: id,
        displayName: explicit.displayName || id,
        source: "jira_approver_field"
      });
    }
  }
  for (const c of comments) {
    const cText = flattenText(c.body);
    const cId = c.author?.accountId || c.authorId;
    if (cId && APPROVAL_SIGNAL_RE.test(cText)) {
      approversMap.set(cId, {
        accountId: cId,
        displayName: c.author?.displayName || cId,
        source: "approval_comment"
      });
    }
  }
  for (const page of linkedPages) {
    for (const reviewer of (page.approvers || [])) {
      const rId = reviewer?.accountId || reviewer?.id;
      if (rId) {
        approversMap.set(rId, {
          accountId: rId,
          displayName: reviewer.displayName || rId,
          source: "confluence_spec_reviewer"
        });
      }
    }
  }

  const allApprovers = Array.from(approversMap.values());
  const independentApprovers = allApprovers.filter((a) => !implementerIds.has(a.accountId));
  const selfApprovalOnly = allApprovers.length > 0 && independentApprovers.length === 0;

  // Open blocking issues
  const openBlockers = linkedIssues.filter((li) => {
    const rel = String(li.relation || "").toLowerCase();
    const isBlocker = rel.includes("is blocked by") || rel.includes("blocked_by") || rel.includes("blocker");
    return isBlocker && !isDoneStatus(li.status, li.statusCategory);
  });

  // Evaluate 6 controls
  const controls = [];

  // CTRL-01: Linked Confluence Spec / SOP / Architecture Page
  const hasLinkedSpec = linkedPages.length > 0;
  const specNames = linkedPages
    .map((p) => String(p?.title || "").trim())
    .filter(Boolean)
    .slice(0, 3);
  controls.push({
    id: "CTRL_01_LINKED_SPEC",
    code: "CTRL-01",
    title: "Linked Confluence Spec / SOP",
    passed: hasLinkedSpec,
    hardGate: policy.hardGates.includes("CTRL_01_LINKED_SPEC"),
    weight: policy.weights.CTRL_01_LINKED_SPEC,
    earned: hasLinkedSpec ? policy.weights.CTRL_01_LINKED_SPEC : 0,
    evidence: hasLinkedSpec
      ? `${linkedPages.length} Confluence specification(s) verified in Teamwork Graph${specNames.length ? `: ${specNames.join(", ")}` : ""}`
      : "No linked Confluence specification, SOP, or design review found in Teamwork Graph or remote links.",
    remediation: hasLinkedSpec ? null : "Link an approved Confluence specification or SOP page to this Jira issue."
  });

  // CTRL-02: Separation of Duties (Approver !== Author/Assignee)
  const sodPassed = independentApprovers.length > 0;
  controls.push({
    id: "CTRL_02_SEPARATION_OF_DUTIES",
    code: "CTRL-02",
    title: "Separation of Duties (Independent Approver)",
    passed: sodPassed,
    hardGate: policy.hardGates.includes("CTRL_02_SEPARATION_OF_DUTIES"),
    weight: policy.weights.CTRL_02_SEPARATION_OF_DUTIES,
    earned: sodPassed ? policy.weights.CTRL_02_SEPARATION_OF_DUTIES : 0,
    evidence: sodPassed
      ? `Independent sign-off verified from ${independentApprovers.map((a) => a.displayName).join(", ")} (distinct from author/assignee).`
      : selfApprovalOnly
        ? "Separation of Duties violation: only the ticket author or assignee approved this change."
        : "No independent human approval recorded in Jira comments, approver field, or linked Confluence spec.",
    remediation: sodPassed
      ? null
      : "Obtain an explicit approval comment ('Approved / Sign-off') from an independent reviewer who is neither the author nor assignee."
  });

  // CTRL-03: Zero Unresolved Blockers
  const noOpenBlockers = openBlockers.length === 0;
  controls.push({
    id: "CTRL_03_ZERO_OPEN_BLOCKERS",
    code: "CTRL-03",
    title: "Zero Unresolved Blocking Dependencies",
    passed: noOpenBlockers,
    hardGate: policy.hardGates.includes("CTRL_03_ZERO_OPEN_BLOCKERS"),
    weight: policy.weights.CTRL_03_ZERO_OPEN_BLOCKERS,
    earned: noOpenBlockers ? policy.weights.CTRL_03_ZERO_OPEN_BLOCKERS : 0,
    evidence: noOpenBlockers
      ? `0 unresolved blockers across ${linkedIssues.length} linked Jira issue(s).`
      : `${openBlockers.length} unresolved blocker(s): ${openBlockers.map((b) => `${b.key} (${b.status})`).join(", ")}.`,
    remediation: noOpenBlockers ? null : `Resolve blocking issue(s): ${openBlockers.map((b) => b.key).join(", ")}.`
  });

  // CTRL-04: Rollback & Contingency Plan
  const hasRollback = ROLLBACK_SIGNAL_RE.test(bodyText) || labels.some((l) => l.includes("rollback"));
  controls.push({
    id: "CTRL_04_ROLLBACK_PLAN",
    code: "CTRL-04",
    title: "Documented Rollback / Backout Plan",
    passed: hasRollback,
    hardGate: policy.hardGates.includes("CTRL_04_ROLLBACK_PLAN"),
    weight: policy.weights.CTRL_04_ROLLBACK_PLAN,
    earned: hasRollback ? policy.weights.CTRL_04_ROLLBACK_PLAN : 0,
    evidence: hasRollback
      ? "Rollback / backout contingency plan detected in change description, comments, or linked SOP."
      : "No rollback or backout procedure documented in ticket or linked Confluence SOP.",
    remediation: hasRollback ? null : "Document a step-by-step rollback / revert procedure in the issue description or linked Confluence SOP."
  });

  // CTRL-05: Verification & Validation Test Evidence
  const hasTestEvidence = TEST_SIGNAL_RE.test(bodyText) || labels.some((l) => l.includes("qa-passed") || l.includes("validated"));
  controls.push({
    id: "CTRL_05_TEST_EVIDENCE",
    code: "CTRL-05",
    title: "Verification / Validation Test Evidence",
    passed: hasTestEvidence,
    hardGate: policy.hardGates.includes("CTRL_05_TEST_EVIDENCE"),
    weight: policy.weights.CTRL_05_TEST_EVIDENCE,
    earned: hasTestEvidence ? policy.weights.CTRL_05_TEST_EVIDENCE : 0,
    evidence: hasTestEvidence
      ? "Automated CI / QA / UAT / IQ-OQ-PQ validation evidence recorded."
      : "No test pass, CI green, UAT, or validation protocol evidence detected.",
    remediation: hasTestEvidence ? null : "Attach QA/UAT sign-off, CI test pass reference, or validation protocol results."
  });

  // CTRL-06: Risk & Compliance Impact Classification
  const hasRiskClass =
    RISK_SIGNAL_RE.test(bodyText) ||
    Boolean(issue.priority) && labels.some((l) => /^(risk-|pci|soc2|hipaa|fda|iso27001|regulated|tier-[123])/.test(l));
  controls.push({
    id: "CTRL_06_RISK_CLASSIFICATION",
    code: "CTRL-06",
    title: "Risk & Regulatory Scope Classification",
    passed: hasRiskClass,
    hardGate: policy.hardGates.includes("CTRL_06_RISK_CLASSIFICATION"),
    weight: policy.weights.CTRL_06_RISK_CLASSIFICATION,
    earned: hasRiskClass ? policy.weights.CTRL_06_RISK_CLASSIFICATION : 0,
    evidence: hasRiskClass
      ? "Regulatory scope / risk impact classification documented."
      : "Missing explicit risk level or regulatory impact classification (e.g., PCI scope, PHI/HIPAA impact, risk tier).",
    remediation: hasRiskClass ? null : "Add risk classification or regulatory scope label (e.g., pci-scope, hipaa, risk-low/med/high)."
  });

  const rawScore = Math.round(controls.reduce((sum, c) => sum + c.earned, 0));
  // Attach exact regulatory clause citation to every control
  for (const c of controls) {
    c.clause = policy.clauses?.[c.id] || policy.id;
  }
  const failedHardGates = controls.filter((c) => c.hardGate && !c.passed);
  const failedControls = controls.filter((c) => !c.passed);

  let score = rawScore;
  const cappedByHardGate = failedHardGates.length > 0 && rawScore > 64;
  if (failedHardGates.length > 0) {
    // Hard gate cap prevents passing via cosmetic soft controls
    score = Math.min(score, 64);
  }

  let verdict = "APPROVED";
  if (failedHardGates.length > 0 || score < 60) {
    verdict = "BLOCKED";
  } else if (score < policy.minApprovalScore) {
    verdict = "CONDITIONAL";
  }

  return {
    issueKey: issue.key || "UNKNOWN",
    summary: issue.summary || "Untitled Change",
    status: issue.status || "Unknown",
    policyPack: policy.id,
    policyName: policy.name,
    industry: policy.industry,
    score,
    rawScore,
    cappedByHardGate,
    minApprovalScore: policy.minApprovalScore,
    verdict,
    canSealWithoutWaiver: verdict === "APPROVED",
    failedHardGates: failedHardGates.map((c) => ({ code: c.code, id: c.id, title: c.title, remediation: c.remediation })),
    controls,
    independentApprovers,
    selfApprovalOnly,
    openBlockers,
    graphSummary: {
      source: graph.source || "teamwork_graph_fused",
      twgNodesCount: graph.twgNodesCount ?? (linkedPages.length + linkedIssues.length + allApprovers.length + 1),
      confluencePagesCount: linkedPages.length,
      linkedIssuesCount: linkedIssues.length,
      distinctParticipantsCount: new Set([
        ...implementerIds,
        ...allApprovers.map((a) => a.accountId)
      ]).size
    },
    remediations: failedControls.map((c) => `${c.code} (${c.title}): ${c.remediation}`)
  };
}
