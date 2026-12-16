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

const APPROVAL_SIGNAL_RE = /\b(approv(?:ed|e|es|ing)|lgtm|sign[- ]?off|signed off|clearance granted|peer reviewed|qa passed|verified for release|aprobado|visto bueno)\b/i;
const REJECTION_SIGNAL_RE = /\b(reject(?:ed|s|ing)?|not approved|unapproved|disapproved|denied|deny|do not (?:ship|merge|release|approve)|changes requested|block(?:ed|ing)? release|rechazad[oa]|rechazo|no aprobado)\b/i;
// Withdrawal / revocation / explicit no-go: a reviewer who retracts or blocks REJECTS (revokes any earlier approval)
const REVOCATION_SIGNAL_RE = /\b(?:(?:i\s+)?withdraw(?:\s+my)?\s+approval|(?:my\s+)?approval\s+(?:is\s+)?(?:withdrawn|revoked|rescinded|retracted)|(?:i\s+)?(?:don['’]?t|do\s+not|can['’]?t|cannot|won['’]?t|will\s+not)\s+approve|(?:please\s+)?don['’]?t\s+(?:ship|merge|release|deploy|go\s+live)|do\s+not\s+(?:ship|merge|release|deploy|go\s+live)|no[- ]go|not\s+good\s+to\s+go|(?:i\s+)?blocking\s+this|(?:i\s+)?block\s+this|no\s+aprobo|no\s+apruebo)\b|(?<![\w+-])-1(?![\d.])/i;
const CONDITIONAL_OR_FAILURE_RE =/\b(not yet|not ready|hold(?:\s+off|\s+on|\s+the\s+release)?|needs? work|wait(?:\s+until|\s*,|\s+a|\s*$)|still broken|broken|blocked|blockers?|issues?\s+remain|problems?\s+remain|concerns?\s+remain|untested|tests?\s+(?:are\s+|is\s+)?(?:red|fail(?:ing|ed|s)?)|ci\s+(?:is\s+)?(?:red|fail(?:ing|ed|s)?)|pending|cannot|can['’]?t|if\b|unless\b|until\b|assuming\b|provided\b|after\s+fixing|after\s+resolving|before\s+(?:shipping|merging|releasing)|(?:rollback|backout|spec|sop|plan|tests?|qa|uat|evidence)\s+(?:is|are)?\s*(?:missing|absent|incomplete|unavailable|needed|required)|(?:haven['’]?t|have\s+not|didn['’]?t|did\s+not)\s+\w+|actually,?\s*wait|just\s+kidding|kidding|joking|\bjk\b|sarcasm|nevermind|never\s+mind|nope|nah|please\s+revert|\brevert\b\s*\.?$|sql\s+injection|vulnerability|todav[ií]a no|a[uú]n no|solo\s+si|hasta\s+que|(?:las\s+)?pruebas?\s+(?:fallan|fallando|fallaron|no\s+pasan|no\s+pasaron)|sin\s+probar|bloquead[oa]|(?:falta|faltan)\s+(?:el\s+|la\s+|los\s+)?(?:rollback|plan|pruebas?|spec|aprobaci[oó]n))\b/i;
const QUESTION_CLAUSE_RE = /\?\s*$|^(?:is|was|has|have|are|were|can|could|should|would|did|does|do|will|anybody|anyone|alguien)\b/i;
const BENIGN_CLEAR_PHRASE_RE = /\b(no\s+(?:open\s+|remaining\s+)?(?:blockers?|issues?|concerns?|objections?|problems?|regressions?|errors?|defects?|failures?|findings?)|zero\s+(?:open\s+)?(?:blockers?|issues?|errors?|regressions?|failures?|findings?)|without\s+(?:any\s+)?(?:issues?|errors?|blockers?|objections?)|tests?\s+(?:are\s+|is\s+)?not\s+fail(?:ing|ed)|not\s+broken|sin\s+(?:objeciones?|bloqueadores?|problemas?|errores?))\b/gi;
const CONTRAST_SPLIT_RE = /\b(?:but|however|although|except|pero|sin embargo|aunque)\b/i;
const ROLLBACK_SIGNAL_RE = /\b(rollback|roll[- ]?back|revert plan|revert\s+\w+|backout|back[- ]?out|fallback plan|feature flag off|reversi[oó]n|plan de contingencia|restore snapshot|reflash)\b/i;
const TEST_SIGNAL_RE = /\b(test(?:s|ed|ing)?\s+(?:pass(?:ed|ing)?|green|verified|complete[d]?)|qa (?:verified|passed)|uat (?:signed|passed|verified)|ci green|regression pass(?:ed)?|unit tests? pass(?:ed)?|integration tests? pass(?:ed)?|iq\/oq\/pq|validation (?:protocol|passed)|pruebas aprobadas)\b/i;
const RISK_SIGNAL_RE = /\b(risk(?: level| score| assessment| tier)?|impact analysis|blast radius|low risk|medium risk|high risk|critical risk|phi|pii|pci (?:scope|impact)|hipaa impact|an[aá]lisis de riesgo)\b/i;

// Negation & non-evidence markers that invalidate a matched clause
const CLAUSE_NEGATION_RE = /\b(not|no|never|without|missing|none|lack(?:s|ing)?|zero|fail(?:ed|s|ing)?|reject(?:ed|s|ing)?|denied|deny|declined|unapproved|disapproved|pending|tbd|todo|n\/a|didn['’]?t|don['’]?t|doesn['’]?t|isn['’]?t|aren['’]?t|wasn['’]?t|weren['’]?t|won['’]?t|cannot|can['’]?t|skip(?:ped)?|omitted|sin|ning[uú]n|rechazad[oa]|rechazo|fall[oó]|pendiente)\b/i;

// Explicit anti-evidence phrases that override earlier weak matches in the same field
const NEGATED_ROLLBACK_RE = /\b(no|without|missing|zero|skipped|tbd|none)\s+(?:\w+\s+){0,2}(rollback|roll[- ]?back|backout|revert|fallback|contingency)\b|\b(rollback|backout|revert)\s+(?:plan\s+)?(?:is\s+)?(not|missing|none|tbd|n\/a|unavailable|skipped)\b/i;
const NEGATED_TEST_RE = /\b(tests?|qa|uat|ci|validation|regression)\s+(?:did\s+not|didn['’]?t|have\s+not|haven['’]?t|not|never|failed|failing)\s*(?:pass|passed|run|complete|verified|green)?\b|\b(no|without|missing|zero|failed|skipped)\s+(?:\w+\s+){0,2}(test(?:s|ing)?|qa|uat|ci|validation)\b/i;
const NEGATED_RISK_RE = /\b(no|without|missing|skipped|pending|tbd)\s+(?:\w+\s+){0,2}(risk(?: assessment| analysis)?|impact analysis|blast radius)\b/i;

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

/**
 * Splits text into sentence/clause units for negation-aware evaluation.
 */
export function splitClauses(text) {
  return String(text || "")
    .split(/[\r\n.!?;]+|\b(?:but|however|although|except)\b/i)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

/**
 * Rejects keyword-stuffing spam ("rollback rollback rollback") by requiring >= 2 distinct words.
 */
function hasSubstantiveWords(clause, minUniqueWords = 2) {
  const words = String(clause || "")
    .toLowerCase()
    .match(/[a-z0-9áéíóúñ]{2,}/g) || [];
  return new Set(words).size >= minUniqueWords;
}

/**
 * Evaluates whether text contains a genuine affirmative signal that is NOT negated
 * in its clause and NOT contradicted by an explicit anti-evidence statement.
 */
// Benign phrases that CONTAIN negation-looking words but actually report success ("no test failures",
// "no failing tests", "earlier failed tests were fixed"). Removed before negation checks run.
const BENIGN_EVIDENCE_PHRASE_RE = /\b(?:(?:earlier|previously|initially|originally)\s+)?(?:failed|failing)\s+(?:tests?|checks?)\s+(?:were|was|have\s+been|has\s+been|had\s+been)\s+(?:now\s+)?fixed\b|\b(?:no|zero|0)\s+(?:(?:test|ci|qa|uat|regression)\s+)?failures?\b|\bno\s+failing\s+(?:tests?|checks?)\b|\bfixed\b/gi;

export function evaluateSignalEvidence(text, signalRe, negatedOverrideRe = null, { minUniqueWords = 2 } = {}) {
  const raw = String(text || "").replace(BENIGN_EVIDENCE_PHRASE_RE, " ");
  if (!raw.trim()) return { matched: false, negated: false, matchedClause: null };

  const clauses = splitClauses(raw);
  let sawNegated = false;

  for (const clause of clauses) {
    if (negatedOverrideRe && negatedOverrideRe.test(clause)) {
      sawNegated = true;
      continue;
    }
    if (!signalRe.test(clause)) continue;
    if (CLAUSE_NEGATION_RE.test(clause)) {
      sawNegated = true;
      continue;
    }
    if (!hasSubstantiveWords(clause, minUniqueWords)) {
      continue;
    }
    // If an explicit override negation exists anywhere in the same source, do not allow contradiction to silently pass
    if (negatedOverrideRe && negatedOverrideRe.test(raw)) {
      return { matched: false, negated: true, matchedClause: null };
    }
    return { matched: true, negated: false, matchedClause: clause.slice(0, 140) };
  }

  return { matched: false, negated: sawNegated, matchedClause: null };
}

const NEGATIVE_EMOJI_RE = /[👎❌🚫⛔❗]/u;

// Strict WHITELIST of benign phrases allowed alongside an approval token.
// Anything outside this whitelist (conditions, caveats, "once CI is green", "except CVE",
// "sandbox only", "waiting on legal", "Sike", etc.) FAILS CLOSED (never returns APPROVED)!
const ALLOWED_APPROVAL_FRAGMENTS = [
  // Longer / idiomatic phrases FIRST so shorter fragments (e.g. "to ship") cannot consume their words ("ready to ship")
  /\b(?:ready\s+(?:to|for)\s+(?:ship|release|deploy|merge|production|prod)|ship\s+it|good\s+to\s+go|looks\s+good(?:\s+to\s+me)?|looks\s+great|all\s+good|all\s+clear|great\s+job|nice\s+job|good\s+job|meets\s+(?:all\s+)?(?:the\s+)?(?:[\w-]+\s+)?requirements|tests?\s+pass(?:es|ed)?|rollback\s+(?:verified|checked|reviewed|confirmed|section|plan)|security\s+review\s+(?:complete[d]?|done)|review\s+complete[d]?|on\s+\d{4}-\d{2}-\d{2}|(?:in|on|for)\s+(?:staging|qa|uat|sandbox|test|testing)|(?:verified|tested)\s+in\s+(?:staging|qa|uat|prod|production|test|testing|sandbox))\b/gi,
  /\b(?:for|to)\s+(?:the\s+)?(?:(?:production|prod)\s+(?:release|deployment|deploy)|production|prod|release|deployment|deploy|merge|ship|shipping|go[- ]?live)(?:\s+v?\d+(?:\.\d+)*)?\b/gi,
  /\b(?:approv(?:ed|e|es|ing)|lgtm|sign[- ]?off|signed\s+off|clearance\s+granted|aprobado|visto\s+bueno)\b/gi,
  /\b(?:peer\s+reviewed|code\s+reviewed|security\s+reviewed|reviewed|checked|verified|tested)\b/gi,
  /\b(?:from\s+(?:qa|uat|security|compliance|ciso)|by\s+(?:the\s+)?(?:myself|security|qa|release\s+board|change\s+board|ciso|cab)|i|this\s+(?:change|release|pr|ticket)|change|release|compliance|sop(?![-\w]))\b/gi,
  /\+1\b/g,
  /\b(?:Regards|Thanks|Cheers|Gracias),?\s+[A-Z][a-z]{1,30}\b/g,
  /\b(?:production|prod)\s+(?:release|deployment|deploy)(?:\s+v?\d+(?:\.\d+)*)?\b/gi,
  /\bper\s+(?:sop|spec|rfc|adr|doc|ticket)[-\s]?[a-z0-9._-]+\b/gi,
  /\b(?:with\s+|without\s+)?(?:no|zero)\s+(?:open\s+|remaining\s+|known\s+)?(?:blockers?|issues?|concerns?|objections?|problems?|regressions?|errors?|defects?|failures?|findings?)\b/gi,
  /\bwithout\s+(?:any\s+)?(?:blockers?|issues?|concerns?|objections?|problems?|errors?)\b/gi,
  /\bafter\s+(?:uat|qa|ci|regression|tests?|testing|verification)\s+(?:passed|verified|signed|green|completed)\b/gi,
  /\b(?:all\s+)?(?:tests?|ci|qa|uat|regression|checks?)\s+(?:are\s+|is\s+)?(?:passing|passed|green|verified|signed|clean|ok|not\s+failing)\b/gi,
  /\b(?:not\s+broken|ready\s+(?:to|for)\s+(?:ship|release|deploy|merge|production|prod)|ship\s+it|good\s+to\s+go|looks\s+good(?:\s+to\s+me)?)\b/gi,
  /\b(?:by\s+(?:myself|security|qa|release\s+board|change\s+board|ciso))\b/gi,
  /\b(?:clean|merged|great\s+work(?:\s+team)?|nice\s+work(?:\s+team)?|thanks(?:\s+team)?|thank\s+you|cheers|gracias|regards|team|found)\b/gi,
  /\b(?:para\s+producci[oó]n|sin\s+(?:bloqueadores?|objeciones?|problemas?|errores?)|pruebas?\s+aprobadas?|listo\s+para\s+producci[oó]n)\b/gi,
  /\b(?:and|y|con|with|the|ok|yes|si|sí)\b/gi
];
// NOTE: the list above is applied in order; idiomatic multi-word fragments come first on purpose.

/**
 * STRICT WHITELIST review comment classifier ("APPROVED" | "REJECTED" | "NEUTRAL"):
 * 1. Explicit rejection or negative emoji -> REJECTED.
 * 2. Questions ("Is this approved?") -> NEUTRAL.
 * 3. Must contain an affirmative approval token AND zero negative/conditional qualifiers.
 * 4. After stripping strictly-whitelisted benign confirmation phrases, ZERO unapproved
 *    qualifiers or caveats may remain! Any unknown trailing clause ("once CI is green",
 *    "conditionally", "except the CVE", "waiting on legal", "sandbox only", "Sike", etc.)
 *    NEVER approves — failing closed instead of relying on an incomplete blacklist.
 */
export function classifyReviewComment(commentText) {
  const raw = String(commentText || "").trim();
  if (!raw) return "NEUTRAL";

  // 0. Negative emoji immediately disqualifies approval
  if (NEGATIVE_EMOJI_RE.test(raw)) return "REJECTED";

  // Normalize benign confirmation idioms before checking explicit rejection
  const normalized = raw.replace(BENIGN_CLEAR_PHRASE_RE, " clear ");

  // 1. Explicit rejection anywhere in the comment immediately yields REJECTED
  if (REJECTION_SIGNAL_RE.test(normalized)) return "REJECTED";

  // 1b. Revocation / withdrawal / no-go (even without an approval token) -> REJECTED
  if (REVOCATION_SIGNAL_RE.test(normalized)) return "REJECTED";

  // 2. Questions or conditional/failure markers can NEVER approve
  const rawClauses = raw
    .split(/[\r\n!;]+|(?<=[.?])\s+/i)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);

  let sawApprovalToken = false;
  for (const clause of rawClauses) {
    if (!APPROVAL_SIGNAL_RE.test(clause)) continue;
    if (QUESTION_CLAUSE_RE.test(clause)) continue;
    sawApprovalToken = true;
  }
  if (!sawApprovalToken) return "NEUTRAL";

  // Any explicit conditional/failure/negation marker -> REJECTED
  const contrastParts = normalized.split(CONTRAST_SPLIT_RE);
  const negatedAfterContrast = contrastParts.slice(1).some((part) => CLAUSE_NEGATION_RE.test(part));
  const anyNegatedClause = normalized
    .split(/[\r\n.!?;]+/)
    .some((c) => CLAUSE_NEGATION_RE.test(c));
  if (CONDITIONAL_OR_FAILURE_RE.test(normalized) || negatedAfterContrast || anyNegatedClause) {
    return "REJECTED";
  }

  // 3. WHITELIST CHECK: strip every strictly-allowed benign approval fragment from raw text.
  //    If ANY unrecognized word/condition remains (e.g. "once CI is green", "(conditionally)",
  //    "needs another review", "waiting on legal", "except the CVE", "sandbox only", "Sike"),
  //    fail closed as NEUTRAL (does NOT approve, and does NOT falsely veto another reviewer's valid approval!).
  let residual = raw;
  for (const pattern of ALLOWED_APPROVAL_FRAGMENTS) {
    residual = residual.replace(pattern, " ");
  }
  // Remove punctuation, markdown emphasis (* _ ~ `), standard positive emojis, and whitespace
  residual = residual
    .replace(/[✅👍🚀🎉.,:;!?&()[\]{}"'’\-–—/+*_~`]/gu, " ")
    .replace(/\s+/g, " ")
    .trim();

  if (residual.length > 0) {
    return "NEUTRAL";
  }

  return "APPROVED";
}

function isDoneStatus(statusName = "", statusCategory = "") {
  const cat = String(statusCategory || "").toLowerCase();
  if (cat === "done") return true;
  return /\b(done|closed|resolved|released|completed|verified)\b/i.test(String(statusName || ""));
}

/**
 * Validates that an admin exception rationale is genuine human justification,
 * rejecting empty strings, whitespace, or low-entropy junk like "aaaaaaaaaa".
 */
export function validateExceptionRationale(rationale) {
  const clean = String(rationale || "").trim();
  if (clean.length < 15) {
    return { ok: false, reason: "Exception rationale must be at least 15 characters." };
  }
  const words = clean.toLowerCase().match(/[a-z0-9áéíóúñ]{2,}/g) || [];
  const uniqueWords = new Set(words);
  if (uniqueWords.size < 3) {
    return { ok: false, reason: "Exception rationale must contain at least 3 distinct words (repeated characters or filler rejected)." };
  }
  const uniqueChars = new Set(clean.toLowerCase().replace(/\s+/g, "").split(""));
  if (uniqueChars.size < 6) {
    return { ok: false, reason: "Exception rationale has insufficient entropy (must describe a real business/incident justification)." };
  }
  return { ok: true, clean };
}

/**
 * Deterministic, negation-aware regulatory readiness evaluator.
 * Evaluates a normalized ChangeContext (built from Teamwork Graph + Jira + Confluence API v2 verification)
 * against a strict regulated industry policy pack.
 */
export function evaluateClearance(changeContext, policyPackId = DEFAULT_POLICY_PACK) {
  const policy = resolvePolicyPack(policyPackId);
  const issue = changeContext?.issue || {};
  const graph = changeContext?.graph || {};

  const rawLinkedPages = Array.isArray(graph.confluencePages) ? graph.confluencePages : [];
  const rawUnverifiedPages = Array.isArray(graph.unverifiedPages) ? graph.unverifiedPages : [];

  // Defense-in-depth: never let a generated CLEARANCE Audit Dossier self-validate CTRL-01,
  // and reject any Confluence link whose live API check returned verified === false (404/draft/broken).
  const nonDossierPages = rawLinkedPages.filter((p) => !/\[CLEARANCE Audit Dossier\]/i.test(String(p?.title || "")));
  const verifiedPages = nonDossierPages.filter((p) => p?.verified !== false);
  const brokenPages = [
    ...nonDossierPages.filter((p) => p?.verified === false),
    ...rawUnverifiedPages.filter((p) => !/\[CLEARANCE Audit Dossier\]/i.test(String(p?.title || "")))
  ];

  const linkedIssues = Array.isArray(graph.linkedIssues) ? graph.linkedIssues : [];
  const comments = Array.isArray(issue.comments) ? issue.comments : [];
  const labels = Array.isArray(issue.labels) ? issue.labels.map((l) => String(l).toLowerCase()) : [];

  // Evidence corpus combines Jira description + verified Confluence SOP excerpts + non-system comments
  const nonSystemComments = comments.filter((c) => !flattenText(c.body).includes("[CLEARANCE DRIFT ALERT]"));
  const bodyText = [
    issue.summary || "",
    flattenText(issue.description),
    ...nonSystemComments.map((c) => flattenText(c.body)),
    ...verifiedPages.map((p) => `${p.title || ""} ${p.excerpt || ""}`)
  ].join("\n");

  const authorId = issue.author?.accountId || issue.reporter?.accountId || null;
  const assigneeId = issue.assignee?.accountId || null;
  const implementerIds = new Set([authorId, assigneeId].filter(Boolean));

  // Track latest stance per reviewer so a subsequent rejection revokes an earlier approval!
  const reviewerStanceMap = new Map();

  // Structured Jira Approvals field (JSM / native approvers field when populated by Jira)
  for (const explicit of (issue.approvers || [])) {
    const id = explicit?.accountId || explicit?.id;
    const decision = String(explicit?.decision || "approved").toLowerCase();
    if (!id) continue;
    reviewerStanceMap.set(id, {
      accountId: id,
      displayName: explicit.displayName || id,
      stance: decision === "declined" || decision === "rejected" ? "REJECTED" : "APPROVED",
      source: "jira_approver_field"
    });
  }

  for (const c of nonSystemComments) {
    const cText = flattenText(c.body);
    const cId = c.author?.accountId || c.authorId;
    if (!cId) continue;
    const stance = classifyReviewComment(cText);
    if (stance === "APPROVED" || stance === "REJECTED") {
      reviewerStanceMap.set(cId, {
        accountId: cId,
        displayName: c.author?.displayName || cId,
        stance,
        source: "approval_comment"
      });
    }
  }

  const allReviewers = Array.from(reviewerStanceMap.values());
  const allApprovers = allReviewers.filter((r) => r.stance === "APPROVED");
  const independentApprovers = allApprovers.filter((a) => !implementerIds.has(a.accountId));
  const independentRejections = allReviewers.filter((r) => r.stance === "REJECTED" && !implementerIds.has(r.accountId));
  const selfApprovalOnly = allApprovers.length > 0 && independentApprovers.length === 0;

  // Open blocking issues
  const openBlockers = linkedIssues.filter((li) => {
    const rel = String(li.relation || "").toLowerCase();
    const isBlocker = rel.includes("is blocked by") || rel.includes("blocked_by") || rel.includes("blocker");
    return isBlocker && !isDoneStatus(li.status, li.statusCategory);
  });

  // Evaluate 6 controls
  const controls = [];

  // CTRL-01: Verified Linked Confluence Spec / SOP
  const hasLinkedSpec = verifiedPages.length > 0;
  const specNames = verifiedPages
    .map((p) => {
      const srcTag = p.source === "teamwork_graph_twg" ? "TWG" : "Confluence API";
      return `${String(p?.title || "").trim()} [${srcTag}]`;
    })
    .filter(Boolean)
    .slice(0, 3);
  const brokenSummary = brokenPages.length > 0
    ? ` Rejected ${brokenPages.length} broken/unverified link(s): ${brokenPages.map((b) => `${b.title || b.url || b.id} (${b.verificationStatus || "UNVERIFIED"})`).slice(0, 2).join(", ")}.`
    : "";

  controls.push({
    id: "CTRL_01_LINKED_SPEC",
    code: "CTRL-01",
    title: "Linked Confluence Spec / SOP",
    passed: hasLinkedSpec,
    hardGate: policy.hardGates.includes("CTRL_01_LINKED_SPEC"),
    weight: policy.weights.CTRL_01_LINKED_SPEC,
    earned: hasLinkedSpec ? policy.weights.CTRL_01_LINKED_SPEC : 0,
    evidence: hasLinkedSpec
      ? `${verifiedPages.length} active Confluence specification(s) verified: ${specNames.join(", ")}.${brokenSummary}`
      : brokenPages.length > 0
        ? `No active Confluence specification verified.${brokenSummary}`
        : "No linked Confluence specification, SOP, or design review found in Teamwork Graph or verified remote links.",
    remediation: hasLinkedSpec ? null : "Link an active, published Confluence specification or SOP page (HTTP 200, status=current) to this Jira issue."
  });

  // CTRL-02: Separation of Duties (Independent Approver, zero active independent rejections!)
  const sodPassed = independentApprovers.length > 0 && independentRejections.length === 0;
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
      : independentRejections.length > 0
        ? `Explicit independent rejection recorded by ${independentRejections.map((r) => r.displayName).join(", ")}.`
        : selfApprovalOnly
          ? "Separation of Duties violation: only the ticket author or assignee approved this change."
          : "No affirmative independent human approval recorded in Jira comments or approver field.",
    remediation: sodPassed
      ? null
      : independentRejections.length > 0
        ? "Resolve reviewer objections and obtain a fresh affirmative approval comment from an independent reviewer."
        : "Obtain an explicit affirmative approval comment ('Approved / Sign-off') from an independent reviewer who is neither the author nor assignee."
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

  // CTRL-04: Rollback & Contingency Plan (negation-aware)
  const rollbackEval = evaluateSignalEvidence(bodyText, ROLLBACK_SIGNAL_RE, NEGATED_ROLLBACK_RE, { minUniqueWords: 2 });
  const hasRollback = rollbackEval.matched || (!rollbackEval.negated && labels.some((l) => l.includes("rollback-ready")));
  controls.push({
    id: "CTRL_04_ROLLBACK_PLAN",
    code: "CTRL-04",
    title: "Documented Rollback / Backout Plan",
    passed: hasRollback,
    hardGate: policy.hardGates.includes("CTRL_04_ROLLBACK_PLAN"),
    weight: policy.weights.CTRL_04_ROLLBACK_PLAN,
    earned: hasRollback ? policy.weights.CTRL_04_ROLLBACK_PLAN : 0,
    evidence: hasRollback
      ? "Affirmative rollback / backout contingency plan verified in change description or linked Confluence SOP."
      : rollbackEval.negated
        ? "Rollback plan explicitly negated or marked missing/TBD in ticket text."
        : "No affirmative rollback or backout procedure documented in ticket or linked Confluence SOP.",
    remediation: hasRollback ? null : "Document a concrete step-by-step rollback / revert procedure in the issue description or linked Confluence SOP."
  });

  // CTRL-05: Verification & Validation Test Evidence (negation-aware)
  const testEval = evaluateSignalEvidence(bodyText, TEST_SIGNAL_RE, NEGATED_TEST_RE, { minUniqueWords: 2 });
  const hasTestEvidence = testEval.matched || (!testEval.negated && labels.some((l) => l === "qa-passed" || l === "validated"));
  controls.push({
    id: "CTRL_05_TEST_EVIDENCE",
    code: "CTRL-05",
    title: "Verification / Validation Test Evidence",
    passed: hasTestEvidence,
    hardGate: policy.hardGates.includes("CTRL_05_TEST_EVIDENCE"),
    weight: policy.weights.CTRL_05_TEST_EVIDENCE,
    earned: hasTestEvidence ? policy.weights.CTRL_05_TEST_EVIDENCE : 0,
    evidence: hasTestEvidence
      ? "Affirmative CI / QA / UAT / IQ-OQ-PQ validation evidence verified."
      : testEval.negated
        ? "Test / validation evidence explicitly negated or reported as failing in ticket text."
        : "No affirmative test pass, CI green, UAT, or validation protocol evidence detected.",
    remediation: hasTestEvidence ? null : "Attach passing QA/UAT sign-off, CI test pass reference, or validation protocol results."
  });

  // CTRL-06: Risk & Compliance Impact Classification (negation-aware)
  const riskEval = evaluateSignalEvidence(bodyText, RISK_SIGNAL_RE, NEGATED_RISK_RE, { minUniqueWords: 2 });
  const hasRiskLabel = Boolean(issue.priority) && labels.some((l) => /^(risk-|pci|soc2|hipaa|fda|iso27001|regulated|tier-[123])/.test(l));
  const hasRiskClass = riskEval.matched || (!riskEval.negated && hasRiskLabel);
  controls.push({
    id: "CTRL_06_RISK_CLASSIFICATION",
    code: "CTRL-06",
    title: "Risk & Regulatory Scope Classification",
    passed: hasRiskClass,
    hardGate: policy.hardGates.includes("CTRL_06_RISK_CLASSIFICATION"),
    weight: policy.weights.CTRL_06_RISK_CLASSIFICATION,
    earned: hasRiskClass ? policy.weights.CTRL_06_RISK_CLASSIFICATION : 0,
    evidence: hasRiskClass
      ? "Regulatory scope / risk impact classification verified."
      : riskEval.negated
        ? "Risk / regulatory assessment explicitly marked missing or skipped."
        : "Missing explicit risk level or regulatory impact classification (e.g., PCI scope, PHI/HIPAA impact, risk tier).",
    remediation: hasRiskClass ? null : "Add risk classification or regulatory scope label (e.g., pci-scope, hipaa, risk-low/med/high)."
  });

  const rawScore = Math.round(controls.reduce((sum, c) => sum + c.earned, 0));
  for (const c of controls) {
    c.clause = policy.clauses?.[c.id] || policy.id;
  }
  const failedHardGates = controls.filter((c) => c.hardGate && !c.passed);
  const failedControls = controls.filter((c) => !c.passed);

  let score = rawScore;
  const cappedByHardGate = failedHardGates.length > 0 && rawScore > 64;
  if (failedHardGates.length > 0) {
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
    independentRejections,
    selfApprovalOnly,
    openBlockers,
    graphSummary: {
      source: graph.source || "jira_confluence_verified",
      twgQueryStatus: graph.twgQueryStatus || "unknown",
      twgNodesCount: 1 + verifiedPages.length + linkedIssues.length,
      confluencePagesCount: verifiedPages.length,
      unverifiedPagesCount: brokenPages.length,
      linkedIssuesCount: linkedIssues.length,
      distinctParticipantsCount: new Set([
        ...implementerIds,
        ...allReviewers.map((r) => r.accountId)
      ]).size
    },
    remediations: failedControls.map((c) => `${c.code} (${c.title}): ${c.remediation}`)
  };
}
