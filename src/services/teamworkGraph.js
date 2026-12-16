let cachedForgeApiMod = null;

async function getForgeApiMod() {
  if (!cachedForgeApiMod) {
    cachedForgeApiMod = await import("@forge/api");
  }
  return cachedForgeApiMod;
}

async function resolveClientAndRoute(forgeApiOverride, { useApp = false } = {}) {
  if (forgeApiOverride) {
    const client = useApp && typeof forgeApiOverride.asApp === "function"
      ? forgeApiOverride.asApp()
      : (typeof forgeApiOverride.asUser === "function" ? forgeApiOverride.asUser() : forgeApiOverride);
    const rawRoute = (strings, ...vals) => strings.reduce((acc, s, i) => acc + s + (vals[i] !== undefined ? encodeURIComponent(String(vals[i])) : ""), "");
    return { client, route: rawRoute };
  }
  const mod = await getForgeApiMod();
  const apiRoot = typeof mod?.asUser === "function"
    ? mod
    : (typeof mod?.default?.asUser === "function" ? mod.default : mod?.default?.default);
  const routeFn = typeof mod?.route === "function" ? mod.route : mod?.default?.route;
  const client = useApp ? apiRoot.asApp() : apiRoot.asUser();
  return { client, route: routeFn };
}

const CONFLUENCE_URL_RE = /\/wiki\/(?:spaces\/[^/]+\/pages\/(\d+)|pages\/viewpage\.action\?pageId=(\d+))/i;
const CONFLUENCE_ARI_RE = /\/(?:page|content)\/(\d+)$/i;
const AUDIT_DOSSIER_TITLE_RE = /\[CLEARANCE Audit Dossier\]/i;

export function isGeneratedAuditDossier(title = "") {
  return AUDIT_DOSSIER_TITLE_RE.test(String(title || ""));
}

/**
 * Extracts numeric Confluence page ID from a URL, ARI, or numeric ID string.
 */
export function extractConfluencePageId(urlOrId = "") {
  const s = String(urlOrId || "").trim();
  if (/^\d+$/.test(s)) return s;
  const urlMatch = s.match(CONFLUENCE_URL_RE);
  if (urlMatch) return urlMatch[1] || urlMatch[2] || null;
  const ariMatch = s.match(CONFLUENCE_ARI_RE);
  if (ariMatch) return ariMatch[1] || null;
  return null;
}

function stripHtmlToPlainText(html = "") {
  return String(html || "")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Queries Atlassian Teamwork Graph (/graphql/twg) via Forge's official
 * `api.asUser().requestTeamworkGraph(...)` method using 2026 curated GraphQL queries
 * (`atlassianUserRecentlyViewed` + `atlassianTeams`).
 *
 * Strictly inspects GraphQL `errors` (never claims `twg_live` on an HTTP 200 GraphQL error)
 * and skips cleanly when running inside background app triggers (`useApp: true`).
 * Note: TWG supplies live organizational context (related SOPs & recent work items);
 * deterministic evidence hashing uses Jira-verified specs so `asUser` and `asApp` never diverge!
 */
export async function queryTeamworkGraphForIssue(
  { issueAri = null, userAccountId = null } = {},
  forgeApi = null,
  { useApp = false } = {}
) {
  if (useApp) {
    return {
      status: "skipped_app_trigger",
      confluencePages: [],
      relatedIssues: [],
      teams: [],
      rawNodesCount: 0,
      errorMessage: null
    };
  }

  const userAri = userAccountId
    ? (String(userAccountId).startsWith("ari:") ? String(userAccountId) : `ari:cloud:identity::user/${userAccountId}`)
    : null;

  // Official 2026 Atlassian Teamwork Graph rules:
  // 1. Operation name MUST match `[company]_[operation]` (company >= 3 chars, operation >= 4 chars)
  // 2. JiraWorkItem exposes `id`, `key`, `summary` (NOT `title`); ConfluencePage exposes `id`, `title`, `webUrl`
  const curatedRecentRichQuery = `
    query nglabs_recentWork($userId: ID!) {
      atlassianUserRecentlyViewed(userId: $userId, since: "P7D", first: 20) {
        edges {
          node {
            __typename
            ... on JiraWorkItem {
              id
              key
              summary
            }
            ... on ConfluencePage {
              id
              title
              webUrl
            }
          }
        }
      }
    }
  `;

  const curatedRecentSafeQuery = `
    query nglabs_recentSafe($userId: ID!) {
      atlassianUserRecentlyViewed(userId: $userId, since: "P7D", first: 20) {
        edges {
          node {
            __typename
            ... on JiraWorkItem {
              id
              summary
            }
            ... on ConfluencePage {
              id
              title
            }
          }
        }
      }
    }
  `;

  const curatedAssignedQuery = `
    query nglabs_assignedWork($userId: ID!) {
      atlassianUserAssignedJiraWorkItems(userId: $userId, first: 15) {
        edges {
          node {
            id
            summary
          }
        }
      }
    }
  `;

  const curatedMinimalQuery = `
    query nglabs_recentMinimal($userId: ID!) {
      atlassianUserRecentlyViewed(userId: $userId, since: "P7D", first: 20) {
        edges {
          node {
            __typename
          }
        }
      }
    }
  `;

  const execTwg = async (client, route, query, variables, operationName) => {
    if (typeof client.requestTeamworkGraph === "function") {
      return client.requestTeamworkGraph(query, variables, operationName);
    }
    if (typeof client.requestGraph === "function") {
      return client.requestGraph(query, variables);
    }
    if (typeof client.requestAtlassian === "function") {
      return client.requestAtlassian(route`/gateway/api/graphql/twg`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ query, operationName, ...(variables ? { variables } : {}) })
      });
    }
    return null;
  };

  try {
    const { client, route } = await resolveClientAndRoute(forgeApi, { useApp: false });

    const attempts = userAri
      ? [
          { name: "atlassianUserRecentlyViewed", opName: "nglabs_recentWork", query: curatedRecentRichQuery, vars: { userId: userAri } },
          { name: "atlassianUserRecentlyViewed_safe", opName: "nglabs_recentSafe", query: curatedRecentSafeQuery, vars: { userId: userAri } },
          { name: "atlassianUserAssignedJiraWorkItems", opName: "nglabs_assignedWork", query: curatedAssignedQuery, vars: { userId: userAri } },
          { name: "atlassianUserRecentlyViewed_min", opName: "nglabs_recentMinimal", query: curatedMinimalQuery, vars: { userId: userAri } }
        ]
      : [];

    let res = null;
    let body = null;
    let gqlErrors = [];
    let winningQueryType = null;
    const errorLog = [];

    for (const att of attempts) {
      const attemptRes = await execTwg(client, route, att.query, att.vars, att.opName);
      if (!attemptRes) continue;
      res = attemptRes;
      if (!attemptRes.ok) {
        errorLog.push(`${att.name}:HTTP_${attemptRes.status}`);
        continue;
      }
      const attemptBody = await attemptRes.json().catch(() => null);
      const attemptErrors = Array.isArray(attemptBody?.errors) ? attemptBody.errors : [];
      if (attemptErrors.length === 0 && attemptBody?.data) {
        body = attemptBody;
        gqlErrors = [];
        winningQueryType = att.name;
        break;
      }
      body = attemptBody;
      gqlErrors = attemptErrors;
      errorLog.push(`${att.name}:${String(attemptErrors[0]?.message || "GraphQL error").slice(0, 110)}`);
    }

    if (!res) {
      return { status: "unavailable", confluencePages: [], relatedIssues: [], teams: [], rawNodesCount: 0, errorMessage: null };
    }
    if (!res.ok && !body) {
      return {
        status: `twg_http_${res.status || "err"}`,
        confluencePages: [],
        relatedIssues: [],
        teams: [],
        rawNodesCount: 0,
        errorMessage: errorLog.join(" | ") || `HTTP ${res.status || "error"}`
      };
    }

    const recentEdges = body?.data?.atlassianUserRecentlyViewed?.edges || [];
    const assignedEdges = body?.data?.atlassianUserAssignedJiraWorkItems?.edges || [];

    const confluencePages = [];
    const relatedIssues = [];

    for (const edge of recentEdges) {
      const n = edge?.node;
      if (!n) continue;
      if (n.__typename === "ConfluencePage") {
        const numericId = extractConfluencePageId(n.webUrl || "") || extractConfluencePageId(n.id || "");
        confluencePages.push({
          id: numericId || String(n.id || ""),
          pageId: numericId,
          title: n.title || `Confluence Page ${numericId || ""}`.trim(),
          url: n.webUrl || "",
          source: "teamwork_graph_twg"
        });
      } else if (n.__typename === "JiraWorkItem" || !n.__typename) {
        relatedIssues.push({
          id: String(n.id || ""),
          key: String(n.key || n.id || ""),
          summary: n.summary || n.title || n.__typename || "JiraWorkItem",
          relation: "twg_recent_context",
          status: "Linked",
          source: "teamwork_graph_twg"
        });
      }
    }

    for (const edge of assignedEdges) {
      const n = edge?.node;
      if (!n) continue;
      relatedIssues.push({
        id: String(n.id || ""),
        key: String(n.key || n.id || ""),
        summary: n.summary || n.title || "Assigned JiraWorkItem",
        relation: "twg_assigned_context",
        status: "Linked",
        source: "teamwork_graph_twg"
      });
    }

    const rawNodesCount = confluencePages.length + relatedIssues.length;

    if (gqlErrors.length > 0) {
      const summaryErr = errorLog.join(" | ").slice(0, 260);
      console.warn("[CLEARANCE TWG] GraphQL error:", summaryErr);
      return {
        status: rawNodesCount > 0 ? "twg_partial_error" : "twg_graphql_error",
        confluencePages,
        relatedIssues,
        teams: [],
        rawNodesCount,
        errorMessage: summaryErr
      };
    }

    return {
      status: "twg_live",
      queryType: winningQueryType || "atlassianUserRecentlyViewed",
      confluencePages,
      relatedIssues,
      teams: [],
      rawNodesCount,
      errorMessage: null
    };
  } catch (err) {
    return {
      status: "twg_fallback",
      confluencePages: [],
      relatedIssues: [],
      teams: [],
      rawNodesCount: 0,
      errorMessage: String(err?.message || "").slice(0, 120)
    };
  }
}

/**
 * Verifies a candidate Confluence specification page via Confluence REST API v2.
 * Rejects 404/broken links, trashed/draft pages, and spoofed titles (reading real title + body excerpt).
 */
export async function verifyConfluenceSpecPage(candidate, client, route) {
  const pageId = candidate.pageId || extractConfluencePageId(candidate.url || "") || extractConfluencePageId(candidate.id || "");
  if (!pageId) {
    return {
      ...candidate,
      verified: false,
      verificationStatus: "UNVERIFIABLE_URL"
    };
  }

  if (typeof client.requestConfluence !== "function") {
    return {
      ...candidate,
      id: pageId,
      pageId,
      verified: false,
      verificationStatus: "CONFLUENCE_CLIENT_UNAVAILABLE"
    };
  }

  try {
    const res = await client.requestConfluence(
      route`/wiki/api/v2/pages/${pageId}?body-format=storage`,
      { headers: { Accept: "application/json" } }
    );
    if (!res || !res.ok) {
      return {
        ...candidate,
        id: pageId,
        pageId,
        verified: false,
        verificationStatus: res?.status === 404 ? "NOT_FOUND_404" : `CONFLUENCE_HTTP_${res?.status || "ERR"}`
      };
    }
    const pageData = await res.json();
    const status = String(pageData?.status || "").toLowerCase();
    const realTitle = String(pageData?.title || candidate.title || `Confluence Page ${pageId}`).trim();
    const baseUrl = pageData?._links?.base || "";
    const webUi = pageData?._links?.webui || "";
    const canonicalUrl = baseUrl && webUi ? `${baseUrl}${webUi}` : (candidate.url || webUi);

    if (status && status !== "current") {
      return {
        ...candidate,
        id: pageId,
        pageId,
        title: realTitle,
        url: canonicalUrl,
        verified: false,
        verificationStatus: `STATUS_${status.toUpperCase()}`
      };
    }

    const excerpt = stripHtmlToPlainText(pageData?.body?.storage?.value || "").slice(0, 2000);
    return {
      id: pageId,
      pageId,
      title: realTitle,
      url: canonicalUrl,
      source: candidate.source,
      verified: true,
      verificationStatus: "VERIFIED_CURRENT",
      confluenceVersion: Number(pageData?.version?.number || 1),
      excerpt
    };
  } catch {
    return {
      ...candidate,
      id: pageId,
      pageId,
      verified: false,
      verificationStatus: "CONFLUENCE_FETCH_ERROR"
    };
  }
}

/**
 * Checks whether the current Jira user holds ADMINISTER_PROJECTS permission on the target project.
 */
export async function checkProjectAdminPermission(projectKey, forgeApi = null) {
  const cleanProj = String(projectKey || "").trim().toUpperCase();
  if (!cleanProj) return { isAdmin: false, checked: false, reason: "MISSING_PROJECT_KEY" };
  try {
    const { client, route } = await resolveClientAndRoute(forgeApi, { useApp: false });
    const res = await client.requestJira(
      route`/rest/api/3/mypermissions?projectKey=${cleanProj}&permissions=ADMINISTER_PROJECTS`,
      { headers: { Accept: "application/json" } }
    );
    if (!res?.ok) {
      return { isAdmin: false, checked: false, reason: `HTTP_${res?.status || "ERR"}` };
    }
    const data = await res.json();
    const perm = data?.permissions?.ADMINISTER_PROJECTS;
    return {
      isAdmin: Boolean(perm?.havePermission),
      checked: true,
      reason: perm?.havePermission ? "ADMINISTER_PROJECTS_GRANTED" : "ADMINISTER_PROJECTS_DENIED"
    };
  } catch (err) {
    return { isAdmin: false, checked: false, reason: String(err?.message || "PERMISSION_CHECK_ERROR") };
  }
}

/**
 * Builds a complete, identity-consistent ChangeContext for any Jira issue by combining:
 * 1. Jira REST API v3 (issue fields including duedate, fixVersions, components, description, comments, issuelinks)
 * 2. Jira Remote Links (Confluence pages linked via web/app links)
 * 3. Atlassian Teamwork Graph (/gateway/api/graphql/twg) — verified honestly against GraphQL `errors`
 * 4. Live Confluence REST API v2 verification (`GET /wiki/api/v2/pages/{pageId}`) so 404/broken/draft links NEVER pass CTRL-01!
 */
export async function fetchChangeContext(issueKey, cloudId = null, forgeApi = null, { useApp = false } = {}) {
  const cleanKey = String(issueKey || "").trim().toUpperCase();
  if (!/^[A-Z][A-Z0-9_]+-\d+$/.test(cleanKey)) {
    throw new Error(`Invalid Jira issue key "${issueKey}". Expected format like FIN-42.`);
  }

  const { client: primaryClient, route } = await resolveClientAndRoute(forgeApi, { useApp: true });
  const fallbackClient = useApp ? primaryClient : (await resolveClientAndRoute(forgeApi, { useApp: false })).client;

  let issueRes = await primaryClient
    .requestJira(
      route`/rest/api/3/issue/${cleanKey}?fields=summary,description,status,priority,duedate,fixVersions,components,labels,reporter,assignee,creator,comment,issuelinks,project,updated`,
      { headers: { Accept: "application/json" } }
    )
    .catch(() => null);

  let activeClient = primaryClient;
  if ((!issueRes || !issueRes.ok) && !useApp && fallbackClient !== primaryClient) {
    activeClient = fallbackClient;
    issueRes = await fallbackClient.requestJira(
      route`/rest/api/3/issue/${cleanKey}?fields=summary,description,status,priority,duedate,fixVersions,components,labels,reporter,assignee,creator,comment,issuelinks,project,updated`,
      { headers: { Accept: "application/json" } }
    );
  }

  const remoteLinksRes = await activeClient
    .requestJira(route`/rest/api/3/issue/${cleanKey}/remotelink`, { headers: { Accept: "application/json" } })
    .catch(() => null);

  if (!issueRes || !issueRes.ok) {
    throw new Error(`Jira issue ${cleanKey} could not be fetched (HTTP ${issueRes?.status || "err"}).`);
  }

  const rawIssue = await issueRes.json();
  const fields = rawIssue.fields || {};
  const remoteLinks = remoteLinksRes && remoteLinksRes.ok ? await remoteLinksRes.json() : [];

  const issueAri = cloudId && rawIssue.id
    ? `ari:cloud:jira:${cloudId}:issue/${rawIssue.id}`
    : null;
  const authorAccountId = fields.creator?.accountId || fields.reporter?.accountId || fields.assignee?.accountId || null;

  const twg = await queryTeamworkGraphForIssue(
    { issueAri, userAccountId: authorAccountId },
    forgeApi,
    { useApp }
  );

  // Deduplicate Jira-linked Confluence specs by canonical numeric pageId.
  // Keeping CTRL-01 & evidenceHash strictly bound to explicit Jira Remote Links guarantees
  // 100% hash invariance between `asUser()` (UI Panel) and `asApp()` (Trigger / Workflow Validator),
  // while Teamwork Graph supplies live cross-product organizational context (recent specs & teams)!
  const candidatesMap = new Map();
  const auditDossiers = [];
  const registerCandidate = (cand) => {
    if (isGeneratedAuditDossier(cand.title)) {
      if (!auditDossiers.some((d) => (cand.pageId && d.pageId === cand.pageId) || d.url === cand.url)) {
        auditDossiers.push(cand);
      }
      return;
    }
    const dedupeKey = cand.pageId || cand.url || cand.id || cand.title;
    if (!candidatesMap.has(dedupeKey)) {
      candidatesMap.set(dedupeKey, cand);
    }
  };

  for (const rl of Array.isArray(remoteLinks) ? remoteLinks : []) {
    const url = rl?.object?.url || "";
    const title = rl?.object?.title || "";
    const appType = String(rl?.application?.type || "").toLowerCase();
    const pageId = extractConfluencePageId(url);
    if (pageId || appType.includes("confluence") || /confluence|\/wiki\//i.test(url)) {
      registerCandidate({
        id: pageId || url || title,
        pageId,
        title: title || `Confluence Page ${pageId || ""}`.trim(),
        url,
        source: "jira_remote_link"
      });
    }
  }

  // Live-verify up to 6 linked Confluence specifications via Confluence REST v2 using the same identity-consistent client!
  const candidateList = Array.from(candidatesMap.values()).slice(0, 6);
  const checkedPages = await Promise.all(
    candidateList.map((cand) => verifyConfluenceSpecPage(cand, activeClient, route))
  );

  const twgPageIds = new Set(twg.confluencePages.map((p) => p.pageId).filter(Boolean));
  const confluencePages = [];
  const unverifiedPages = [];
  for (const cp of checkedPages) {
    if (isGeneratedAuditDossier(cp.title)) {
      auditDossiers.push(cp);
    } else if (cp.verified) {
      // Tag if also observed in live Teamwork Graph activity
      if (cp.pageId && twgPageIds.has(cp.pageId)) {
        cp.source = "teamwork_graph_twg";
      }
      confluencePages.push(cp);
    } else {
      unverifiedPages.push(cp);
    }
  }

  // Suggested unlinked specs surfaced by live Teamwork Graph (helps teams close CTRL-01 gaps!)
  const linkedIds = new Set(confluencePages.map((p) => p.pageId).filter(Boolean));
  const twgSuggestedPages = twg.confluencePages.filter(
    (p) => !isGeneratedAuditDossier(p.title) && (!p.pageId || !linkedIds.has(p.pageId))
  );

  // Fuse linked Jira issues (preserving exact inward/outward blocker semantics)
  const linkedIssuesMap = new Map();
  for (const link of fields.issuelinks || []) {
    const inward = link.inwardIssue;
    const outward = link.outwardIssue;
    const target = inward || outward;
    if (!target?.key) continue;
    const relation = inward ? (link.type?.inward || "linked to") : (link.type?.outward || "linked to");
    linkedIssuesMap.set(`${target.key}:${relation}`, {
      key: target.key,
      summary: target.fields?.summary || "",
      status: target.fields?.status?.name || "Unknown",
      statusCategory: target.fields?.status?.statusCategory?.key || "",
      relation,
      source: "jira_issue_link"
    });
  }

  const comments = (fields.comment?.comments || []).map((c) => ({
    id: c.id,
    body: c.body,
    created: c.created,
    author: {
      accountId: c.author?.accountId || null,
      displayName: c.author?.displayName || "Unknown"
    }
  }));

  const linkedIssues = Array.from(linkedIssuesMap.values());
  const hasTwgContribution = twg.status === "twg_live";

  return {
    issue: {
      id: rawIssue.id,
      key: rawIssue.key || cleanKey,
      projectKey: fields.project?.key || cleanKey.split("-")[0],
      projectName: fields.project?.name || "",
      summary: fields.summary || "",
      description: fields.description || "",
      status: fields.status?.name || "Unknown",
      statusCategory: fields.status?.statusCategory?.key || "",
      priorityId: fields.priority?.id ? String(fields.priority.id) : "",
      priority: fields.priority?.name || "",
      duedate: fields.duedate || "",
      fixVersions: (fields.fixVersions || []).map((v) => v?.name || String(v)).filter(Boolean),
      components: (fields.components || []).map((c) => c?.name || String(c)).filter(Boolean),
      labels: fields.labels || [],
      updated: fields.updated || null,
      author: fields.creator
        ? { accountId: fields.creator.accountId, displayName: fields.creator.displayName }
        : (fields.reporter ? { accountId: fields.reporter.accountId, displayName: fields.reporter.displayName } : null),
      reporter: fields.reporter
        ? { accountId: fields.reporter.accountId, displayName: fields.reporter.displayName }
        : null,
      assignee: fields.assignee
        ? { accountId: fields.assignee.accountId, displayName: fields.assignee.displayName }
        : null,
      comments
    },
    graph: {
      source: hasTwgContribution ? "teamwork_graph_live_plus_jira" : "jira_confluence_verified",
      twgQueryStatus: twg.status,
      twgQueryType: twg.queryType || null,
      twgErrorMessage: twg.errorMessage || null,
      twgNodesCount: 1 + confluencePages.length + linkedIssues.length,
      twgSuggestedPages,
      twgTeams: twg.teams || [],
      confluencePages,
      unverifiedPages,
      auditDossiers,
      linkedIssues
    }
  };
}

/**
 * Resolves a human-readable attester label "Display Name [accountId]".
 */
export async function fetchCurrentUserLabel(accountId, forgeApi = null) {
  const id = String(accountId || "unknown-actor");
  try {
    const { client, route } = await resolveClientAndRoute(forgeApi);
    const res = await client.requestJira(route`/rest/api/3/myself`, {
      headers: { Accept: "application/json" }
    });
    if (!res?.ok) return id;
    const me = await res.json();
    const name = String(me?.displayName || "").trim();
    return name ? `${name} [${id}]`.slice(0, 128) : id;
  } catch {
    return id;
  }
}

/**
 * Clears stale `clearance-drift-detected` label and applies `clearance-sealed` upon fresh sealing.
 */
export async function markIssueSealedInJira(issueKey, forgeApi = null) {
  try {
    const { client, route } = await resolveClientAndRoute(forgeApi, { useApp: true });
    const res = await client.requestJira(route`/rest/api/3/issue/${issueKey}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        update: {
          labels: [{ remove: "clearance-drift-detected" }, { add: "clearance-sealed" }]
        }
      })
    });
    return { updated: Boolean(res?.ok) };
  } catch {
    return { updated: false };
  }
}

/**
 * Actively enforces Post-Seal Drift in Jira: adds `clearance-drift-detected` label
 * and posts a deduplicated forensic drift alert comment.
 */
export async function applyDriftActionToJira(
  { issueKey, sealedEvidenceHash, currentEvidenceHash, existingLabels = [], existingComments = [] },
  forgeApi = null
) {
  const { client, route } = await resolveClientAndRoute(forgeApi, { useApp: true });
  const actions = { labelAdded: false, commentPosted: false, labelPresent: false, commentPresent: false, complete: false };

  const hasLabel = existingLabels.some((l) => String(l).toLowerCase() === "clearance-drift-detected");
  actions.labelPresent = hasLabel;
  if (!hasLabel) {
    const res = await client
      .requestJira(route`/rest/api/3/issue/${issueKey}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          update: {
            labels: [{ add: "clearance-drift-detected" }, { remove: "clearance-sealed" }]
          }
        })
      })
      .catch(() => null);
    actions.labelAdded = Boolean(res?.ok);
  }

  const shortCur = String(currentEvidenceHash || "").slice(0, 14);
  const shortOld = String(sealedEvidenceHash || "").slice(0, 14);
  const alreadyCommented = existingComments.some((c) => JSON.stringify(c.body || "").includes(shortCur));
  actions.commentPresent = alreadyCommented;
  if (!alreadyCommented && shortCur) {
    const alertText = `[CLEARANCE DRIFT ALERT] Post-Seal Evidence Drift detected on ${issueKey}. Sealed SHA3-256 fingerprint (${shortOld}…) no longer matches live Jira/Confluence state (${shortCur}…). Release transition is blocked until controls are re-verified and a fresh NIST FIPS 204 ML-DSA-65 attestation is sealed.`;
    const res = await client
      .requestJira(route`/rest/api/3/issue/${issueKey}/comment`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          body: {
            type: "doc",
            version: 1,
            content: [{ type: "paragraph", content: [{ type: "text", text: alertText }] }]
          }
        })
      })
      .catch(() => null);
    actions.commentPosted = Boolean(res?.ok);
  }

  // Enforcement is complete only when BOTH the label and the alert comment exist (newly written or already present).
  actions.complete = (actions.labelAdded || actions.labelPresent) && (actions.commentPosted || actions.commentPresent || !shortCur);
  return actions;
}

/**
 * Fetches recent active issues in a Jira project along with pagination honesty (`hasMore`).
 */
export async function fetchProjectIssueKeys(projectKey, limit = 12, forgeApi = null) {
  const cleanProj = String(projectKey || "").trim().toUpperCase();
  if (!/^[A-Z][A-Z0-9_]+$/.test(cleanProj)) {
    throw new Error(`Invalid Jira project key "${projectKey}".`);
  }
  const { client, route } = await resolveClientAndRoute(forgeApi);
  const jql = `project = "${cleanProj}" ORDER BY updated DESC`;
  const maxRes = Math.min(25, Math.max(1, limit));
  const res = await client.requestJira(
    route`/rest/api/3/search/jql?jql=${jql}&maxResults=${maxRes}&fields=key,summary,status`,
    { headers: { Accept: "application/json" } }
  );
  if (!res.ok) {
    throw new Error(`Unable to search project ${cleanProj} (HTTP ${res.status}).`);
  }
  const data = await res.json();
  const keys = (data.issues || []).map((i) => i.key).filter(Boolean);
  const hasMore = Boolean(data.nextPageToken || (data.isLast === false) || (typeof data.total === "number" && data.total > keys.length));
  return { keys, hasMore, totalCount: typeof data.total === "number" ? data.total : null };
}

/**
 * Lists accessible Confluence spaces so the Command Center can choose the exact target space.
 */
export async function listConfluenceSpaces(forgeApi = null) {
  try {
    const { client, route } = await resolveClientAndRoute(forgeApi);
    const spacesRes = await client.requestConfluence(route`/wiki/api/v2/spaces?limit=50`, {
      headers: { Accept: "application/json" }
    });
    if (!spacesRes?.ok) return [];
    const spacesData = await spacesRes.json();
    return (spacesData?.results || [])
      .filter((s) => s?.key && s?.id)
      .map((s) => ({
        id: String(s.id),
        key: String(s.key),
        name: String(s.name || s.key),
        type: String(s.type || "global")
      }));
  } catch {
    return [];
  }
}

/**
 * Picks the best Confluence space for a Jira project's Audit Dossiers rather than blindly
 * taking spaces[0] (which could be Employee Onboarding or a personal space).
 */
export function selectBestConfluenceSpace(spaces = [], { preferredSpaceKey = null, projectKey = "", projectName = "" } = {}) {
  if (!Array.isArray(spaces) || spaces.length === 0) return null;

  if (preferredSpaceKey) {
    const exactPref = spaces.find((s) => String(s.key || "").toUpperCase() === String(preferredSpaceKey).toUpperCase());
    if (exactPref) return exactPref;
  }

  const cleanProjKey = String(projectKey || "").toUpperCase();
  const cleanProjName = String(projectName || "").toLowerCase();

  let best = spaces[0];
  let bestScore = -Infinity;

  for (const sp of spaces) {
    const k = String(sp.key || "").toUpperCase();
    const n = String(sp.name || "").toLowerCase();
    const type = String(sp.type || "").toLowerCase();
    let score = 0;

    if (cleanProjKey && k === cleanProjKey) score += 100;
    if (cleanProjName && cleanProjName.length >= 3 && (n.includes(cleanProjName) || cleanProjName.includes(n))) score += 60;
    if (/\b(compliance|audit|security|governance|fintech|pci|hipaa|release|engineering|software|desarrollo)\b/i.test(n)) score += 35;
    if (type === "personal" || k.startsWith("~")) score -= 60;
    if (k === "EO" || /\b(onboarding|hr|people|social|events|marketing)\b/i.test(n)) score -= 45;

    if (score > bestScore) {
      bestScore = score;
      best = sp;
    }
  }

  return best;
}

/**
 * Publishes or updates (idempotent upsert with version bump) an Audit Dossier page in Confluence
 * and ensures a Jira Remote Link points back to it.
 */
export async function publishConfluenceDossier(
  { issueKey, projectKey = "", projectName = "", title, htmlBody, spaceKey = null },
  forgeApi = null
) {
  const { client, route } = await resolveClientAndRoute(forgeApi);

  const spacesRes = await client.requestConfluence(route`/wiki/api/v2/spaces?limit=50`, {
    headers: { Accept: "application/json" }
  });
  if (!spacesRes.ok) {
    throw new Error(`Unable to list Confluence spaces (HTTP ${spacesRes.status}).`);
  }
  const spacesData = await spacesRes.json();
  const spaces = spacesData?.results || [];
  if (spaces.length === 0) {
    throw new Error("No accessible Confluence space found. Create a Confluence space first.");
  }

  const targetSpace = selectBestConfluenceSpace(spaces, {
    preferredSpaceKey: spaceKey,
    projectKey: projectKey || String(issueKey || "").split("-")[0],
    projectName
  });

  // Check if a dossier with this exact title already exists in the space (idempotent upsert)
  let existingPage = null;
  try {
    const searchRes = await client.requestConfluence(
      route`/wiki/api/v2/pages?space-id=${targetSpace.id}&title=${title}&limit=5`,
      { headers: { Accept: "application/json" } }
    );
    if (searchRes.ok) {
      const searchData = await searchRes.json();
      existingPage = (searchData?.results || []).find((p) => p?.title === title) || null;
    }
  } catch {
    existingPage = null;
  }

  let page;
  let updated = false;

  if (existingPage?.id) {
    const nextVersion = Number(existingPage.version?.number || 1) + 1;
    const updateRes = await client.requestConfluence(route`/wiki/api/v2/pages/${existingPage.id}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        id: String(existingPage.id),
        status: "current",
        title,
        body: {
          representation: "storage",
          value: htmlBody
        },
        version: {
          number: nextVersion,
          message: `CLEARANCE automated regulatory audit update (v${nextVersion})`
        }
      })
    });
    if (!updateRes.ok) {
      const errTxt = await updateRes.text().catch(() => "");
      throw new Error(`Failed to update Confluence Audit Dossier (HTTP ${updateRes.status}): ${errTxt.slice(0, 160)}`);
    }
    page = await updateRes.json();
    updated = true;
  } else {
    const createRes = await client.requestConfluence(route`/wiki/api/v2/pages`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        spaceId: targetSpace.id,
        status: "current",
        title,
        body: {
          representation: "storage",
          value: htmlBody
        }
      })
    });
    if (!createRes.ok) {
      const errTxt = await createRes.text().catch(() => "");
      throw new Error(`Failed to create Confluence Audit Dossier (HTTP ${createRes.status}): ${errTxt.slice(0, 160)}`);
    }
    page = await createRes.json();
  }

  const baseUrl = page?._links?.base || "";
  const webUi = page?._links?.webui || "";
  const pageUrl = baseUrl && webUi ? `${baseUrl}${webUi}` : webUi;

  if (pageUrl && !updated) {
    await client
      .requestJira(route`/rest/api/3/issue/${issueKey}/remotelink`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          object: {
            url: pageUrl,
            title
          }
        })
      })
      .catch(() => null);
  }

  return {
    pageId: String(page.id),
    spaceKey: targetSpace.key,
    spaceName: targetSpace.name,
    title: page.title || title,
    version: Number(page.version?.number || 1),
    updated,
    url: pageUrl
  };
}
