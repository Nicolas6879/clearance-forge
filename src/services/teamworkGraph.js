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
const AUDIT_DOSSIER_TITLE_RE = /\[CLEARANCE Audit Dossier\]/i;

export function isGeneratedAuditDossier(title = "") {
  return AUDIT_DOSSIER_TITLE_RE.test(String(title || ""));
}

/**
 * Extracts Confluence page ID from a Jira Remote Link URL if present.
 */
export function extractConfluencePageId(url = "") {
  const m = String(url || "").match(CONFLUENCE_URL_RE);
  return m ? (m[1] || m[2] || null) : null;
}

/**
 * Queries Atlassian Teamwork Graph (/gateway/api/graphql/twg) via Forge's asUser() gateway
 * to traverse Jira Issue -> Linked Confluence Pages & Related Objects.
 * Gracefully degrades to Jira/Confluence REST fusion if TWG indexing is still warming up on a fresh site.
 */
export async function queryTeamworkGraphForIssue(issueAri, forgeApi = null) {
  if (!issueAri) {
    return { status: "skipped_no_ari", confluencePages: [], relatedIssues: [], rawNodesCount: 0 };
  }

  const cypherQuery = `
    query ClearanceTraceIssueContext($ari: ID!) {
      graphStore {
        issueHasConfluencePage(id: $ari, first: 20) {
          edges {
            node {
              ... on ConfluencePage {
                id
                title
                links {
                  webUi
                }
              }
            }
          }
        }
        issueIsRelatedToIssue(id: $ari, first: 20) {
          edges {
            node {
              ... on JiraIssue {
                id
                key
                summary
              }
            }
          }
        }
      }
    }
  `;

  try {
    const { client, route } = await resolveClientAndRoute(forgeApi);
    let res;
    if (typeof client.requestGraph === "function") {
      res = await client.requestGraph(cypherQuery, { ari: issueAri });
    } else if (typeof client.requestAtlassian === "function") {
      res = await client.requestAtlassian(route`/gateway/api/graphql/twg`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ query: cypherQuery, variables: { ari: issueAri } })
      });
    } else {
      return { status: "unavailable", confluencePages: [], relatedIssues: [], rawNodesCount: 0 };
    }

    if (!res || !res.ok) {
      return { status: `twg_http_${res?.status || "err"}`, confluencePages: [], relatedIssues: [], rawNodesCount: 0 };
    }

    const body = await res.json();
    const pageEdges = body?.data?.graphStore?.issueHasConfluencePage?.edges || [];
    const issueEdges = body?.data?.graphStore?.issueIsRelatedToIssue?.edges || [];

    const confluencePages = pageEdges
      .map((e) => e?.node)
      .filter((n) => n && n.title)
      .map((n) => ({
        id: String(n.id || ""),
        title: n.title,
        url: n.links?.webUi || "",
        source: "teamwork_graph_twg"
      }));

    const relatedIssues = issueEdges
      .map((e) => e?.node)
      .filter((n) => n && n.key)
      .map((n) => ({
        key: n.key,
        summary: n.summary || "",
        relation: "twg_related",
        status: "Linked",
        source: "teamwork_graph_twg"
      }));

    return {
      status: "twg_live",
      confluencePages,
      relatedIssues,
      rawNodesCount: confluencePages.length + relatedIssues.length
    };
  } catch {
    return { status: "twg_fallback", confluencePages: [], relatedIssues: [], rawNodesCount: 0 };
  }
}

/**
 * Builds a complete, fused ChangeContext for any Jira issue by combining:
 * 1. Jira REST API v3 (issue fields, description, comments, issuelinks, author/assignee)
 * 2. Jira Remote Links (Confluence pages linked via web/app links)
 * 3. Atlassian Teamwork Graph (/gateway/api/graphql/twg)
 */
export async function fetchChangeContext(issueKey, cloudId = null, forgeApi = null, { useApp = false } = {}) {
  const cleanKey = String(issueKey || "").trim().toUpperCase();
  if (!/^[A-Z][A-Z0-9_]+-\d+$/.test(cleanKey)) {
    throw new Error(`Invalid Jira issue key "${issueKey}". Expected format like FIN-42.`);
  }

  const { client, route } = await resolveClientAndRoute(forgeApi, { useApp });
  const [issueRes, remoteLinksRes] = await Promise.all([
    client.requestJira(
      route`/rest/api/3/issue/${cleanKey}?fields=summary,description,status,priority,labels,reporter,assignee,creator,comment,issuelinks,project,updated`,
      { headers: { Accept: "application/json" } }
    ),
    client
      .requestJira(route`/rest/api/3/issue/${cleanKey}/remotelink`, { headers: { Accept: "application/json" } })
      .catch(() => null)
  ]);

  if (!issueRes.ok) {
    throw new Error(`Jira issue ${cleanKey} could not be fetched (HTTP ${issueRes.status}).`);
  }

  const rawIssue = await issueRes.json();
  const fields = rawIssue.fields || {};
  const remoteLinks = remoteLinksRes && remoteLinksRes.ok ? await remoteLinksRes.json() : [];

  const issueAri = cloudId && rawIssue.id
    ? `ari:cloud:jira:${cloudId}:issue/${rawIssue.id}`
    : null;

  const twg = await queryTeamworkGraphForIssue(issueAri, forgeApi);

  // Fuse Confluence specs from Teamwork Graph + Jira Remote Links.
  // Strictly separate generated [CLEARANCE Audit Dossier] pages so a dossier can NEVER self-validate CTRL-01!
  const pagesMap = new Map();
  const auditDossiers = [];
  const ingestPage = (pageObj, fallbackKey) => {
    if (isGeneratedAuditDossier(pageObj.title)) {
      if (!auditDossiers.some((d) => d.url === pageObj.url || (pageObj.id && d.id === pageObj.id))) {
        auditDossiers.push(pageObj);
      }
      return;
    }
    const k = pageObj.id || fallbackKey || pageObj.title;
    if (!pagesMap.has(k)) {
      pagesMap.set(k, pageObj);
    }
  };

  for (const p of twg.confluencePages) {
    ingestPage(p, p.id || p.title);
  }
  for (const rl of Array.isArray(remoteLinks) ? remoteLinks : []) {
    const url = rl?.object?.url || "";
    const title = rl?.object?.title || "";
    const appType = String(rl?.application?.type || "").toLowerCase();
    const pageId = extractConfluencePageId(url);
    if (pageId || appType.includes("confluence") || /confluence|\/wiki\//i.test(url)) {
      ingestPage(
        {
          id: pageId || url || title,
          title: title || `Confluence Page ${pageId || ""}`.trim(),
          url,
          source: "jira_remote_link"
        },
        pageId || url || title
      );
    }
  }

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
  for (const ti of twg.relatedIssues) {
    if (!Array.from(linkedIssuesMap.values()).some((x) => x.key === ti.key)) {
      linkedIssuesMap.set(`${ti.key}:twg`, ti);
    }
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

  const confluencePages = Array.from(pagesMap.values());
  const linkedIssues = Array.from(linkedIssuesMap.values());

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
      priority: fields.priority?.name || "",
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
      source: twg.status === "twg_live" ? "teamwork_graph_live_plus_jira" : "teamwork_graph_fused_jira_confluence",
      twgQueryStatus: twg.status,
      twgNodesCount: 1 + confluencePages.length + linkedIssues.length + Math.min(5, comments.length),
      confluencePages,
      auditDossiers,
      linkedIssues
    }
  };
}

/**
 * Resolves a human-readable attester label "Display Name [accountId]" so dossiers and ledgers
 * show who signed, not just an opaque ID. Falls back to the raw accountId on any failure.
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
 * Actively enforces Post-Seal Drift in Jira: adds the `clearance-drift-detected` label
 * and posts a deduplicated forensic drift alert comment using app context (safe in background triggers).
 */
export async function applyDriftActionToJira(
  { issueKey, sealedEvidenceHash, currentEvidenceHash, existingLabels = [], existingComments = [] },
  forgeApi = null
) {
  const { client, route } = await resolveClientAndRoute(forgeApi, { useApp: true });
  const actions = { labelAdded: false, commentPosted: false };

  const hasLabel = existingLabels.some((l) => String(l).toLowerCase() === "clearance-drift-detected");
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
  if (!alreadyCommented && shortCur) {
    const alertText = `[CLEARANCE DRIFT ALERT] Post-Seal Evidence Drift detected on ${issueKey}. Sealed SHA3-256 fingerprint (${shortOld}…) no longer matches live Jira/Teamwork Graph state (${shortCur}…). Release transition is blocked until controls are re-verified and a fresh NIST FIPS 204 ML-DSA-65 attestation is sealed.`;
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

  return actions;
}

/**
 * Fetches recent active issues in a Jira project for the Clearance Command Center dashboard.
 */
export async function fetchProjectIssueKeys(projectKey, limit = 15, forgeApi = null) {
  const cleanProj = String(projectKey || "").trim().toUpperCase();
  if (!/^[A-Z][A-Z0-9_]+$/.test(cleanProj)) {
    throw new Error(`Invalid Jira project key "${projectKey}".`);
  }
  const { client, route } = await resolveClientAndRoute(forgeApi);
  const jql = `project = "${cleanProj}" ORDER BY updated DESC`;
  const res = await client.requestJira(
    route`/rest/api/3/search/jql?jql=${jql}&maxResults=${Math.min(25, Math.max(1, limit))}&fields=key,summary,status`,
    { headers: { Accept: "application/json" } }
  );
  if (!res.ok) {
    throw new Error(`Unable to search project ${cleanProj} (HTTP ${res.status}).`);
  }
  const data = await res.json();
  return (data.issues || []).map((i) => i.key).filter(Boolean);
}

/**
 * Publishes or updates (idempotent upsert with version bump) an Audit Dossier page in Confluence
 * and ensures a Jira Remote Link points back to it.
 */
export async function publishConfluenceDossier({ issueKey, title, htmlBody, spaceKey = null }, forgeApi = null) {
  const { client, route } = await resolveClientAndRoute(forgeApi);

  // 1. Resolve target Confluence space ID
  const spacesRes = await client.requestConfluence(route`/wiki/api/v2/spaces?limit=25`, {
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
  const targetSpace = spaceKey
    ? (spaces.find((s) => String(s.key || "").toUpperCase() === String(spaceKey).toUpperCase()) || spaces[0])
    : spaces[0];

  // 2. Check if a dossier with this exact title already exists in the space (idempotent upsert!)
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

  // 3. Link the published Confluence dossier back to the Jira issue (closing the Teamwork Graph loop!)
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
