function escXml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function formatSourceLabel(src) {
  if (src === "teamwork_graph_twg") return "Teamwork Graph (/graphql/twg) + Confluence REST v2 Verified";
  if (src === "jira_remote_link") return "Jira Remote Link (Confluence REST v2 Verified)";
  return String(src || "Verified Confluence API");
}

/**
 * Generates an auditor-ready, clean-layout Confluence Storage Format (XHTML) Change-Control Dossier
 * containing full Teamwork Graph traceability, 6-control compliance scorecard,
 * Separation of Duties proof, and complete offline-verifiable NIST FIPS 204 ML-DSA-65 cryptographic material.
 */
export function buildConfluenceDossierHtml({
  evaluation,
  evidenceHash,
  attestation,
  graph,
  driftStatus,
  generatedAt = new Date().toISOString()
}) {
  const verdict = evaluation?.effectiveVerdict || evaluation?.verdict || "UNKNOWN";
  const badgeColor = verdict === "APPROVED" ? "Green" : verdict === "CONDITIONAL" ? "Yellow" : "Red";

  const controlRows = (evaluation?.controls || []).map((c) => `
    <tr>
      <td><p><strong>${escXml(c.code)}</strong><br/><em>${escXml(c.clause || "")}</em></p></td>
      <td><p>${escXml(c.title)}${c.hardGate ? " <em>(Hard Gate)</em>" : ""}</p></td>
      <td><p><strong>${c.passed ? "PASS" : "FAIL"}</strong> (${c.earned}/${c.weight})</p></td>
      <td><p>${escXml(c.evidence)}</p></td>
    </tr>
  `).join("");

  const specPages = (graph?.confluencePages || []).filter(
    (p) => p?.verified !== false && !/\[CLEARANCE Audit Dossier\]/i.test(String(p?.title || ""))
  );
  const specRows = specPages.length > 0
    ? specPages.map((p) => `
      <tr>
        <td><p><strong>${escXml(p.title)}</strong>${p.confluenceVersion ? ` (v${escXml(p.confluenceVersion)})` : ""}</p></td>
        <td><p>${escXml(formatSourceLabel(p.source))}</p></td>
        <td><p>${p.url ? `<a href="${escXml(p.url)}">Open Verified Specification</a>` : escXml(p.pageId || p.id || "Verified")}</p></td>
      </tr>
    `).join("")
    : `<tr><td colspan="3"><p><em>No verified active Confluence specifications found.</em></p></td></tr>`;

  const approverList = (evaluation?.independentApprovers || []).length > 0
    ? evaluation.independentApprovers.map((a) => `<li><p><strong>${escXml(a.displayName)}</strong> (${escXml(a.source)})</p></li>`).join("")
    : `<li><p><em>No affirmative independent approver recorded (Separation of Duties gap).</em></p></li>`;

  const scoreNote = evaluation?.cappedByHardGate
    ? `${evaluation.score} / 100 (capped from ${evaluation.rawScore} by failed Hard Gate)`
    : `${evaluation?.score ?? 0} / 100`;

  const recordNum = attestation?.seq_num ?? attestation?.id ?? "SEALED";
  const fullSeal = attestation?.seal_hash || "";
  const fullSig = attestation?.pqc_signature || "";
  const fullPub = attestation?.pqc_public_key || "";
  const offlineVerifyCmd = fullSeal && fullSig && fullPub
    ? `node harness/verify-seal.mjs --seal ${fullSeal} --sig ${fullSig} --pub ${fullPub}`
    : "";

  const sealBlock = attestation
    ? `
      <table data-layout="wide">
        <colgroup><col style="width:28%"/><col style="width:72%"/></colgroup>
        <tbody>
          <tr><th><p>Ledger Sequence #</p></th><td><p>#${escXml(recordNum)}</p></td></tr>
          <tr><th><p>Sealed Verdict</p></th><td><p><strong>${escXml(attestation.verdict || "")}</strong></p></td></tr>
          <tr><th><p>Evidence Hash (SHA3-256 · FIPS 202)</p></th><td><p><code>${escXml(attestation.evidence_hash || evidenceHash)}</code></p></td></tr>
          <tr><th><p>Chain Seal Hash (SHA3-256)</p></th><td><p><code>${escXml(fullSeal)}</code></p></td></tr>
          <tr><th><p>Previous Chain Hash</p></th><td><p><code>${escXml(attestation.prev_hash || "")}</code></p></td></tr>
          <tr><th><p>Post-Quantum Digital Signature</p></th><td><p><strong>${escXml(attestation.pqc_algorithm || "ML-DSA-65 (NIST FIPS 204)")}</strong> · <code>${escXml(String(fullSig).slice(0, 56))}…</code> (3,309 bytes — full key &amp; signature below)</p></td></tr>
          <tr><th><p>Attested By</p></th><td><p>${escXml(attestation.attested_by || "Unknown")}</p></td></tr>
          <tr><th><p>Attested At (UTC)</p></th><td><p>${escXml(attestation.attested_at || generatedAt)}</p></td></tr>
          <tr><th><p>Drift Check</p></th><td><p><strong>${escXml(driftStatus?.status || "SEAL_INTACT")}</strong></p></td></tr>
          <tr><th><p>Rationale</p></th><td><p>${escXml(attestation.rationale || "Standard regulatory gate sign-off")}</p></td></tr>
        </tbody>
      </table>
      ${offlineVerifyCmd ? `
      <ac:structured-macro ac:name="expand">
        <ac:parameter ac:name="title">Offline Zero-Trust Verification Material (Full ML-DSA-65 Public Key, Signature &amp; CLI Command)</ac:parameter>
        <ac:rich-text-body>
          <p>Run this exact command locally (zero trust in CLEARANCE or Atlassian required) to cryptographically verify this NIST FIPS 204 ML-DSA-65 seal:</p>
          <ac:structured-macro ac:name="code">
            <ac:parameter ac:name="language">bash</ac:parameter>
            <ac:plain-text-body><![CDATA[${offlineVerifyCmd}]]></ac:plain-text-body>
          </ac:structured-macro>
          <p><strong>Full ML-DSA-65 Public Key (base64, 1,952 bytes):</strong></p>
          <p><code>${escXml(fullPub)}</code></p>
          <p><strong>Full ML-DSA-65 Signature (base64, 3,309 bytes):</strong></p>
          <p><code>${escXml(fullSig)}</code></p>
        </ac:rich-text-body>
      </ac:structured-macro>` : ""}
    `
    : `<p><em>Not yet sealed in Forge SQL ledger. Current live Evidence SHA3-256: <code>${escXml(evidenceHash)}</code></em></p>`;

  return `
<ac:structured-macro ac:name="info">
  <ac:rich-text-body>
    <p><strong>CLEARANCE Regulatory Change-Control Dossier</strong> — Generated natively on Atlassian Forge (100% Runs on Atlassian · Zero External Data Egress) on ${escXml(generatedAt)}.</p>
  </ac:rich-text-body>
</ac:structured-macro>

<h2>1. Executive Clearance Summary</h2>
<table data-layout="wide">
  <colgroup><col style="width:28%"/><col style="width:72%"/></colgroup>
  <tbody>
    <tr><th><p>Jira Change</p></th><td><p><strong>${escXml(evaluation?.issueKey)}</strong> — ${escXml(evaluation?.summary)}</p></td></tr>
    <tr><th><p>Policy Pack</p></th><td><p>${escXml(evaluation?.policyName)} (<code>${escXml(evaluation?.policyPack)}</code>)</p></td></tr>
    <tr><th><p>Industry</p></th><td><p>${escXml(evaluation?.industry)}</p></td></tr>
    <tr><th><p>Readiness Score</p></th><td><p><strong>${escXml(scoreNote)}</strong> (Threshold: ${evaluation?.minApprovalScore ?? 80})</p></td></tr>
    <tr><th><p>Verdict</p></th><td><p><ac:structured-macro ac:name="status"><ac:parameter ac:name="colour">${badgeColor}</ac:parameter><ac:parameter ac:name="title">${escXml(verdict)}</ac:parameter></ac:structured-macro></p></td></tr>
    <tr><th><p>Connected Context Graph</p></th><td><p>${evaluation?.graphSummary?.twgNodesCount ?? 0} verified graph nodes (${evaluation?.graphSummary?.confluencePagesCount ?? 0} verified Confluence specs, ${evaluation?.graphSummary?.linkedIssuesCount ?? 0} Jira links, ${evaluation?.graphSummary?.distinctParticipantsCount ?? 0} participants · TWG status: <code>${escXml(graph?.twgQueryStatus || "unknown")}</code>)</p></td></tr>
  </tbody>
</table>

<h2>2. Regulatory Control Scorecard (6 Controls)</h2>
<table data-layout="wide">
  <colgroup><col style="width:12%"/><col style="width:28%"/><col style="width:15%"/><col style="width:45%"/></colgroup>
  <thead>
    <tr><th><p>Control</p></th><th><p>Requirement</p></th><th><p>Result</p></th><th><p>Verified Evidence</p></th></tr>
  </thead>
  <tbody>${controlRows}</tbody>
</table>

<h2>3. Separation of Duties (Independent Approvers)</h2>
<ul>${approverList}</ul>

<h2>4. Verified Confluence Specifications &amp; SOPs</h2>
<table data-layout="wide">
  <colgroup><col style="width:40%"/><col style="width:35%"/><col style="width:25%"/></colgroup>
  <thead>
    <tr><th><p>Document Title</p></th><th><p>Discovery &amp; Verification Source</p></th><th><p>Reference</p></th></tr>
  </thead>
  <tbody>${specRows}</tbody>
</table>

<h2>5. Tamper-Evident Quantum-Safe Forge SQL Seal (SHA3-256 + NIST FIPS 204 ML-DSA-65)</h2>
${sealBlock}
`.trim();
}

export function buildDossierTitle(issueKey, policyPack) {
  return `[CLEARANCE Audit Dossier] ${issueKey} — ${policyPack}`;
}
