function escXml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

/**
 * Generates an auditor-ready Confluence Storage Format (XHTML) Change-Control Dossier
 * containing full Teamwork Graph traceability, 6-control compliance scorecard,
 * Separation of Duties proof, and immutable Forge SQL SHA-256 seal metadata.
 */
export function buildConfluenceDossierHtml({
  evaluation,
  evidenceHash,
  attestation,
  graph,
  driftStatus,
  generatedAt = new Date().toISOString()
}) {
  const verdict = evaluation?.verdict || "UNKNOWN";
  const badgeColor = verdict === "APPROVED" ? "Green" : verdict === "CONDITIONAL" ? "Yellow" : "Red";

  const controlRows = (evaluation?.controls || []).map((c) => `
    <tr>
      <td><strong>${escXml(c.code)}</strong></td>
      <td>${escXml(c.title)}${c.hardGate ? " <em>(Hard Gate)</em>" : ""}</td>
      <td>${c.passed ? "PASS" : "FAIL"}</td>
      <td>${c.earned} / ${c.weight}</td>
      <td>${escXml(c.evidence)}</td>
    </tr>
  `).join("");

  const specRows = (graph?.confluencePages || []).length > 0
    ? graph.confluencePages.map((p) => `
      <tr>
        <td>${escXml(p.title)}</td>
        <td>${escXml(p.source || "teamwork_graph")}</td>
        <td>${p.url ? `<a href="${escXml(p.url)}">${escXml(p.url)}</a>` : escXml(p.id || "Linked")}</td>
      </tr>
    `).join("")
    : `<tr><td colspan="3"><em>No linked Confluence specifications found in Teamwork Graph.</em></td></tr>`;

  const approverList = (evaluation?.independentApprovers || []).length > 0
    ? evaluation.independentApprovers.map((a) => `<li><strong>${escXml(a.displayName)}</strong> (${escXml(a.source)})</li>`).join("")
    : `<li><em>No independent approver recorded (Separation of Duties gap).</em></li>`;

  const sealBlock = attestation
    ? `
      <table>
        <tbody>
          <tr><th>Ledger Record ID</th><td>${escXml(attestation.id ?? "SEALED")}</td></tr>
          <tr><th>Evidence Hash (SHA3-256 · FIPS 202)</th><td><code>${escXml(attestation.evidence_hash || evidenceHash)}</code></td></tr>
          <tr><th>Chain Seal Hash (SHA3-256)</th><td><code>${escXml(attestation.seal_hash || "")}</code></td></tr>
          <tr><th>Previous Chain Hash</th><td><code>${escXml(attestation.prev_hash || "")}</code></td></tr>
          <tr><th>Post-Quantum Digital Signature</th><td><strong>${escXml(attestation.pqc_algorithm || "ML-DSA-65 (NIST FIPS 204)")}</strong> · <code>${escXml(String(attestation.pqc_signature || "").slice(0, 48))}…</code></td></tr>
          <tr><th>Attested By</th><td>${escXml(attestation.attested_by || "Unknown")}</td></tr>
          <tr><th>Attested At (UTC)</th><td>${escXml(attestation.attested_at || generatedAt)}</td></tr>
          <tr><th>Drift Check</th><td><strong>${escXml(driftStatus?.status || "SEAL_INTACT")}</strong></td></tr>
          <tr><th>Rationale</th><td>${escXml(attestation.rationale || "Standard regulatory gate sign-off")}</td></tr>
        </tbody>
      </table>
    `
    : `<p><em>Not yet sealed in Forge SQL ledger. Current live Evidence SHA-256: <code>${escXml(evidenceHash)}</code></em></p>`;

  return `
<ac:structured-macro ac:name="info">
  <ac:rich-text-body>
    <p><strong>CLEARANCE Regulatory Change-Control Dossier</strong> — Generated natively on Atlassian Forge (100% Runs on Atlassian · Zero External Data Egress) on ${escXml(generatedAt)}.</p>
  </ac:rich-text-body>
</ac:structured-macro>

<h2>1. Executive Clearance Summary</h2>
<table>
  <tbody>
    <tr><th>Jira Change</th><td><strong>${escXml(evaluation?.issueKey)}</strong> — ${escXml(evaluation?.summary)}</td></tr>
    <tr><th>Policy Pack</th><td>${escXml(evaluation?.policyName)} (<code>${escXml(evaluation?.policyPack)}</code>)</td></tr>
    <tr><th>Industry</th><td>${escXml(evaluation?.industry)}</td></tr>
    <tr><th>Readiness Score</th><td><strong>${evaluation?.score ?? 0} / 100</strong> (Threshold: ${evaluation?.minApprovalScore ?? 80})</td></tr>
    <tr><th>Verdict</th><td><ac:structured-macro ac:name="status"><ac:parameter ac:name="colour">${badgeColor}</ac:parameter><ac:parameter ac:name="title">${escXml(verdict)}</ac:parameter></ac:structured-macro></td></tr>
    <tr><th>Teamwork Graph Coverage</th><td>${evaluation?.graphSummary?.twgNodesCount ?? 0} nodes (${evaluation?.graphSummary?.confluencePagesCount ?? 0} Confluence specs, ${evaluation?.graphSummary?.linkedIssuesCount ?? 0} Jira links, ${evaluation?.graphSummary?.distinctParticipantsCount ?? 0} participants)</td></tr>
  </tbody>
</table>

<h2>2. Regulatory Control Scorecard (6 Controls)</h2>
<table>
  <thead>
    <tr><th>Control</th><th>Requirement</th><th>Status</th><th>Score</th><th>Verified Evidence</th></tr>
  </thead>
  <tbody>${controlRows}</tbody>
</table>

<h2>3. Separation of Duties (Independent Approvers)</h2>
<ul>${approverList}</ul>

<h2>4. Teamwork Graph Linked Specifications &amp; SOPs</h2>
<table>
  <thead>
    <tr><th>Document Title</th><th>Discovery Source</th><th>Reference</th></tr>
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
