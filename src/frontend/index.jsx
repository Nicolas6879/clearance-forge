import React, { useCallback, useEffect, useRef, useState } from "react";
import ForgeReconciler, {
  Box,
  Button,
  ButtonGroup,
  DynamicTable,
  Heading,
  Inline,
  Link,
  Lozenge,
  SectionMessage,
  Select,
  Spinner,
  Stack,
  Strong,
  Text,
  Textfield
} from "@forge/react";
import { invoke, view } from "@forge/bridge";

const POLICY_OPTIONS = [
  { label: "Fintech · PCI-DSS v4.0 & SOC2 Type II", value: "FINTECH_PCI_SOC2" },
  { label: "HealthTech · HIPAA & FDA 21 CFR Part 11", value: "HEALTHTECH_HIPAA_FDA" },
  { label: "Regulated Ops · ISO/IEC 27001:2022 A.8.32", value: "ISO27001_CHANGE_CONTROL" }
];

function verdictAppearance(verdict) {
  if (verdict === "APPROVED" || verdict === "SEAL_INTACT") return "success";
  if (verdict === "CONDITIONAL" || verdict === "NON_COMPLIANT_EXCEPTION") return "moved";
  return "removed";
}

function ScoreLozenge({ score, minScore = 80, verdict = "" }) {
  if (verdict === "DRIFT_DETECTED_POST_SEAL") {
    return (
      <Lozenge appearance="removed" isBold>
        RE-SEAL REQUIRED
      </Lozenge>
    );
  }
  return (
    <Lozenge appearance={Number(score) >= Number(minScore) ? "success" : "removed"} isBold>
      {`${score}/100`}
    </Lozenge>
  );
}

/**
 * Isolated action bar component so typing in the Forge UI Kit Textfield never re-renders
 * the parent DynamicTable (eliminating dropped keystrokes) and renders feedback inline.
 */
function SealActionBar({ issueKey, policyPack, verdict, onSealed, onPublished }) {
  const rationaleRef = useRef("");
  const [inputKey, setInputKey] = useState(0);
  const [busyAction, setBusyAction] = useState(null);
  const [actionBanner, setActionBanner] = useState(null);

  const handleSeal = async () => {
    setBusyAction("seal");
    setActionBanner(null);
    try {
      const res = await invoke("sealAttestation", {
        issueKey,
        policyPack,
        rationale: rationaleRef.current
      });
      if (res?.ok) {
        const isException = res.attestation.verdict === "NON_COMPLIANT_EXCEPTION";
        const seqLabel = res.attestation.seq_num ? `#${res.attestation.seq_num} ` : "";
        const dedupNote = res.deduplicated ? " (idempotent — already sealed for this exact state)" : "";
        setActionBanner({
          type: isException ? "warning" : "success",
          title: isException
            ? `NON-COMPLIANT EXCEPTION ${seqLabel}Sealed in Forge SQL — hard gates did NOT pass`
            : `Quantum-Safe Seal ${seqLabel}Recorded in Forge SQL (${res.attestation.verdict})`,
          body: `SHA3-256 seal ${res.attestation.seal_hash.slice(0, 16)}… signed with NIST FIPS 204 ML-DSA-65 (${res.chainIntegrity.pqcVerifiedCount}/${res.chainIntegrity.checkedCount} PQC-verified records)${dedupNote}.`
        });
        rationaleRef.current = "";
        setInputKey((k) => k + 1);
        await onSealed();
      } else {
        setActionBanner({
          type: res?.forbidden ? "error" : "warning",
          title: res?.forbidden ? "Project Administrator Required" : "Release Gate Blocked Sealing",
          body: res?.error || "Hard gate failed. Close required controls or supply a substantive Project Admin exception rationale (>= 15 chars, >= 3 distinct words)."
        });
      }
    } catch (err) {
      setActionBanner({
        type: "error",
        title: "Sealing Failed",
        body: err?.message || "Forge SQL invocation error."
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handlePublishDossier = async () => {
    setBusyAction("dossier");
    setActionBanner(null);
    try {
      const res = await invoke("publishDossier", { issueKey, policyPack });
      if (res?.ok) {
        const verb = res.dossier.updated ? `Updated to v${res.dossier.version}` : "Published";
        setActionBanner({
          type: "success",
          title: `Confluence Audit Dossier ${verb}`,
          body: `${verb} "${res.dossier.title}" in Confluence space ${res.dossier.spaceKey} (${res.dossier.spaceName || res.dossier.spaceKey}) and linked to ${issueKey}.`,
          url: res.dossier.url
        });
        await onPublished();
      } else {
        setActionBanner({
          type: "error",
          title: "Dossier Publish Failed",
          body: res?.error || "Could not create Confluence page."
        });
      }
    } catch (err) {
      setActionBanner({
        type: "error",
        title: "Dossier Invocation Error",
        body: err?.message || "Confluence API error."
      });
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <Stack space="space.150">
      <Text>
        <Strong>
          {verdict === "BLOCKED"
            ? "Project Admin Exception Rationale (ADMINISTER_PROJECTS required; >= 15 chars, >= 3 distinct words)"
            : "Attestation Note (optional — stored inside immutable ML-DSA-65 seal)"}
        </Strong>
      </Text>
      <Textfield
        key={inputKey}
        name="rationale"
        defaultValue=""
        placeholder="e.g. Emergency CISO incident override INC-2026-014 approved by change board..."
        onChange={(e) => {
          rationaleRef.current = e?.target?.value ?? "";
        }}
      />
      <ButtonGroup>
        <Button
          appearance="primary"
          isDisabled={busyAction !== null}
          isLoading={busyAction === "seal"}
          onClick={handleSeal}
        >
          Seal (ML-DSA-65)
        </Button>
        <Button
          appearance="default"
          isDisabled={busyAction !== null}
          isLoading={busyAction === "dossier"}
          onClick={handlePublishDossier}
        >
          Publish Dossier
        </Button>
      </ButtonGroup>

      {actionBanner && (
        <SectionMessage title={actionBanner.title} appearance={actionBanner.type}>
          <Text>{actionBanner.body}</Text>
          {actionBanner.url && <Link href={actionBanner.url} openNewTab>Open Confluence Audit Dossier →</Link>}
        </SectionMessage>
      )}
    </Stack>
  );
}

function IssueClearancePanel({ issueKey }) {
  const [policyPack, setPolicyPack] = useState("FINTECH_PCI_SOC2");
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState(null);

  const loadAudit = useCallback(async (packOverride = null) => {
    setLoading(true);
    setLoadError(null);
    try {
      const res = await invoke("getIssueClearance", {
        issueKey,
        policyPack: packOverride || undefined
      });
      if (res?.ok) {
        setData(res);
        setPolicyPack(res.evaluation.policyPack);
      } else {
        setLoadError(res?.error || "Unable to evaluate issue.");
      }
    } catch (err) {
      setLoadError(err?.message || "Unexpected Forge error. Click Re-Scan Graph to retry.");
    } finally {
      setLoading(false);
    }
  }, [issueKey]);

  useEffect(() => {
    loadAudit();
  }, [issueKey]);

  const handlePolicyChange = (opt) => {
    const next = opt?.value || "FINTECH_PCI_SOC2";
    setPolicyPack(next);
    loadAudit(next);
  };

  if (loading && !data) {
    return (
      <Box padding="space.200">
        <Inline space="space.100" alignBlock="center">
          <Spinner size="small" />
          <Text>Evaluating verified Confluence specs, Teamwork Graph &amp; Forge SQL ledger for {issueKey}…</Text>
        </Inline>
      </Box>
    );
  }

  const ev = data?.evaluation;
  const drift = data?.drift;

  const head = {
    cells: [
      { key: "code", content: "Control" },
      { key: "title", content: "Requirement" },
      { key: "status", content: "Result" },
      { key: "evidence", content: "Verified Evidence" }
    ]
  };

  const rows = (ev?.controls || []).map((c) => ({
    key: c.id,
    cells: [
      { key: "code", content: <Strong>{c.code}</Strong> },
      { key: "title", content: <Text>{`${c.title}${c.hardGate ? " (Hard Gate)" : ""}${c.clause ? ` · ${c.clause}` : ""}`}</Text> },
      {
        key: "status",
        content: <Lozenge appearance={c.passed ? "success" : "removed"}>{c.passed ? `PASS (${c.earned}/${c.weight})` : "FAIL"}</Lozenge>
      },
      { key: "evidence", content: <Text>{c.evidence}</Text> }
    ]
  }));

  const graphStatusText = ev?.graphSummary?.twgQueryStatus === "twg_live"
    ? "Teamwork Graph live + Confluence REST v2 verified"
    : `Jira + Confluence REST v2 verified (TWG: ${ev?.graphSummary?.twgQueryStatus || "fallback"})`;

  return (
    <Box padding="space.150">
      <Stack space="space.200">
        <Inline spread="space-between" alignBlock="center">
          <Stack space="space.050">
            <Heading as="h3">CLEARANCE · Regulatory Change-Control Gate</Heading>
            <Text>100% Runs on Atlassian · Verified Context Graph + Quantum-Safe Forge SQL (SHA3-256 + ML-DSA-65)</Text>
          </Stack>
          {ev && (
            <Inline space="space.100" alignBlock="center">
              <Lozenge appearance={verdictAppearance(ev.effectiveVerdict)} isBold>
                {ev.effectiveVerdict.replace(/_/g, " ")}
              </Lozenge>
              <ScoreLozenge score={ev.score} minScore={ev.minApprovalScore} verdict={ev.effectiveVerdict} />
            </Inline>
          )}
        </Inline>

        {ev?.cappedByHardGate && (
          <SectionMessage title={`Score Capped at ${ev.score}/100 by Hard Gate`} appearance="information">
            <Text>
              {`Raw weighted score under ${ev.policyName}: ${ev.rawScore}/100 — capped at 64/100 until mandatory Hard Gate(s) pass (${ev.failedHardGates.map((g) => g.code).join(", ")}).`}
            </Text>
          </SectionMessage>
        )}

        {data?.ledgerHint && (
          <SectionMessage title="Seal label found, but no ledger record here" appearance="warning">
            <Text>{data.ledgerHint.note}</Text>
          </SectionMessage>
        )}

        {data?.ledgerUnavailable && (
          <SectionMessage title="Forge SQL Audit Ledger Unavailable (Fail-Closed)" appearance="error">
            <Text>{`Could not read attestation ledger (${data.ledgerError || "SQL error"}). Drift status cannot be assumed unsealed until the ledger responds.`}</Text>
          </SectionMessage>
        )}

        {drift?.driftDetected && (() => {
          const policyMismatch = Boolean(data?.latestAttestation?.policy_pack && ev?.policyPack && data.latestAttestation.policy_pack !== ev.policyPack);
          return (
            <SectionMessage
              title={policyMismatch ? `Policy Pack Mismatch — Re-Seal Required (${ev.policyPack})` : "Post-Seal Evidence Drift Detected"}
              appearance="warning"
            >
              <Text>
                {policyMismatch
                  ? `Sealed under ${data.latestAttestation.policy_pack} (${drift.sealedEvidenceHash?.slice(0, 12)}…), now evaluating under ${ev.policyPack} (${drift.currentEvidenceHash?.slice(0, 12)}…). Record a fresh ML-DSA-65 seal under this policy pack before release.`
                  : `This issue changed after its last Forge SQL ML-DSA-65 seal (${drift.sealedEvidenceHash?.slice(0, 12)}… → ${drift.currentEvidenceHash?.slice(0, 12)}…). Re-verify controls and record a fresh quantum-safe attestation before release.`}
              </Text>
            </SectionMessage>
          );
        })()}

        {loadError && (
          <SectionMessage title="Audit Error" appearance="error">
            <Text>{loadError}</Text>
          </SectionMessage>
        )}

        <Inline space="space.200" alignBlock="end">
          <Box>
            <Text><Strong>Industry Policy Pack</Strong></Text>
            <Select
              options={POLICY_OPTIONS}
              value={POLICY_OPTIONS.find((o) => o.value === policyPack) || POLICY_OPTIONS[0]}
              onChange={handlePolicyChange}
            />
          </Box>
          <Button appearance="subtle" isDisabled={loading} onClick={() => loadAudit(policyPack)}>
            Re-Scan Graph
          </Button>
        </Inline>

        {ev && (
          <SectionMessage
            title={`Connected Graph Context (${ev.graphSummary.twgNodesCount} verified nodes · ${ev.graphSummary.confluencePagesCount} active Confluence specs · ${ev.graphSummary.linkedIssuesCount} Jira links)`}
            appearance="information"
          >
            <Text>
              {`${graphStatusText} · Evidence SHA3-256: ${data.evidenceHash?.slice(0, 20)}…`}
              {data.latestAttestation
                ? ` · Last Sealed: #${data.latestAttestation.seq_num ?? data.latestAttestation.id} ${data.latestAttestation.verdict} (${data.latestAttestation.seal_hash?.slice(0, 12)}…)`
                : " · Status: Unsealed"}
            </Text>
            {data?.graph?.twgSuggestedPages?.length > 0 && (
              <Text>
                {`Teamwork Graph recently viewed Confluence pages (candidates to link): ${data.graph.twgSuggestedPages.slice(0, 3).map((p) => p.title).join(", ")}`}
              </Text>
            )}
          </SectionMessage>
        )}

        <DynamicTable head={head} rows={rows} />

        {ev?.remediations?.length > 0 && (
          <SectionMessage title="Required Actions to Unlock Release Clearance" appearance="error">
            <Stack space="space.050">
              {ev.remediations.map((r, i) => (
                <Text key={i}>{`• ${r}`}</Text>
              ))}
            </Stack>
          </SectionMessage>
        )}

        <SealActionBar
          issueKey={issueKey}
          policyPack={policyPack}
          verdict={ev?.verdict}
          onSealed={() => loadAudit(policyPack)}
          onPublished={() => loadAudit(policyPack)}
        />
      </Stack>
    </Box>
  );
}

function ProjectCommandCenter({ projectKey }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState(null);

  const loadProject = useCallback(async (packOverride = null) => {
    setLoading(true);
    setNotice(null);
    try {
      const res = await invoke("getProjectReadiness", {
        projectKey,
        policyPack: packOverride
      });
      if (res?.ok) setData(res);
      else setNotice({ type: "error", title: "Dashboard error", body: res?.error || "Failed to load project readiness." });
    } catch (err) {
      setNotice({ type: "error", title: "Dashboard Invocation Error", body: err?.message || "Unexpected Forge error. Click Refresh Project Audit." });
    } finally {
      setLoading(false);
    }
  }, [projectKey]);

  useEffect(() => {
    loadProject();
  }, [projectKey]);

  const handleSavePolicy = async (opt) => {
    const nextPack = opt?.value;
    if (!nextPack) return;
    setSaving(true);
    try {
      const res = await invoke("saveProjectPolicy", { projectKey, policyPack: nextPack });
      if (res?.ok) {
        setNotice({ type: "success", title: "Project Policy Saved in Forge SQL", body: `Active policy for ${projectKey}: ${res.saved.policyName}` });
        await loadProject(nextPack);
      } else {
        setNotice({ type: "error", title: res?.forbidden ? "Project Administrator Required" : "Save Policy Failed", body: res?.error || "Unable to save policy." });
      }
    } catch (err) {
      setNotice({ type: "error", title: "Save Policy Error", body: err?.message || "Forge SQL error." });
    } finally {
      setSaving(false);
    }
  };

  const handleSaveSpace = async (opt) => {
    const nextSpace = opt?.value ?? "";
    setSaving(true);
    try {
      const res = await invoke("saveProjectPolicy", {
        projectKey,
        policyPack: data?.policyPack,
        confluenceSpaceKey: nextSpace
      });
      if (res?.ok) {
        setNotice({
          type: "success",
          title: "Confluence Dossier Space Saved",
          body: nextSpace
            ? `Audit Dossiers for ${projectKey} will publish to Confluence space ${nextSpace}.`
            : `Audit Dossiers for ${projectKey} will auto-select the best matching Confluence space.`
        });
        await loadProject();
      } else {
        setNotice({ type: "error", title: res?.forbidden ? "Project Administrator Required" : "Save Space Failed", body: res?.error || "Unable to save Confluence space." });
      }
    } catch (err) {
      setNotice({ type: "error", title: "Save Space Error", body: err?.message || "Forge SQL error." });
    } finally {
      setSaving(false);
    }
  };

  if (loading && !data) {
    return (
      <Box padding="space.300">
        <Inline space="space.100" alignBlock="center">
          <Spinner size="medium" />
          <Text>Auditing {projectKey} releases &amp; verifying Forge SQL quantum-safe ledger integrity…</Text>
        </Inline>
      </Box>
    );
  }

  const minScore = data?.minApprovalScore ?? 80;

  const issueHead = {
    cells: [
      { key: "key", content: "Issue" },
      { key: "summary", content: "Summary" },
      { key: "score", content: "Score" },
      { key: "verdict", content: "Clearance Gate" },
      { key: "specs", content: "Verified Specs" },
      { key: "seal", content: "Forge SQL Seal" }
    ]
  };

  const issueRows = (data?.issues || []).map((i) => ({
    key: i.issueKey,
    cells: [
      { key: "key", content: <Strong>{i.issueKey}</Strong> },
      { key: "summary", content: <Text>{i.summary}</Text> },
      { key: "score", content: <ScoreLozenge score={i.score} minScore={minScore} verdict={i.verdict} /> },
      { key: "verdict", content: <Lozenge appearance={verdictAppearance(i.verdict)} isBold>{i.verdict.replace(/_/g, " ")}</Lozenge> },
      { key: "specs", content: <Text>{`${i.confluenceSpecsCount ?? 0} verified`}</Text> },
      { key: "seal", content: <Text>{i.sealHashShort ? `${i.sealHashShort}…` : "Unsealed"}</Text> }
    ]
  }));

  const ledgerHead = {
    cells: [
      { key: "id", content: "Seq #" },
      { key: "issue", content: "Issue" },
      { key: "verdict", content: "Sealed Verdict" },
      { key: "score", content: "Score" },
      { key: "hash", content: "Chain Seal (SHA3-256 + ML-DSA-65)" },
      { key: "at", content: "Attested (UTC)" }
    ]
  };

  const ledgerRows = (data?.recentAttestations || []).map((a) => ({
    key: String(a.seq_num || a.id || a.seal_hash),
    cells: [
      { key: "id", content: <Text>{`#${a.seq_num ?? a.id ?? "-"}`}</Text> },
      { key: "issue", content: <Strong>{a.issue_key}</Strong> },
      {
        key: "verdict",
        content: (
          <Inline space="space.050">
            <Lozenge appearance={verdictAppearance(a.verdict)}>{a.verdict}</Lozenge>
            {a.superseded && <Lozenge appearance="default">SUPERSEDED</Lozenge>}
          </Inline>
        )
      },
      { key: "score", content: <Text>{`${a.score}/100`}</Text> },
      { key: "hash", content: <Text>{`${String(a.seal_hash || "").slice(0, 18)}… (${a.pqc_algorithm || "ML-DSA-65"})`}</Text> },
      { key: "at", content: <Text>{a.attested_at}</Text> }
    ]
  }));

  const checkedCount = data?.chainIntegrity?.checkedCount || 0;
  const pqcCount = data?.chainIntegrity?.pqcVerifiedCount || 0;
  const chainOk = data?.chainIntegrity?.valid !== false;
  const chainReason = data?.chainIntegrity?.reason || "";

  const ledgerBannerAppearance = !chainOk ? "error" : checkedCount === 0 ? "information" : "success";
  const ledgerBannerTitle = !chainOk
    ? `LEDGER INTEGRITY FAILURE: ${chainReason || "Chain or ML-DSA-65 verification failed"}`
    : checkedCount === 0
      ? "Forge SQL Quantum-Safe Audit Ledger: Ready (0 attestations sealed yet)"
      : `Forge SQL Quantum-Safe Ledger Integrity: VERIFIED (${checkedCount} SHA3-256 + ${pqcCount} ML-DSA-65 FIPS 204 signatures)`;

  const sampleScopeLabel = data?.hasMoreIssues
    ? `Sampled ${data?.counts?.total || 0} most recent issues in ${projectKey}`
    : `Audited ${data?.counts?.total || 0} issue(s) in ${projectKey}`;

  const spaceOptions = [
    { label: "Auto-select best matching compliance/project space", value: "" },
    ...(data?.availableSpaces || []).map((s) => ({
      label: `${s.key} — ${s.name}`,
      value: s.key
    }))
  ];

  return (
    <Box padding="space.300">
      <Stack space="space.300">
        <Inline spread="space-between" alignBlock="center">
          <Stack space="space.050">
            <Heading as="h1">CLEARANCE Command Center · {projectKey}</Heading>
            <Text>Autonomous Regulatory Change-Control · Verified Context Graph + Quantum-Safe Forge SQL + Rovo Agent &amp; MCP</Text>
          </Stack>
          <Button appearance="primary" isDisabled={loading || saving} onClick={() => loadProject()}>
            Refresh Project Audit
          </Button>
        </Inline>

        <SectionMessage title={ledgerBannerTitle} appearance={ledgerBannerAppearance}>
          <Text>
            {`${sampleScopeLabel} · Active Policy: ${data?.policyName} (Threshold >= ${minScore}) · Approved: ${data?.counts?.approved || 0} · Conditional: ${data?.counts?.conditional || 0} · Blocked: ${data?.counts?.blocked || 0} · Post-Seal Drift: ${data?.counts?.driftDetected || 0}`}
          </Text>
          {data?.siteKeyFingerprint && (
            <Text>{`Pinned ML-DSA-65 Site Public Key Fingerprint (SHA3-256): ${data.siteKeyFingerprint}`}</Text>
          )}
        </SectionMessage>

        {((data?.counts?.driftDetected || 0) > 0 || (data?.counts?.activeExceptions || 0) > 0) && (
          <SectionMessage title="Active Compliance Attention Required" appearance="warning">
            <Text>
              {`Open Post-Seal Drift: ${data?.counts?.driftDetected || 0} · Active Non-Compliant Exceptions: ${data?.counts?.activeExceptions || 0}. Attach "CLEARANCE Quantum-Safe Release Gate" in Project Settings → Workflows (Done / Release transition Validator) to physically block unsealed, drifted, or non-compliant transitions.`}
            </Text>
          </SectionMessage>
        )}

        {notice && (
          <SectionMessage title={notice.title} appearance={notice.type}>
            <Text>{notice.body}</Text>
          </SectionMessage>
        )}

        <Inline space="space.300">
          <Box>
            <Text><Strong>Default Regulated Industry Policy Pack (Project Admin Only)</Strong></Text>
            <Select
              options={POLICY_OPTIONS}
              value={POLICY_OPTIONS.find((o) => o.value === data?.policyPack) || POLICY_OPTIONS[0]}
              onChange={handleSavePolicy}
              isDisabled={saving}
            />
          </Box>
          <Box>
            <Text><Strong>Target Confluence Space for Audit Dossiers</Strong></Text>
            <Select
              options={spaceOptions}
              value={spaceOptions.find((o) => o.value === (data?.confluenceSpaceKey || "")) || spaceOptions[0]}
              onChange={handleSaveSpace}
              isDisabled={saving}
            />
          </Box>
        </Inline>

        <Heading as="h2">{`Recent Regulated Changes (${sampleScopeLabel})`}</Heading>
        <DynamicTable head={issueHead} rows={issueRows} emptyView={<Text>No issues found in project {projectKey}.</Text>} />

        <Heading as="h2">Immutable Quantum-Safe Attestation Ledger (Forge SQL · SHA3-256 + ML-DSA-65)</Heading>
        <DynamicTable
          head={ledgerHead}
          rows={ledgerRows}
          emptyView={<Text>No attestations sealed yet. Open any Jira issue and click "Seal (ML-DSA-65)".</Text>}
        />
      </Stack>
    </Box>
  );
}

const App = () => {
  const [context, setContext] = useState(null);

  useEffect(() => {
    view.getContext().then(setContext);
  }, []);

  if (!context) {
    return (
      <Box padding="space.200">
        <Spinner size="small" />
      </Box>
    );
  }

  const extType = context?.extension?.type;
  if (extType === "jira:projectPage") {
    return <ProjectCommandCenter projectKey={context?.extension?.project?.key || "FIN"} />;
  }
  return <IssueClearancePanel issueKey={context?.extension?.issue?.key || "FIN-1"} />;
};

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
