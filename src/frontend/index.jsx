import React, { useCallback, useEffect, useRef, useState } from "react";
import ForgeReconciler, {
  Badge,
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

/**
 * Isolated action bar component so typing in the Forge UI Kit Textfield never re-renders
 * the parent DynamicTable (eliminating dropped keystrokes) and renders feedback right next
 * to the clicked buttons!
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
        setActionBanner({
          type: isException ? "warning" : "success",
          title: isException
            ? "NON-COMPLIANT EXCEPTION Sealed in Forge SQL — this change did NOT pass its hard gates"
            : `Quantum-Safe Seal Recorded in Forge SQL (${res.attestation.verdict})`,
          body: `SHA3-256 seal ${res.attestation.seal_hash.slice(0, 16)}… signed with NIST FIPS 204 ML-DSA-65 (${res.chainIntegrity.pqcVerifiedCount}/${res.chainIntegrity.checkedCount} PQC-verified records).`
        });
        rationaleRef.current = "";
        setInputKey((k) => k + 1);
        await onSealed();
      } else {
        setActionBanner({
          type: "warning",
          title: "Release Gate Blocked Sealing",
          body: res?.error || "Hard gate failed. Close required controls or enter an executive waiver rationale (>= 10 characters)."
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
          body: `${verb} "${res.dossier.title}" in Confluence space ${res.dossier.spaceKey} and linked to ${issueKey}.`,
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
            ? "Executive Waiver / Single-User Rationale (required >= 10 chars to seal BLOCKED change)"
            : "Attestation Note (optional — stored inside immutable ML-DSA-65 seal)"}
        </Strong>
      </Text>
      <Textfield
        key={inputKey}
        name="rationale"
        defaultValue=""
        placeholder="e.g. Executive emergency waiver 2026-01 or Q4 release board sign-off..."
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
          Seal Quantum-Safe Attestation (ML-DSA-65)
        </Button>
        <Button
          appearance="default"
          isDisabled={busyAction !== null}
          isLoading={busyAction === "dossier"}
          onClick={handlePublishDossier}
        >
          Publish Confluence Audit Dossier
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
        policyPack: packOverride || policyPack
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
  }, [issueKey, policyPack]);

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
          <Text>Evaluating Teamwork Graph traceability &amp; Forge SQL ledger for {issueKey}…</Text>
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

  return (
    <Box padding="space.150">
      <Stack space="space.200">
        <Inline spread="space-between" alignBlock="center">
          <Stack space="space.050">
            <Heading as="h3">CLEARANCE · Regulatory Change-Control Gate</Heading>
            <Text>100% Runs on Atlassian · Teamwork Graph + Quantum-Safe Forge SQL (SHA3-256 + ML-DSA-65) + Rovo MCP</Text>
          </Stack>
          {ev && (
            <Inline space="space.100" alignBlock="center">
              <Lozenge appearance={verdictAppearance(ev.effectiveVerdict)} isBold>
                {ev.effectiveVerdict.replace(/_/g, " ")}
              </Lozenge>
              <Badge appearance={ev.score >= ev.minApprovalScore ? "added" : "important"}>
                {ev.score}/100
              </Badge>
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

        {drift?.driftDetected && (
          <SectionMessage title="Post-Seal Evidence Drift Detected" appearance="warning">
            <Text>
              This issue changed after its last Forge SQL ML-DSA-65 attestation ({drift.sealedEvidenceHash?.slice(0, 12)}… → {drift.currentEvidenceHash?.slice(0, 12)}…). Re-verify controls and seal a fresh quantum-safe attestation before release.
            </Text>
          </SectionMessage>
        )}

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
            title={`Teamwork Graph Context (${ev.graphSummary.twgNodesCount} nodes · ${ev.graphSummary.confluencePagesCount} Confluence specs · ${ev.graphSummary.linkedIssuesCount} Jira links)`}
            appearance="information"
          >
            <Text>
              Evidence Fingerprint (SHA3-256): <Strong>{data.evidenceHash?.slice(0, 20)}…</Strong>
              {data.latestAttestation
                ? ` · Last Sealed: ${data.latestAttestation.verdict} · ${data.latestAttestation.pqc_algorithm || "ML-DSA-65"} (${data.latestAttestation.seal_hash?.slice(0, 12)}…)`
                : " · Status: Unsealed"}
            </Text>
          </SectionMessage>
        )}

        <DynamicTable head={head} rows={rows} />

        {ev?.remediations?.length > 0 && (
          <SectionMessage title="Required Actions to Unlock Release Clearance" appearance="error">
            <Stack space="space.050">
              {ev.remediations.map((r, i) => (
                <Text key={i}>• {r}</Text>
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
        setNotice({ type: "error", title: "Save Policy Failed", body: res?.error || "Unable to save policy." });
      }
    } catch (err) {
      setNotice({ type: "error", title: "Save Policy Error", body: err?.message || "Forge SQL error." });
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

  const issueHead = {
    cells: [
      { key: "key", content: "Issue" },
      { key: "summary", content: "Summary" },
      { key: "score", content: "Score" },
      { key: "verdict", content: "Clearance Gate" },
      { key: "specs", content: "Confluence Specs" },
      { key: "seal", content: "Forge SQL Seal" }
    ]
  };

  const issueRows = (data?.issues || []).map((i) => ({
    key: i.issueKey,
    cells: [
      { key: "key", content: <Strong>{i.issueKey}</Strong> },
      { key: "summary", content: <Text>{i.summary}</Text> },
      { key: "score", content: <Badge appearance={i.score >= 80 ? "added" : "important"}>{i.score}/100</Badge> },
      { key: "verdict", content: <Lozenge appearance={verdictAppearance(i.verdict)} isBold>{i.verdict.replace(/_/g, " ")}</Lozenge> },
      { key: "specs", content: <Text>{i.confluenceSpecsCount ?? 0} linked</Text> },
      { key: "seal", content: <Text>{i.sealHashShort ? `${i.sealHashShort}…` : "Unsealed"}</Text> }
    ]
  }));

  const ledgerHead = {
    cells: [
      { key: "id", content: "#" },
      { key: "issue", content: "Issue" },
      { key: "verdict", content: "Sealed Verdict" },
      { key: "score", content: "Score" },
      { key: "hash", content: "Chain Seal (SHA3-256 + ML-DSA-65)" },
      { key: "at", content: "Attested (UTC)" }
    ]
  };

  const ledgerRows = (data?.recentAttestations || []).map((a) => ({
    key: String(a.id || a.seal_hash),
    cells: [
      { key: "id", content: <Text>#{a.id ?? "-"}</Text> },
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
      { key: "score", content: <Text>{a.score}/100</Text> },
      { key: "hash", content: <Text>{String(a.seal_hash || "").slice(0, 18)}… ({a.pqc_algorithm || "ML-DSA-65"})</Text> },
      { key: "at", content: <Text>{a.attested_at}</Text> }
    ]
  }));

  const checkedCount = data?.chainIntegrity?.checkedCount || 0;
  const pqcCount = data?.chainIntegrity?.pqcVerifiedCount || 0;
  const chainOk = data?.chainIntegrity?.valid !== false;

  const ledgerBannerAppearance = !chainOk ? "error" : checkedCount === 0 ? "information" : "success";
  const ledgerBannerTitle = !chainOk
    ? "WARNING: Forge SQL Quantum-Safe Ledger Integrity / ML-DSA-65 Signature Mismatch!"
    : checkedCount === 0
      ? "Forge SQL Quantum-Safe Audit Ledger: Ready (0 attestations sealed yet)"
      : `Forge SQL Quantum-Safe Ledger Integrity: VERIFIED (${checkedCount} SHA3-256 + ${pqcCount} ML-DSA-65 FIPS 204 signatures)`;

  return (
    <Box padding="space.300">
      <Stack space="space.300">
        <Inline spread="space-between" alignBlock="center">
          <Stack space="space.050">
            <Heading as="h1">CLEARANCE Command Center · {projectKey}</Heading>
            <Text>Autonomous Regulatory Change-Control · Teamwork Graph + Quantum-Safe Forge SQL + Rovo Agent &amp; MCP</Text>
          </Stack>
          <Button appearance="primary" isDisabled={loading || saving} onClick={() => loadProject()}>
            Refresh Project Audit
          </Button>
        </Inline>

        <SectionMessage title={ledgerBannerTitle} appearance={ledgerBannerAppearance}>
          <Text>
            {`Active Policy: ${data?.policyName} · Approved: ${data?.counts?.approved || 0} · Conditional: ${data?.counts?.conditional || 0} · Blocked: ${data?.counts?.blocked || 0} · Post-Seal Drift: ${data?.counts?.driftDetected || 0}`}
          </Text>
        </SectionMessage>

        {((data?.counts?.driftDetected || 0) > 0 || (data?.counts?.activeExceptions || 0) > 0) && (
          <SectionMessage title="Active Compliance Attention Required" appearance="warning">
            <Text>
              {`Open Post-Seal Drift: ${data?.counts?.driftDetected || 0} · Active Non-Compliant Exceptions: ${data?.counts?.activeExceptions || 0}. Jira Workflow Validator blocks release transitions until drifted changes are re-attested.`}
            </Text>
          </SectionMessage>
        )}

        {notice && (
          <SectionMessage title={notice.title} appearance={notice.type}>
            <Text>{notice.body}</Text>
          </SectionMessage>
        )}

        <Box>
          <Text><Strong>Default Regulated Industry Policy Pack (Stored in Forge SQL)</Strong></Text>
          <Select
            options={POLICY_OPTIONS}
            value={POLICY_OPTIONS.find((o) => o.value === data?.policyPack) || POLICY_OPTIONS[0]}
            onChange={handleSavePolicy}
            isDisabled={saving}
          />
        </Box>

        <Heading as="h2">Active Regulated Changes</Heading>
        <DynamicTable head={issueHead} rows={issueRows} emptyView={<Text>No issues found in project {projectKey}.</Text>} />

        <Heading as="h2">Immutable Quantum-Safe Attestation Ledger (Forge SQL · SHA3-256 + ML-DSA-65)</Heading>
        <DynamicTable
          head={ledgerHead}
          rows={ledgerRows}
          emptyView={<Text>No attestations sealed yet. Open any Jira issue and click "Seal Quantum-Safe Attestation (ML-DSA-65)".</Text>}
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
