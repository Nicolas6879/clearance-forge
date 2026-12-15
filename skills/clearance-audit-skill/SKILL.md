---
name: clearance-audit-skill
description: Evaluate regulated Jira changes against Teamwork Graph evidence (Jira, Confluence specs, independent approvers, blockers), seal tamper-evident SHA-256 attestations in Forge SQL, detect post-seal drift, and publish Confluence audit dossiers.
allowed-tools: check-release-clearance, trace-context-graph, record-audit-attestation, generate-compliance-dossier, list-project-readiness
---

# Regulatory Change Clearance Auditor Skill

Use this skill whenever a user, Rovo agent, or CI/CD MCP client asks whether a regulated change (Fintech PCI-DSS / SOC2, HealthTech HIPAA / FDA 21 CFR Part 11, or ISO-27001) is safe and compliant to release.

## Mandatory Audit Protocol

1. **Inspect Evidence First:** Always call `check-release-clearance` for the target `issueKey` (and `trace-context-graph` when detailed graph hops or approver provenance are requested). Never approve a release from ticket title alone.
2. **Enforce Zero-Trust Hard Gates:**
   - **Separation of Duties (SoD):** Author/assignee MUST NOT be the sole approver.
   - **Zero Open Blockers:** Any unresolved `is blocked by` issue or critical risk link blocks release clearance.
   - **Linked Specification / SOP:** At least one verified Confluence spec, SOP, or architecture page must be connected in the Teamwork Graph / remote links.
   - **Post-Seal Drift:** If a previously sealed issue's current SHA-256 evidence hash differs from its latest Forge SQL seal, explicitly warn `DRIFT_DETECTED_POST_SEAL` and require re-attestation.
3. **Never Hallucinate Compliance:** Cite exact control IDs (`CTRL-01` through `CTRL-06`), exact missing artifacts, exact Confluence page titles/URLs, and exact SHA-256 seal hashes returned by the tools.
4. **Actionable Next Steps:**
   - If `verdict === "BLOCKED"`, list the exact blocking gaps in bullet points so the team can close them in minutes.
   - If `verdict === "APPROVED"` and the user asks to seal or document the release, call `record-audit-attestation` followed by `generate-compliance-dossier` to create an immutable Forge SQL record and a linked Confluence audit dossier.
