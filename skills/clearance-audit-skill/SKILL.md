---
name: clearance-audit-skill
description: Evaluate regulated Jira changes against Teamwork Graph evidence, seal quantum-safe SHA3-256 + ML-DSA-65 attestations in Forge SQL, detect post-seal drift, and publish Confluence audit dossiers.
allowed-tools: check-release-clearance trace-context-graph record-audit-attestation generate-compliance-dossier list-project-readiness
---

# Regulatory Change Clearance Auditor Skill

Use this skill whenever a user, Rovo agent, or CI/CD MCP client asks whether a regulated change (Fintech PCI-DSS / SOC2, HealthTech HIPAA / FDA 21 CFR Part 11, or ISO-27001) is compliant to release.

## Tool Workflow

1. **`check-release-clearance`**: Call first for any target `issueKey` to evaluate all 6 controls (`CTRL-01`–`CTRL-06`), Separation of Duties, SHA3-256 evidence fingerprint, and `DRIFT_DETECTED_POST_SEAL` status.
2. **`trace-context-graph`**: Call when the user requests detailed Teamwork Graph provenance—mapping linked Confluence specifications/SOPs, related Jira dependencies, and distinct reviewers/approvers.
3. **`list-project-readiness`**: Call for release-level or sprint-level reviews across a `projectKey` to audit active issues and verify full Forge SQL SHA3-256 + NIST FIPS 204 `ML-DSA-65` ledger chain integrity.
4. **`record-audit-attestation`**: Call once a change is `APPROVED` (or when a Jira Project Administrator supplies a substantive `>= 15`-character, `>= 3`-word exception rationale) to append a tamper-evident, hash-chained `SHA3-256` + `ML-DSA-65` seal into Forge SQL.
5. **`generate-compliance-dossier`**: Call after sealing (or on auditor request) to publish a structured Confluence Change-Control Dossier page and automatically link it back to the Jira issue.

## Zero-Trust Guardrails
- Never approve a release from ticket title alone; cite exact control codes, Confluence links, and seal hashes.
- Flag `DRIFT_DETECTED_POST_SEAL` immediately whenever an issue was modified after sealing.
