# Codegeist 2026 Submission Kit — CLEARANCE

**Hackathon:** Atlassian Codegeist 2026 — *"Build with context. Ship with confidence."*
**Primary Category:** **Apps for Specialized Industries** *(\$15,000 / \$8,000 / \$5,000 USD)*
**Bonus Tracks Selected (4 Doors to Win — \$1,500 USD each, 6 winners per track):**
1. **Best Agents (Rovo / Assignable Agents)** — `rovo:agent` + `rovo:skill` (`SKILL.md`) + 5 `action`s
2. **Best App with Atlassian MCP** — `rovo:mcp` exposing all 5 compliance gate tools
3. **Best Teamwork Graph Integration** — `/gateway/api/graphql/twg` (`read:graph:*` scopes)
*(Note: Per official Codegeist 2026 rules, a single submission may win at most 1 Primary Category Prize + 1 Bonus Prize.)*
**Deadline:** Tuesday, December 22, 2026 at 12:00 PM PT (3:00 PM Colombia)

---

## Live Links & Credentials

- **App Name:** `Clearance Regulatory Gate`
- **Forge App ID:** `ari:cloud:ecosystem::app/2bbf50aa-a1ea-4857-ba98-edeea3524e13`
- **Runs on Atlassian Eligibility:** Officially verified eligible (`0` external egress URLs, `forge lint`: `0 errors, 0 warnings`)
- **Live Atlassian Enterprise Demo Site:** `https://one-atlas-lsgu.atlassian.net` (Jira + Confluence + Rovo installed)
- **Developer Console (Enable 1-Click Share Link for Judges):** `https://developer.atlassian.com/console/myapps/2bbf50aa-a1ea-4857-ba98-edeea3524e13/manage/distribution`
- **Public GitHub Repo:** `https://github.com/Nicolas6879/clearance-forge`

---

## Copy-Paste Devpost Pitch

### Tagline (One-Sentence Pitch)
> Autonomous regulatory change-control gate for Jira & Confluence: verifies Teamwork Graph evidence, seals quantum-safe `SHA3-256 + ML-DSA-65` attestations in Forge SQL, catches post-seal drift, and exposes release clearance via Rovo Agent, `rovo:skill`, and Atlassian MCP—100% *Runs on Atlassian*.

### Inspiration & What It Does
In **Financial Services (PCI-DSS v4.0 / SOC2 Type II)**, **Healthcare & Life Sciences (HIPAA / FDA 21 CFR Part 11)**, and **Regulated Operations (ISO-27001)**, teams cannot ship changes without verifiable traceability across Jira tickets, approved Confluence SOPs, and independent human sign-offs—and audit records must remain cryptographically verifiable for 7–15 years.

**CLEARANCE** operationalizes Atlassian's 2026 theme (*"Build with context. Ship with confidence"*) natively on Forge with **zero external data egress**:
1. **Teamwork Graph Context Verification (`/gateway/api/graphql/twg`):** Traces every Jira change across linked Confluence specs/SOPs, unresolved blocking dependencies, and distinct human reviewers, enforcing strict **Separation of Duties (Approver ≠ Author/Assignee)**.
2. **Quantum-Safe Tamper-Evident Forge SQL Ledger (`@forge/sql`):** Seals approved changes with a canonical **NIST FIPS 202 `SHA3-256`** hash chain AND a real **NIST FIPS 204 `ML-DSA-65` (CRYSTALS-Dilithium Level 3)** 3,309-byte post-quantum digital signature (pure JS via `@noble/post-quantum`, private key encrypted inside Forge `storage.setSecret()`).
3. **Automatic Post-Seal Drift Detection (`avi:jira:updated:issue`):** If a Jira issue is edited *after* sealing (or the project upgrades its compliance pack), CLEARANCE detects the evidence hash mismatch automatically, flags `DRIFT_DETECTED_POST_SEAL`, and logs a forensic drift record in Forge SQL.
4. **Rovo Agent + Reusable `rovo:skill` + Atlassian MCP (`rovo:mcp`):** Exposes 5 native Forge actions (`check-release-clearance`, `trace-context-graph`, `record-audit-attestation`, `generate-compliance-dossier`, `list-project-readiness`) to Rovo Chat, other enterprise Rovo Agents via `SKILL.md`, and external AI/CI agents via Atlassian MCP.
5. **1-Click Confluence Audit Dossier:** Publishes an auditor-ready XHTML Change-Control Dossier to Confluence containing the 6-control scorecard, Separation of Duties proof, Teamwork Graph links, and ML-DSA-65 seal—and links it right back into Jira.

---

## 3-Minute Demo Video Plan (Record in Live Jira + Confluence + Rovo!)

1. **0:00–0:25 (Hook + Live Jira Issue Panel):** Open a realistic Fintech Jira issue (`FIN-1` — missing independent approval or blocked) on `https://one-atlas-lsgu.atlassian.net`. Show **Clearance Readiness Gate** immediately flagging **`BLOCKED (63/100)`** because Separation of Duties (`CTRL-02`) failed—try clicking **Seal Quantum-Safe Attestation** and watch the zero-trust gate **reject** sealing without a written executive waiver!
2. **0:25–0:55 (Teamwork Graph + Approval → `APPROVED 100/100`):** Show a compliant issue linked to a Confluence SOP + independent approval → **Clearance Readiness Gate** flips to **`APPROVED · 100/100`**. Click **Seal Quantum-Safe Attestation (ML-DSA-65)** → live `SHA3-256` + `NIST FIPS 204 ML-DSA-65` seal saved to **Forge SQL**!
3. **0:55–1:25 (Confluence Audit Dossier + Post-Seal Drift WOW Moment!):** Click **Publish Confluence Audit Dossier** → open the generated Confluence page showing the 6-control table & ML-DSA-65 seal. Then go back to Jira, make a silent edit to the description, refresh → watch **CLEARANCE automatically raise the amber `Post-Seal Evidence Drift Detected` banner**!!
4. **1:25–2:00 (Clearance Command Center Project Page):** Open **Clearance Command Center** in Jira sidebar → show project-wide Approved/Blocked/Drift KPIs, Policy Pack switcher (`Fintech PCI/SOC2` → `HealthTech HIPAA/FDA`), and the green **Forge SQL Quantum-Safe Ledger Integrity: VERIFIED (`ML-DSA-65 FIPS 204`)** banner!
5. **2:00–2:45 (Rovo Agent + `rovo:skill` + `rovo:mcp` + Verification Harness):** Open **Rovo Chat** → invoke **Clearance Auditor** (`check-release-clearance` + `trace-context-graph`), then show `npm run verify` (`12/12` tests + `13/13` manifest checks + `6/6` regulated/PQC scenarios) & green CI!
