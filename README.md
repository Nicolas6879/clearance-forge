<p align="left">
  <img src="./docs/clearance-logo.svg" alt="CLEARANCE Logo" width="460" />
</p>

# CLEARANCE — Autonomous Regulatory Change-Control & Audit Readiness Engine for Atlassian Forge

[![CI — CLEARANCE Forge Verification](https://github.com/Nicolas6879/clearance-forge/actions/workflows/ci.yml/badge.svg)](https://github.com/Nicolas6879/clearance-forge/actions/workflows/ci.yml)
[![Codegeist 2026](https://img.shields.io/badge/Codegeist%202026-Specialized%20Industries-059669)](https://codegeist2026.devpost.com)
[![Runs on Atlassian](https://img.shields.io/badge/Runs%20on%20Atlassian-Zero%20External%20Egress-0B1215)](./manifest.yml)
[![Teamwork Graph](https://img.shields.io/badge/Teamwork%20Graph-%2Fgraphql%2Ftwg-0284C7)](./src/services/teamworkGraph.js)
[![Rovo + MCP](https://img.shields.io/badge/Rovo%20Agent%20%2B%20Skill%20%2B%20MCP-5%20Live%20Tools-7C3AED)](./manifest.yml)
[![Forge SQL](https://img.shields.io/badge/Forge%20SQL-SHA3--256%20%2B%20ML--DSA--65-059669)](./src/services/ledger.js)
[![Post-Quantum](https://img.shields.io/badge/NIST%20FIPS%20204-ML--DSA--65%20Verified-0B1215)](./src/core/crypto.js)

> **One-sentence pitch:** *CLEARANCE verifies in Atlassian's Teamwork Graph whether a regulated change (Fintech PCI/SOC2, HealthTech HIPAA/FDA, ISO-27001) has complete Jira ↔ Confluence ↔ independent-approver evidence, seals a tamper-evident quantum-safe attestation (`SHA3-256` + NIST FIPS 204 `ML-DSA-65`) in Forge SQL, catches post-seal drift automatically, and exposes the release gate via Rovo Agent, reusable `rovo:skill`, and Atlassian MCP (`rovo:mcp`) — with zero data ever leaving Atlassian.*

---

## Why CLEARANCE Exists (Specialized Industries · *"Build with context. Ship with confidence."*)

In **Financial Services (PCI-DSS v4.0 / SOC2 Type II)**, **Healthcare & Life Sciences (HIPAA / FDA 21 CFR Part 11)**, and **Regulated Operations (ISO/IEC 27001 A.8.32)**, shipping a single change without traceable evidence between Jira, approved Confluence SOPs, and an independent human sign-off causes compliance findings, failed audits, or multi-week release freezes.

Teams still audit releases manually in spreadsheets—and when someone quietly edits a Jira ticket *after* sign-off, nobody notices until an auditor asks six months later.

**CLEARANCE** turns Atlassian's connected context into an **autonomous, zero-egress regulatory release gate**:

1. **Teamwork Graph Context Tracing (`/gateway/api/graphql/twg` + Jira/Confluence Fusion):** Automatically traces every Jira issue to linked Confluence specifications/SOPs, unresolved blocking dependencies, and distinct human approvers—enforcing strict **Separation of Duties (Approver ≠ Author/Assignee)**.
2. **Quantum-Safe Forge SQL Ledger (`@forge/sql` + NIST FIPS 202 `SHA3-256` + NIST FIPS 204 `ML-DSA-65`):** Because regulated audit records in Finance, Healthcare, and Defense must stay legally verifiable for 7–15 years (*"Harvest Now, Forge Later"*), CLEARANCE computes a canonical **`SHA3-256`** hash-chained seal AND signs every record with a real **NIST FIPS 204 `ML-DSA-65` (CRYSTALS-Dilithium Level 3)** 3,309-byte post-quantum digital signature (pure JS via `@noble/post-quantum`, private key encrypted inside Forge `storage.setSecret()`). Every ledger read cryptographically verifies both the hash chain AND every ML-DSA-65 signature!
3. **Automatic Post-Seal Drift Detection (`avi:jira:updated:issue`):** If anyone edits a ticket after it was sealed, CLEARANCE detects the evidence hash mismatch automatically, flags **`DRIFT_DETECTED_POST_SEAL`**, and records a forensic drift event in Forge SQL.
4. **Rovo Agent + Reusable Rovo Skill + Atlassian MCP (`rovo:agent`, `rovo:skill`, `rovo:mcp`):**
   - Ask **Clearance Auditor** (`rovo:agent`) right inside Jira/Rovo to audit, seal, or publish a Confluence Audit Dossier.
   - Let other enterprise Rovo agents reuse **`skills/clearance-audit-skill/SKILL.md`** (`rovo:skill`).
   - Let external AI agents (Claude, Cursor, CI/CD release pipelines) query **`clearance-mcp-server`** (`rovo:mcp`) before shipping!
5. **1-Click Confluence Audit Dossier:** Generates an auditor-ready Confluence Storage Format dossier with the 6-control scorecard, Separation of Duties proof, Teamwork Graph links, and SHA-256 seal hash—and links the page back into Jira to close the graph loop.

---

## Architecture (100% Runs on Atlassian — Zero External Egress)

![CLEARANCE System Architecture](./docs/clearance-architecture.svg)

---

## Regulated Industry Policy Packs (6 Deterministic Controls)

| Control | Requirement | Hard Gate |
| :--- | :--- | :--- |
| **`CTRL-01`** | Linked Confluence Spec / SOP verified in Teamwork Graph | Fintech PCI/SOC2 · HealthTech HIPAA/FDA |
| **`CTRL-02`** | **Separation of Duties** (Independent Approver ≠ Author/Assignee) | **ALL Policy Packs** |
| **`CTRL-03`** | **Zero Unresolved Blockers** (`is blocked by` issues must be Done) | **ALL Policy Packs** |
| **`CTRL-04`** | Documented Rollback / Backout Contingency Plan | Scored Control |
| **`CTRL-05`** | QA / UAT / CI / IQ-OQ-PQ Validation Test Evidence | HealthTech HIPAA/FDA Hard Gate |
| **`CTRL-06`** | Explicit Risk & Regulatory Scope Classification | Scored Control |

> Any failing **Hard Gate** caps the score at `<= 64` (transparently displaying raw vs. capped score) and forces verdict **`BLOCKED`**—preventing cosmetic controls from ever bypassing mandatory compliance rules. Sealing a `BLOCKED` change is rejected unless an executive provides a written exception rationale (`>= 10` characters), permanently stamped in the quantum-safe ledger as **`NON_COMPLIANT_EXCEPTION`** (amber warning, never green approval).

---

## 5 Native Forge Actions Exposed to Rovo Agent, `rovo:skill` & Atlassian MCP (`rovo:mcp`)

| Action Key | Verb | Purpose |
| :--- | :---: | :--- |
| `check-release-clearance` | `GET` | Runs full 6-control evaluation, Teamwork Graph check, SHA-256 hash & post-seal drift status |
| `trace-context-graph` | `GET` | Traverses Teamwork Graph (`/graphql/twg`) + Jira/Confluence links and returns typed nodes & edges |
| `record-audit-attestation` | `CREATE` | Appends a tamper-evident, hash-chained SHA-256 attestation into Forge SQL |
| `generate-compliance-dossier` | `CREATE` | Publishes an auditor-ready Confluence Audit Dossier page and back-links it to Jira |
| `list-project-readiness` | `GET` | Audits active project issues and verifies full Forge SQL SHA-256 chain integrity |

---

## Verification, Tests & Judge Harness (Zero External Dependencies Required)

Run the complete test suite + manifest compliance harness + 6 regulated industry end-to-end audit scenarios in 1 second:

```bash
npm run verify
```

- `npm test` — Deterministic unit & integration test suite (`15/15` passing across `tests/policies_and_crypto.test.js` + `tests/orchestrator_and_sql.test.js`) covering all 3 policy packs, Separation of Duties, `SHA3-256` hash chains, real NIST FIPS 204 `ML-DSA-65` signature generation/verification + 1-bit forgery detection, canonical Jira ADF Post-Seal Drift + legacy-seal compatibility, Forge SQL `executeDDL` guard, dossier self-validation immunity, idempotent Confluence dossier versioning, and Confluence XHTML XSS escaping.
- `npm run harness:manifest` — Validates all `13/13` Codegeist 2026 flagship checks (`app.rovo`, `rovo:agent`, `rovo:skill` + `SKILL.md`, `rovo:mcp`, `sql`, `read:graph:*`, zero external egress, standalone `package.json`).
- `npm run harness:scenarios` — Executes `6/6` realistic Fintech / HealthTech / ISO-27001 / `ML-DSA-65` Forgery / Post-Seal Drift end-to-end scenarios.

---

## Deploying to Your Atlassian Cloud Site (Forge CLI)

```bash
npm install
npm install -g @forge/cli@latest
forge login
forge site provision    # Free 90-day Enterprise Jira + Confluence + Rovo dev site
forge register          # Registers your app ID in manifest.yml
forge deploy
forge install           # Install on Jira & Confluence
```
