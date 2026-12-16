> **For judges:** see [JUDGES_GUIDE.md](./JUDGES_GUIDE.md) (install, demo data, 5-minute test script, Rovo, MCP, offline seal check).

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

> **One-sentence pitch:** *CLEARANCE verifies across Atlassian's Teamwork Graph, Jira, and live Confluence REST v2 APIs whether a regulated change (Fintech PCI/SOC2, HealthTech HIPAA/FDA, ISO-27001) has complete, negation-checked, independent-approver evidence, seals a fork-proof quantum-safe attestation (`SHA3-256` + NIST FIPS 204 `ML-DSA-65`) in Forge SQL, catches post-seal drift automatically, and exposes the release gate via `jira:workflowValidator`, Rovo Agent, reusable `rovo:skill`, and Atlassian MCP (`rovo:mcp`) — with zero data ever leaving Atlassian.*

---

## Why CLEARANCE Exists (Specialized Industries · *"Build with context. Ship with confidence."*)

In **Financial Services (PCI-DSS v4.0 / SOC2 Type II)**, **Healthcare & Life Sciences (HIPAA / FDA 21 CFR Part 11)**, and **Regulated Operations (ISO/IEC 27001 A.8.32)**, shipping a single change without traceable evidence between Jira, active published Confluence SOPs, and an affirmative independent human sign-off causes compliance findings, failed audits, or multi-week release freezes.

Teams still audit releases manually in spreadsheets—and when someone quietly edits a Jira ticket *after* sign-off (description, fix version, component, due date, or linked spec), nobody notices until an auditor asks six months later.

**CLEARANCE v4.0** turns Atlassian's connected context into an **autonomous, zero-egress regulatory release gate**:

1. **Verified Context Graph (`/gateway/api/graphql/twg` + Live Confluence REST v2 Verification):** Traces every Jira issue to linked Confluence specifications/SOPs, verifies via `GET /wiki/api/v2/pages/{pageId}` that every spec actually exists (`HTTP 200`, `status = current` — rejecting 404/broken/draft links and excluding generated Audit Dossiers from self-validation), inspects Teamwork Graph responses honestly (never claiming `twg_live` on GraphQL errors), and enforces negation-aware **Separation of Duties (Approver ≠ Author/Assignee; explicit rejections revoke prior approvals)**.
2. **Fork-Proof Quantum-Safe Forge SQL Ledger (`@forge/sql` + NIST FIPS 202 `SHA3-256` + NIST FIPS 204 `ML-DSA-65`):** Uses contiguous per-project sequence numbers (`seq_num: #1, #2, #3…`) enforced by database-level `UNIQUE(project_key, seq_num)` and `UNIQUE(project_key, prev_hash)` constraints with idempotent retry so concurrent clicks can never fork the hash chain. Every record is signed with a real **NIST FIPS 204 `ML-DSA-65`** (3,309-byte) post-quantum digital signature (pure JS via `@noble/post-quantum`, private key encrypted inside Forge `storage.setSecret()`) and verified against the site's pinned public key on every read.
3. **Automatic Post-Seal Drift Detection (`avi:jira:updated:issue`) + Physical Workflow Gate (`jira:workflowValidator`):** Computes an identity-invariant `SHA3-256` fingerprint (excluding workflow `status` transitions so moving `Ready → Done` never causes false drift, while catching silent edits to ADF description, `duedate`, `fixVersions`, `components`, labels, comments, or linked Confluence specs). On drift, CLEARANCE flags **`DRIFT_DETECTED_POST_SEAL`**, records a forensic drift event in Forge SQL, adds the `clearance-drift-detected` label, posts a deduplicated forensic Jira comment, and blocks transitions when `CLEARANCE Quantum-Safe Release Gate` is wired into the project workflow.
4. **Role-Enforced Zero-Trust Guardrails (`ADMINISTER_PROJECTS`):** Only Jira Project Administrators can change the project compliance policy pack, configure the target Confluence Dossier space, or record an emergency `NON_COMPLIANT_EXCEPTION` (which also requires a substantive `>= 15`-character, `>= 3`-distinct-word justification and is blocked by default in the Workflow Validator).
5. **Rovo Agent + Reusable Rovo Skill + Atlassian MCP (`rovo:agent`, `rovo:skill`, `rovo:mcp`):** Exposes 5 native Forge actions to Rovo Chat, other enterprise Rovo agents via `skills/clearance-audit-skill/SKILL.md`, and external AI/CI clients via `clearance-mcp-server`.
6. **1-Click Offline-Verifiable Confluence Audit Dossier:** Intelligently routes dossiers to the configured or matching compliance/project Confluence space (avoiding onboarding/personal spaces), performs idempotent versioned updates (`v1 → v2 → v3`), and embeds the **full `ML-DSA-65` public key, signature, and copy-pasteable `node harness/verify-seal.mjs` command** inside an expandable macro for 100% offline zero-trust verification.

---

## Live Production Screenshots (Atlassian Cloud · `FIN-4` · Teamwork Graph Live)

| `APPROVED 100/100` · Live Teamwork Graph (`[TWG]`) + 2-Human SoD | Policy Change / Drift Detection (`DRIFT DETECTED POST SEAL` · `RE-SEAL REQUIRED`) |
| :---: | :---: |
| ![CLEARANCE Live Approved with Teamwork Graph](./docs/live-approved-twg.jpg) | ![CLEARANCE Live Post-Seal Drift Detection](./docs/live-drift-reseal.png) |

---

## Architecture (100% Runs on Atlassian — Zero External Egress)

![CLEARANCE System Architecture](./docs/clearance-architecture.svg)

---

## Regulated Industry Policy Packs (6 Negation-Aware Deterministic Controls)

| Control | Requirement | Hard Gate |
| :--- | :--- | :--- |
| **`CTRL-01`** | Active, published Confluence Spec / SOP verified (`HTTP 200`, `status=current`, non-dossier) | Fintech PCI/SOC2 · HealthTech HIPAA/FDA |
| **`CTRL-02`** | **Separation of Duties** (Affirmative Independent Approver ≠ Author/Assignee; zero active rejections) | **ALL Policy Packs** |
| **`CTRL-03`** | **Zero Unresolved Blockers** (`is blocked by` issues must be Done) | **ALL Policy Packs** |
| **`CTRL-04`** | Affirmative Rollback / Backout Contingency Plan (negation-aware) | Scored Control |
| **`CTRL-05`** | Affirmative QA / UAT / CI / IQ-OQ-PQ Validation Test Evidence (negation-aware) | HealthTech HIPAA/FDA Hard Gate |
| **`CTRL-06`** | Explicit Risk & Regulatory Scope Classification (negation-aware) | Scored Control |

> Any failing **Hard Gate** caps the score at `<= 64` (displaying raw vs. capped score) and forces verdict **`BLOCKED`**. Recording a `NON_COMPLIANT_EXCEPTION` requires Jira **`ADMINISTER_PROJECTS`** permission AND a substantive justification (`>= 15` chars, `>= 3` distinct words, `>= 6` unique characters), stamped in amber and blocked by default in the Workflow Validator.

---

## 5 Native Forge Actions Exposed to Rovo Agent, `rovo:skill` & Atlassian MCP (`rovo:mcp`)

| Action Key | Verb | Purpose |
| :--- | :---: | :--- |
| `check-release-clearance` | `GET` | Runs full 6-control negation-aware evaluation, Confluence v2 verification, `SHA3-256` hash & post-seal drift check |
| `trace-context-graph` | `GET` | Traverses Teamwork Graph (`/graphql/twg`) + verified Jira/Confluence links and returns honest provenance & typed nodes/edges |
| `record-audit-attestation` | `CREATE` | Appends a fork-proof, sequential, hash-chained `SHA3-256` + `ML-DSA-65` attestation into Forge SQL |
| `generate-compliance-dossier` | `CREATE` | Publishes or updates (idempotent versioning) an offline-verifiable Confluence Audit Dossier and back-links it to Jira |
| `list-project-readiness` | `GET` | Audits recent project issues, verifies Forge SQL `SHA3-256` + `ML-DSA-65` chain + site public key pinning |

---

## Enabling the Physical Jira Workflow Gate (`jira:workflowValidator`)

Jira Forge `workflowValidator` modules are activated per workflow transition by a Project Administrator:
1. Open **Project Settings → Workflows** and edit your release workflow.
2. Select the release transition (e.g., **In Review → Done** or **Ready for Release → Released**).
3. Click **Validators → Add validator → `CLEARANCE Quantum-Safe Release Gate`**.
4. Publish the workflow. Any unsealed, drifted (`DRIFT_DETECTED_POST_SEAL`), or non-compliant (`NON_COMPLIANT_EXCEPTION`) transition is physically rejected by Jira.

---

## Verification, Tests & Offline Zero-Trust Verifier

Run the complete test suite + manifest compliance harness + 6 regulated industry end-to-end audit scenarios + offline ML-DSA-65 verifier:

```bash
npm run verify
```

- `npm test` — `35/35` passing deterministic & adversarial security tests (`tests/policies_and_crypto.test.js` + `tests/orchestrator_and_sql.test.js`) covering cross-clause negation attacks (`NOT approved / I reject`, `Is this approved? Not yet.`, `LGTM but tests are failing`, `Approved, no blockers`), broken 404 Confluence links, concurrent triple-click Forge SQL race safety, `ADMINISTER_PROJECTS` RBAC enforcement, PQC site key anchoring, fail-closed SQL reads, low-entropy waiver rejection, identity-invariant trigger vs. panel hashing, GraphQL error honesty, workflow validator gating, smart Confluence space routing, and XSS escaping.
- `npm run harness:manifest` — Validates all `14/14` Codegeist 2026 flagship checks (`app.rovo`, `jira:workflowValidator`, `rovo:agent`, `rovo:skill` + `SKILL.md`, `rovo:mcp`, `sql`, `read:graph:*`, zero external egress, standalone `package.json`).
- `npm run harness:scenarios` — Executes `6/6` Fintech / HealthTech / ISO-27001 / `ML-DSA-65` Forgery / Post-Seal Drift end-to-end scenarios.
- `npm run harness:seal` — Runs the standalone offline NIST FIPS 204 `ML-DSA-65` verifier (`node harness/verify-seal.mjs --seal <hex> --sig <b64> --pub <b64>`), which works directly with the full cryptographic material embedded in every published Confluence Audit Dossier.

---

## Atlassian MCP (`rovo:mcp`)

CLEARANCE exposes its 5 gate tools through the Atlassian MCP server (`clearance-mcp-server`).

- **Endpoint (per installation):** `https://mcp.atlassian.com/forge/2bbf50aa-a1ea-4857-ba98-edeea3524e13`. This is a remote MCP client endpoint that uses OAuth 2.1. The user picks the site during sign-in.
- **Activation (required, off by default):** a site administrator opens Atlassian Administration > Apps > Sites > `<site>` > Connected apps, selects the app, and enables its tools.
- **Tools:**
  - `check-release-clearance` (read): full 6-control evaluation, Confluence v2 verification, and drift check.
  - `trace-context-graph` (read): Teamwork Graph plus verified Jira and Confluence links.
  - `record-audit-attestation` (write): appends a sealed record to the Forge SQL ledger.
  - `generate-compliance-dossier` (write): creates or updates the Confluence Audit Dossier.
  - `list-project-readiness` (read): readiness for recent issues and ledger chain verification.

**Known limitation:** Forge SQL is per installation (Jira and Confluence each have their own ledger), and MCP calls ran in the Confluence installation in our tests. Verdict, score, controls and evidence hash match the Jira panel, but the seal state and ledger chain can read as unsealed or empty. Seal and verify from the Jira panel. Details in [JUDGES_GUIDE.md](./JUDGES_GUIDE.md) section 7, which also has a client configuration example.

---

## Deploying to Your Atlassian Cloud Site (Forge CLI)

```bash
npm install
npm install -g @forge/cli@latest
forge login
forge site provision    # Free 90-day Enterprise Jira + Confluence + Rovo dev site
forge register          # Registers your app ID in manifest.yml
forge deploy -e production
forge install -e production   # Install on Jira & Confluence
```

---

License: MIT
