# Codegeist 2026 Submission Kit — CLEARANCE v4.0

**Hackathon:** Atlassian Codegeist 2026 — *"Build with context. Ship with confidence."*
**Primary Category:** **Apps for Specialized Industries** *(\$15,000 / \$8,000 / \$5,000 USD)*
**Bonus Tracks Selected (3 Doors to Win — \$1,500 USD each, 6 winners per track):**
1. **Best Agents (Rovo / Assignable Agents)** — `rovo:agent` + `rovo:skill` (`SKILL.md`) + 5 `action`s
2. **Best App with Atlassian MCP** — `rovo:mcp` exposing all 5 compliance gate tools
3. **Best Teamwork Graph Integration** — `/gateway/api/graphql/twg` (`read:graph:*` scopes) + live Confluence REST v2 verification
*(Note: Per official Codegeist 2026 rules, a single submission may win at most 1 Primary Category Prize + 1 Bonus Prize.)*
*(Note: "Best Marketplace published app" is a 4th bonus track that was NOT requested for this submission and is not listed above.)*
**Deadline:** Tuesday, December 22, 2026 at 12:00 PM PT (3:00 PM Colombia)

---

## Live Links & Credentials

- **App Name:** `Clearance Regulatory Gate`
- **Forge App ID:** `ari:cloud:ecosystem::app/2bbf50aa-a1ea-4857-ba98-edeea3524e13`
- **Zero External Egress:** Zero external egress (no permissions.external in manifest.yml)
- **Live Atlassian Enterprise Demo Site:** `https://one-atlas-lsgu.atlassian.net` (Jira + Confluence + Rovo installed in `production`)
- **Live Demo Project (`FIN` — Fintech Core):**
  - Issues (`FIN-1` Blocked, `FIN-2` Self-Approved SoD, `FIN-3` Negation Guard, `FIN-4` 2-Human Approved 100/100 + ML-DSA-65 Sealed): `https://one-atlas-lsgu.atlassian.net/browse/FIN-4`
  - **Clearance Command Center (Direct URL):** `https://one-atlas-lsgu.atlassian.net/jira/software/projects/FIN/apps/2bbf50aa-a1ea-4857-ba98-edeea3524e13/c98fd441-d871-4aef-8984-5bc8e85e8924`
  - **Confluence Audit Dossiers Space (`FIN`):** `https://one-atlas-lsgu.atlassian.net/wiki/spaces/FIN`
- **Developer Console (Enable 1-Click Share Link for Judges):** `https://developer.atlassian.com/console/myapps/2bbf50aa-a1ea-4857-ba98-edeea3524e13/manage/distribution`
- **Public GitHub Repo:** `https://github.com/Nicolas6879/clearance-forge`

---

## Judge Access & Instructions

- **Full judge guide (install, demo data, 5-minute test script, Rovo, MCP, offline seal check):** [`JUDGES_GUIDE.md`](./JUDGES_GUIDE.md)
- **Install link for judges:** <https://developer.atlassian.com/console/install/2bbf50aa-a1ea-4857-ba98-edeea3524e13?signature=AYABeA0kbRo8g00tbobhzfgnDoQAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucBZPhod9X8w0iTATCQZP1e4QAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDBqBZL8CJXYQnxykCAIBEIA79PAdkzDSpciq0ffhAF24cAH1GP2FnDGi4WYWmSFZep7PYolFb%2Bca2yb4eE%2BT1D9GF3jc8aNph6GaLSEAB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgH8qB5k9tVax1G0XEaDPQZhAAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMemlltNZs6yMEYT5iAgEQgDv26aqk5ZdKZ%2FKLTzDwDRCiZ%2BcpSGnhMzJ6rLZLkIQVGoOxdFGtkZzd8rJuDH2v4CgQgxmkhXSwIl9dzQAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEARmw6HjOewEr0T2WWL30t8YAAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAyJPZtZS%2FvqjUsImiECARCAO4H5AnYeNMiSH2zXF6y6PPGWUAWquv17DKnwdmsVmVXGPIH5ahxhghjG6qidfFiKmP%2Bu38m4ufzm2nsAAgAAAAAMAAAQAAAAAAAAAAAAAAAAAMHUjdRww5NsyHYsDcr37KT%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADIpRxOMMt3KFAfQQe83pA6q80LhRjbdCDcTCQ9%2Fl%2FJ8BlaXUZd8NSlSMGTA6J2UpXFqeuveXJzGUPAkJkae0PQS0ZM%3D&product=confluence&product=jira>
- **Prerequisites:** Jira + Confluence + Rovo on one site, a company-managed project, and two user accounts to test Separation of Duties.

---

## Copy-Paste Devpost Pitch

### Tagline (One-Sentence Pitch)
> Autonomous regulatory change-control gate for Jira & Confluence: verifies active specs & negation-checked Separation of Duties across Teamwork Graph, seals fork-proof quantum-safe `SHA3-256 + ML-DSA-65` attestations in Forge SQL, blocks drifted releases via `jira:workflowValidator`, and exposes release clearance via Rovo Agent, `rovo:skill`, and Atlassian MCP—100% *Runs on Atlassian*.

### Inspiration & What It Does
In **Financial Services (PCI-DSS v4.0 / SOC2 Type II)**, **Healthcare & Life Sciences (HIPAA / FDA 21 CFR Part 11)**, and **Regulated Operations (ISO-27001)**, teams cannot ship changes without verifiable traceability across Jira tickets, active published Confluence SOPs, and affirmative independent human sign-offs—and audit records must remain cryptographically verifiable for 7–15 years.

**CLEARANCE v4.0** operationalizes Atlassian's 2026 theme (*"Build with context. Ship with confidence"*) natively on Forge with **zero external data egress**:
1. **Verified Context Graph (`/gateway/api/graphql/twg` + Confluence REST v2):** Traces Jira issues to linked Confluence SOPs, live-verifies every page (`HTTP 200`, `status=current`, rejecting 404/broken links and generated Audit Dossiers), and enforces negation-aware **Separation of Duties** (`NOT approved / I reject` explicitly blocks release).
2. **Fork-Proof Quantum-Safe Forge SQL Ledger (`@forge/sql`):** Sequential per-project audit numbering (`#1, #2, #3…`) guarded by database `UNIQUE(project_key, seq_num)` & `UNIQUE(project_key, prev_hash)` constraints, signed with **NIST FIPS 202 `SHA3-256`** + **NIST FIPS 204 `ML-DSA-65`** (3,309-byte post-quantum signature; private key encrypted inside Forge `storage.setSecret()`), and verified against the site's pinned public key.
3. **Automatic Post-Seal Drift Detection (`avi:jira:updated:issue`) + Physical Release Gate (`jira:workflowValidator`):** Identity-invariant evidence hashing catches post-seal edits to description, due date, fix versions, components, or linked specs—automatically tagging Jira, posting a forensic comment, and blocking release transitions via `CLEARANCE Quantum-Safe Release Gate`.
4. **Rovo Agent + Reusable `rovo:skill` + Atlassian MCP (`rovo:mcp`):** Exposes 5 native Forge actions to Rovo Chat, enterprise Rovo Agents, and external MCP clients.
5. **1-Click Offline-Verifiable Confluence Audit Dossier:** Routes dossiers to the configured/matching compliance space, version-bumps cleanly (`v1 → v2`), and embeds the full `ML-DSA-65` public key, signature, and `node harness/verify-seal.mjs` command for independent offline verification.

---

## Verification Metrics (Synced with CI)

- `npm test`: **34/34** deterministic & adversarial security tests passing
- `npm run harness:manifest`: **14/14** Codegeist 2026 flagship checks passing
- `npm run harness:scenarios`: **6/6** Fintech / HealthTech / ISO-27001 / PQC Forgery / Post-Seal Drift scenarios passing
- `npm run harness:seal`: Independent offline NIST FIPS 204 `ML-DSA-65` verifier passing

### Scope Note (Teamwork Graph)

- The Teamwork Graph is consumed (`atlassianUserRecentlyViewed`) for context and suggestions only.
- The verdict is deterministic and computed over Jira data and Confluence REST v2 page checks (`HTTP 200`, `status = current`).

---

## 3-Minute Demo Video Plan (Record in Live Jira + Confluence + Rovo!)

1. **0:00–0:25 (Hook + Blocked Ticket & Negation Defense):** Open a Fintech Jira change missing an independent approval (or containing `"NOT approved"`) on `https://one-atlas-lsgu.atlassian.net`. Show **Clearance Readiness Gate** flagging **`BLOCKED`** with score capped at `<= 64/100` and rejecting sealing without `ADMINISTER_PROJECTS` + substantive rationale.
2. **0:25–1:05 (Real 2-User Separation of Duties → `APPROVED 100/100` & Sequential ML-DSA-65 Seal):** Show a 2nd independent reviewer approving the change with a verified Confluence SOP linked → score jumps to **`100/100 · APPROVED`**. Click **Seal (ML-DSA-65)** → live `#1` sequential `SHA3-256` + `NIST FIPS 204 ML-DSA-65` seal recorded in **Forge SQL**.
3. **1:05–1:45 (Offline-Verifiable Confluence Audit Dossier + Post-Seal Drift + Physical Workflow Block):** Click **Publish Dossier** → open the generated Confluence page in the compliance space showing the 6-control scorecard + expandable full ML-DSA-65 offline verify command. Edit the Jira ticket description or Fix Version → watch **CLEARANCE automatically tag `clearance-drift-detected`, post `[CLEARANCE DRIFT ALERT]`, show the amber drift banner, and block the `Done` workflow transition!**
4. **1:45–2:20 (Clearance Command Center):** Open **Clearance Command Center** → show Policy Pack switcher, Confluence Space selector, project-wide KPIs, and green **Forge SQL Quantum-Safe Ledger Integrity: VERIFIED (`ML-DSA-65 FIPS 204`)** banner with contiguous `#1, #2, #3` records.
5. **2:20–2:45 (25-second MCP demo):** Show an external MCP client or Rovo Studio calling `check-release-clearance` on `FIN-4` and returning `APPROVED 100/100`.
