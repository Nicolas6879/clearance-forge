# CLEARANCE — Judges Guide

This guide lets you install CLEARANCE on your own Atlassian site, create the demo data, and reproduce the results in about 5 minutes. It also covers the Rovo agent, the MCP server, and the offline cryptographic verifier.

App: **Clearance Regulatory Gate** (Forge app ID `ari:cloud:ecosystem::app/2bbf50aa-a1ea-4857-ba98-edeea3524e13`)
Repository: https://github.com/Nicolas6879/clearance-forge

Honest scope note: the Teamwork Graph enriches context and suggests related pages, but the verdict (BLOCKED / APPROVED, score) is deterministic and depends on verified Jira data and live Confluence REST v2 page checks.

---

## 1. Prerequisites

1. An Atlassian Cloud site with **Jira Software**, **Confluence**, and **Rovo** enabled. (A free Forge development site also works.)
2. A **company-managed** Jira Software project (key `FIN` in the examples). Team-managed projects do not support the `jira:workflowValidator` gate (see section 9).
3. **Two user accounts** on that site to test Separation of Duties:
   - Account A (the author): your admin account, used to create the change.
   - Account B (the reviewer): any other user with access to the project. It must be a different person than account A.
4. An API token for each account, if you use the demo seeder (section 3, option B). Create them at https://id.atlassian.com/manage-profile/security/api-tokens. Never commit tokens.
5. Permission to install apps on the site (Atlassian Administration).

---

## 2. Install

1. Open the install link:
   <https://developer.atlassian.com/console/install/2bbf50aa-a1ea-4857-ba98-edeea3524e13?signature=AYABeA0kbRo8g00tbobhzfgnDoQAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucBZPhod9X8w0iTATCQZP1e4QAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDBqBZL8CJXYQnxykCAIBEIA79PAdkzDSpciq0ffhAF24cAH1GP2FnDGi4WYWmSFZep7PYolFb%2Bca2yb4eE%2BT1D9GF3jc8aNph6GaLSEAB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgH8qB5k9tVax1G0XEaDPQZhAAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMemlltNZs6yMEYT5iAgEQgDv26aqk5ZdKZ%2FKLTzDwDRCiZ%2BcpSGnhMzJ6rLZLkIQVGoOxdFGtkZzd8rJuDH2v4CgQgxmkhXSwIl9dzQAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEARmw6HjOewEr0T2WWL30t8YAAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAyJPZtZS%2FvqjUsImiECARCAO4H5AnYeNMiSH2zXF6y6PPGWUAWquv17DKnwdmsVmVXGPIH5ahxhghjG6qidfFiKmP%2Bu38m4ufzm2nsAAgAAAAAMAAAQAAAAAAAAAAAAAAAAAMHUjdRww5NsyHYsDcr37KT%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADIpRxOMMt3KFAfQQe83pA6q80LhRjbdCDcTCQ9%2Fl%2FJ8BlaXUZd8NSlSMGTA6J2UpXFqeuveXJzGUPAkJkae0PQS0ZM%3D&product=confluence&product=jira>
2. Choose your site and approve the requested scopes.
3. Confirm the app appears under **Apps** in the Jira project sidebar and in the Jira issue panel.

The author's own demo site (`one-atlas-lsgu.atlassian.net`, project `FIN`, Confluence space `FIN`) is private and not open to judges. Install the app on your own Atlassian site with the link above and create the demo data with the seed script below.

---

## 3. Create the demo data

Pick option A or option B. Both create the same four tickets and the SOP page.

### Option A — Manual (no tokens needed)

1. In Confluence space `FIN`, create a **current** (published) page titled exactly:
   `SOP-42 PCI Tokenization Vault Spec`
2. In Jira project `FIN`, create four issues of type Task:

| Issue | Summary (suggested) | Description | Link / comment |
| :--- | :--- | :--- | :--- |
| FIN-1 | Hotfix without spec or approval | `Hotfix. No Confluence spec linked. No independent approval.` | None |
| FIN-2 | Author self-approves change | `Risk assessment: High PCI-DSS v4.0 tokenization scope. Rollback plan: disable vault_rotation_v4 feature flag and revert Helm release. All CI green and UAT passed.` | Remote link to SOP-42. Comment by account A (the author): `Approved by myself, LGTM!` |
| FIN-3 | Change with explicit rejection | `Change with an explicit rejection comment.` | Comment by account A: `NOT approved. I reject this change until rollback and tests pass.` |
| FIN-4 | Tokenization vault v4 HSM rotation | See the text below | Remote link to SOP-42. Comment by account B (a different user): `Approved for production release, no blockers.` |

FIN-4 description (copy exactly):

```
Risk assessment: High PCI-DSS v4.0 tokenization impact. Rollback plan: toggle vault_v4_hsm_rotation feature flag off and revert Kubernetes Helm release v4.2. All automated CI green, regression passed, and UAT signed.
```

To add a remote link: on the issue, open **Links** (or the `...` menu) and add a web link pointing to the SOP-42 Confluence page URL. The link must point to the current page, not a draft.

### Option B — Script (`harness/seed-demo.mjs`)

The script uses Node 22 and has no npm dependencies. It runs in **dry-run mode by default**, which prints the plan and makes no network calls.

```bash
git clone https://github.com/Nicolas6879/clearance-forge
cd clearance-forge
npm ci

# 1. Preview (no network, no writes)
node harness/seed-demo.mjs --dry-run

# 2. Apply, with environment variables set in your shell (never in the repo)
export JIRA_BASE_URL=https://<your-site>.atlassian.net
export JIRA_EMAIL=<account A email>
export JIRA_API_TOKEN=<account A API token>
export PROJECT_KEY=FIN
export CONFLUENCE_SPACE_ID=<numeric id of Confluence space FIN>
export JIRA_EMAIL_2=<account B email>          # optional, for the second reviewer
export JIRA_API_TOKEN_2=<account B API token>  # optional
node harness/seed-demo.mjs --apply
```

Or use `npm run seed:demo -- --dry-run` / `npm run seed:demo -- --apply`.

What `--apply` does:
- Creates the SOP-42 Confluence page in `CONFLUENCE_SPACE_ID`.
- Creates FIN-1..FIN-4 with the descriptions above.
- Adds the SOP remote link to FIN-2 and FIN-4.
- Adds the comments: author on FIN-2 and FIN-3, second reviewer on FIN-4.
- If the second reviewer is not configured, it prints a manual step: ask a different user to comment `Approved for production release, no blockers.` on FIN-4.
- If `JIRA_EMAIL_2` resolves to the same user as `JIRA_EMAIL`, it stops with an error.

Jira assigns issue keys. On a fresh `FIN` project they will be FIN-1..FIN-4. If the script warns that the keys differ, the expected results below will not match.

---

## 4. Five-minute test script

Open each issue in the project and look at the **Clearance Readiness Gate** issue panel.

| Step | Action | Expected result |
| :---: | :--- | :--- |
| 1 | Open **FIN-1** | Panel shows **BLOCKED 18/100**. No spec and no approval. |
| 2 | Open **FIN-2** | Panel shows **BLOCKED 64/100**. Raw score 78 is capped at 64 by `CTRL-02` (Separation of Duties: the author approved their own change). |
| 3 | Open **FIN-3** | Panel shows **BLOCKED 18/100**. The rejection comment ("NOT approved. I reject...") revokes the approval. |
| 4 | Open **FIN-4** | Panel shows **APPROVED 100/100**. The approver is a different user, SOP-42 is verified, and rollback, CI, and risk are described. Seal it in step 5. |
| 5 | On FIN-4, click **Seal (ML-DSA-65)** | A new record is written to Forge SQL with a `SHA3-256` hash and an `ML-DSA-65` signature. On a fresh ledger it is sequence `#1`. |
| 6 | On FIN-4, click **Publish Dossier** | A Confluence Audit Dossier page is created in space `FIN`. It contains the 6-control scorecard and an expandable offline verification command. |
| 7 | Edit the FIN-4 description (add a word), then reopen the issue | Drift is detected: the panel shows **DRIFT DETECTED POST SEAL** and **RE-SEAL REQUIRED**. CLEARANCE adds the `clearance-drift-detected` label and posts a `[CLEARANCE DRIFT ALERT]` comment. |
| 8 | Open the **Clearance Command Center** project page (project sidebar) | Shows the policy pack switcher, the Confluence space selector, project KPIs, and the ledger banner **Forge SQL Quantum-Safe Ledger Integrity: VERIFIED (ML-DSA-65 FIPS 204)** with contiguous records. |

Undo your edit in step 7 if you want to re-run the test.

---

## 5. Enable the workflow gate (optional, recommended)

The `CLEARANCE Quantum-Safe Release Gate` is a `jira:workflowValidator`. A project administrator must attach it to a transition.

1. The project must be **company-managed**.
2. Open **Project settings > Workflows** and click **Edit** on the release workflow.
3. Select the release transition (for example, **In Review → Done**).
4. Click **Validators > Add validator > CLEARANCE Quantum-Safe Release Gate**.
5. Publish the workflow.

Expected result: an unsealed, drifted (`DRIFT_DETECTED_POST_SEAL`), or non-compliant transition is rejected by Jira. Try moving FIN-2 or FIN-1 to Done and see the rejection. FIN-4 should pass once it is sealed and unchanged.

---

## 6. Try the Rovo agent

The agent is **Clearance Auditor**. Open Rovo Chat, select **Clearance Auditor**, and send these prompts exactly.

> Note: you will see **two** agents named "Clearance Auditor" (different icons, same app and description). This is expected: Forge registers the agent once per product installation (Jira and Confluence). Either one works and both call the same actions.

1. `Check release clearance for FIN-4 and explain the score.`
2. `Check release clearance for FIN-2. Why is it blocked?`
3. `Trace the context graph for FIN-4 and tell me whether the approver is independent of the author.`

Expected: prompt 1 returns APPROVED 100/100. Prompt 2 returns BLOCKED 64/100 with `CTRL-02` as the cap. Prompt 3 returns the approver and author, with the Teamwork Graph context and the verified Confluence link. The agent uses the `check-release-clearance` and `trace-context-graph` actions.

---

## 7. Try the MCP server

The MCP server is `clearance-mcp-server` (`rovo:mcp`). It exposes 5 tools:

| Tool | Type | Purpose |
| :--- | :--- | :--- |
| `check-release-clearance` | read | Full 6-control evaluation with Confluence v2 verification and drift check |
| `trace-context-graph` | read | Teamwork Graph plus verified Jira and Confluence links |
| `record-audit-attestation` | write | Appends a sealed record to the Forge SQL ledger |
| `generate-compliance-dossier` | write | Creates or updates the Confluence Audit Dossier |
| `list-project-readiness` | read | Lists readiness for recent issues and verifies the ledger chain |

**Step 1 (site admin, required).** External MCP access is **off by default**. A site administrator must enable it per installation:
Atlassian Administration > Apps > Sites > `<your site>` > Connected apps > search **Clearance** > expand it > **View app details** of the Jira installation > scroll to **TOOLS** > **Expose tools to MCP-compatible apps** > **Enable tools** > confirm. The status changes from `Disabled` to `Enabled`.

**Step 2 (client).** Endpoint for this installation:
`https://mcp.atlassian.com/forge/2bbf50aa-a1ea-4857-ba98-edeea3524e13`

This is a remote MCP client endpoint that uses OAuth 2.1. You choose the site during sign-in.

Example configuration for a remote MCP client (adapt to your client's format):

```json
{
  "mcpServers": {
    "clearance": {
      "type": "http",
      "url": "https://mcp.atlassian.com/forge/2bbf50aa-a1ea-4857-ba98-edeea3524e13"
    }
  }
}
```

**Step 3 (test).** Ask the client to call `check-release-clearance` with the issue key `FIN-4`. Expected: APPROVED 100/100 with the six controls passing. Then call it for `FIN-2`: BLOCKED 64/100 (raw 78, capped by CTRL-02), or for `FIN-1`: BLOCKED 18/100. These match the Jira panel.

**Known limitation: seal state through MCP.** Forge SQL creates one database per app installation, and your site has two installations (Jira and Confluence). In our own tests, calls through the MCP endpoint ran in the **Confluence** installation, which has its own empty ledger. As a result:

- The verdict, score, controls and evidence hash are correct and identical to the Jira panel.
- The seal state is not: `drift.status` can read `UNSEALED`, `list-project-readiness` can report `chainIntegrity.reason: EMPTY_LEDGER`, and `siteKeyFingerprint` differs from the Jira panel. When the ticket carries a `clearance-sealed` label, the response adds a `ledgerHint` that says so and points you to the Jira panel. The label is a hint, not proof: it never changes the verdict or the workflow gate.
- Verify seals and the ledger chain in the Jira panel, the Command Center, or with the offline verifier (section 8), not through MCP.
- Do not use the write tools (`record-audit-attestation`, `generate-compliance-dossier`) through MCP for the demo: a seal written there would go to a different ledger from the one the Jira panel and the workflow validator read. Seal from the Jira issue panel.


Quick liveness check without any client (the endpoint must answer `401` with an OAuth `WWW-Authenticate` header and `invalid_token`; that proves the MCP server is up and requires OAuth 2.1):

```bash
curl -i -X POST https://mcp.atlassian.com/forge/2bbf50aa-a1ea-4857-ba98-edeea3524e13 \
  -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"probe","version":"0"}}}'
```

Claude Code example (then authorize through `/mcp`):

```bash
claude mcp add --transport http clearance-forge https://mcp.atlassian.com/forge/2bbf50aa-a1ea-4857-ba98-edeea3524e13
```

If the tools do not appear, the admin step (Step 1) is missing or the client has not finished OAuth. If you can, enable the tools on both installations (Jira and Confluence) so the client works whichever one it reaches.

---

## 8. Verify the cryptographic seal offline

Every published dossier embeds the `ML-DSA-65` public key, the signature, and a ready-to-run command. You can verify it with no Atlassian access.

```bash
git clone https://github.com/Nicolas6879/clearance-forge
cd clearance-forge
npm ci
node harness/verify-seal.mjs --record-b64 <base64 of the dossier record JSON> --pinned-fp <fingerprint>
```

- Copy the full command from the **Confluence Audit Dossier** page (the expandable macro). It already contains the record and the fingerprint.
- Expected output: the script prints the verification result and exits `0`. For reference, `npm run harness:seal` (a self-contained demo record, not a live one) prints:

```
Algorithm   : ML-DSA-65 (NIST FIPS 204)
PublicKey   : 1952 bytes | Signature: 3309 bytes
[PASS] Full record hash recomputation + ML-DSA-65 + pinned FP : true
[PASS] Tampered field (score 100->99) rejected offline        : true
[PASS] Rogue/unpinned site public key rejected offline        : true
```

  With `--record-b64` on a real dossier it prints a JSON object with `"valid": true`.
- Run the full local suite with `npm run verify`. It runs tests, manifest checks, the 6 scenarios, and the offline verifier. No network or credentials are needed.

---

## 9. Troubleshooting

| Symptom | Cause and fix |
| :--- | :--- |
| Issue panel is empty or missing | The app is not installed on this site, or the panel is not visible in this project. Reinstall via the install link, reload the issue, and check that you have Browse permission. |
| Panel shows a Teamwork Graph warning | TWG is an enrichment source. If it returns an error, CLEARANCE says so and still computes the verdict from Jira and Confluence REST v2. This is expected, not a failure of the gate. |
| FIN-4 is not APPROVED | Check that the approver is a different user from the author and assignee, that the SOP remote link points to a **current** Confluence page (not a draft or 404), and that the description includes rollback, CI, and risk text. |
| Workflow validator is not offered | The project is team-managed. Create a company-managed project and move the workflow there. |
| `seed-demo.mjs` reports missing variables | Set the variables listed in the message. Run `--dry-run` first. Do not paste tokens into the repo. |
| `seed-demo.mjs --apply` fails on the Confluence page | The page title `SOP-42 PCI Tokenization Vault Spec` may already exist in the space. Delete the old page or use another space, then retry. |
| MCP tools are not listed | A site admin has not enabled the tools (section 7, Step 1), or the OAuth sign-in was not completed. |
| Seal verification fails | Make sure you copied the full record and fingerprint from the same dossier version. Each dossier version has its own record. |
