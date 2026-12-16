# CLEARANCE — Repository Engineering & Verification Contract

This file documents the invariants, architecture boundaries, and verification commands for **CLEARANCE** (`Clearance Regulatory Gate`, Atlassian Forge — Codegeist 2026).

## Architecture Invariants
1. **100% Runs on Atlassian (Zero External Egress):** Never add `permissions.external` or outbound network calls in `manifest.yml`. All computation, Teamwork Graph queries (`api.asUser().requestTeamworkGraph`), Forge SQL storage, and NIST FIPS 204 `ML-DSA-65` signing run strictly inside Atlassian's Forge boundary.
2. **Forge SQL DDL vs DML:** Schema creation (`CREATE TABLE IF NOT EXISTS`) MUST use `sql.executeDDL(...)` (`/api/v1/execute/ddl`). Parameterized DML (`SELECT`, `INSERT`, `UPDATE`) MUST use `sql.prepare(...).bindParams(...).execute()`. Never interpolate user input into SQL strings.
3. **Fork-Proof Sequential Ledger & Pinned PQC Key:** `clearance_attestations_v2` enforces `UNIQUE(project_key, seq_num)` and `UNIQUE(project_key, prev_hash)` so concurrent clicks never fork the chain. The site's ML-DSA-65 public key is atomically anchored in `clearance_site_keys` (`PRIMARY KEY`); never fall back silently to ephemeral in-memory keys in production.
4. **Canonical Identity-Invariant Drift Hashing:** `computeEvidenceHash()` in `src/core/crypto.js` serializes Jira ADF descriptions, comments, `duedate`, `fixVersions`, `components`, and verified Confluence specs identically for `asUser()` and `asApp()`, while excluding `status` transitions.
5. **No Self-Validating Audit Dossiers & Live Confluence v2 Verification:** Every linked Confluence specification MUST pass `GET /wiki/api/v2/pages/{pageId}` (`HTTP 200`, `status === "current"`), and generated `[CLEARANCE Audit Dossier]` pages are always excluded from `CTRL-01`.
6. **Role-Enforced Non-Compliant Exceptions:** Changing project policy (`saveProjectPolicy`) or overriding a `BLOCKED` gate requires Jira `ADMINISTER_PROJECTS` permission AND a substantive justification (`>= 15` characters, `>= 3` distinct words, `>= 6` unique characters), stamped as `NON_COMPLIANT_EXCEPTION` (blocked by default in `jira:workflowValidator`).
7. **Fail-Closed Ledger Reads & ESM/Webpack Interop:** Never swallow `getLatestAttestation` errors as `"Unsealed"`. Always safely unwrap `@forge/resolver`, `@forge/api`, and `@forge/sql` exports (`mod?.default || mod`).

## Mandatory Verification Before Deploy or PR
```bash
npm run verify
```
Runs:
- `npm test` — `35/35` deterministic & adversarial security tests (cross-clause negation, 404 specs, concurrent triple-click ledger safety, RBAC, PQC key anchoring, fail-closed SQL, offline record recomputation, XSS escaping).
- `npm run harness:manifest` — `14/14` Codegeist 2026 flagship manifest & `SKILL.md` compliance checks.
- `npm run harness:scenarios` — `6/6` end-to-end regulated industry scenarios (Fintech PCI/SOC2, HealthTech HIPAA/FDA, ISO-27001, Tamper/Forgery, Post-Seal Drift).
- `npm run harness:seal` — Independent offline zero-trust verifier (`SHA3-256` field recomputation + NIST FIPS 204 `ML-DSA-65` + pinned site key fingerprint).
