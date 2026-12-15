# CLEARANCE — Repository Engineering & Verification Contract

This file documents the invariants, architecture boundaries, and verification commands for **CLEARANCE** (`Clearance Regulatory Gate`, Atlassian Forge — Codegeist 2026).

## Architecture Invariants
1. **100% Runs on Atlassian (Zero External Egress):** Never add `permissions.external` or outbound network calls in `manifest.yml`. All computation, Teamwork Graph queries, Forge SQL storage, and NIST FIPS 204 `ML-DSA-65` signing run strictly inside Atlassian's Forge boundary.
2. **Forge SQL DDL vs DML:** Schema creation (`CREATE TABLE IF NOT EXISTS`) MUST use `sql.executeDDL(...)` (`/api/v1/execute/ddl`). Parameterized DML (`SELECT`, `INSERT`, `UPDATE`) MUST use `sql.prepare(...).bindParams(...).execute()`. Never interpolate user input into SQL strings.
3. **Canonical ADF Drift Integrity:** `computeEvidenceHash()` in `src/core/crypto.js` MUST serialize Jira ADF description objects and comments via `canonicalStringify()` (never `String(obj)`) so any single-character edit after sealing immediately triggers `DRIFT_DETECTED_POST_SEAL`.
4. **No Self-Validating Audit Dossiers:** Generated `[CLEARANCE Audit Dossier]` Confluence pages MUST be excluded from `CTRL-01` specification evidence in both `src/services/teamworkGraph.js` and `src/core/policies.js`.
5. **Honest Non-Compliant Exceptions:** Overriding a `BLOCKED` issue requires a rationale `>= 10` characters and is permanently stamped as `NON_COMPLIANT_EXCEPTION` (never `APPROVED`).
6. **ESM / Webpack Interop Safety:** Always safely unwrap `@forge/resolver`, `@forge/api`, and `@forge/sql` exports (`mod?.default || mod`) and maintain the `src/index.js` boot regression test.

## Mandatory Verification Before Deploy or PR
```bash
npm run verify
```
Runs:
- `npm test` — 15 deterministic unit & integration tests (incl. real NIST FIPS 204 `ML-DSA-65` signing/verification, 1-bit forgery detection, ADF drift, Forge SQL `executeDDL` guard, and idempotent Confluence upsert).
- `npm run harness:manifest` — 13 Codegeist 2026 flagship manifest & `SKILL.md` compliance checks.
- `npm run harness:scenarios` — 6 end-to-end regulated industry scenarios (Fintech PCI/SOC2, HealthTech HIPAA/FDA, ISO-27001, Tamper/Forgery, Post-Seal Drift).
