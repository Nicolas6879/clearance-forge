# Privacy Policy — Clearance Regulatory Gate

_Last updated: 2026-12-16_

Clearance Regulatory Gate ("the app") is an Atlassian Forge app built for Codegeist 2026. This page explains what data the app handles. It describes the app's actual behavior as implemented in this repository (`manifest.yml`, `src/`).

## Where the app runs

The app runs entirely on the Atlassian Forge platform ("Runs on Atlassian"). Its manifest declares **no external network permissions** (`permissions.external` is not used), so the app does not send customer data to the developer or to any third-party server.

## Data the app reads

To evaluate a change, the app reads, with the permissions of the user (or of the app for background checks), data from the Atlassian site where it is installed:

- Jira work item fields: summary, description, priority, due date, fix versions, components, labels, status, links, comments, and the creator, reporter and assignee.
- Confluence pages linked to a work item (title, status, version and a short text excerpt) to verify they exist and are current.
- Atlassian Teamwork Graph items related to the current user, to suggest related pages.

This data is processed in memory to compute a readiness verdict and is not copied to any system outside Atlassian.

## Data the app stores

Stored inside Atlassian-hosted Forge storage for your site (Forge SQL and Forge encrypted secret storage):

- **Attestation ledger:** issue key, project key, policy pack, score, verdict, a SHA3-256 evidence hash, a hash chain, an ML-DSA-65 signature and public key, the free-text rationale entered by the user, a timestamp, and the attester's display name and Atlassian account ID.
- **Drift events:** issue key and evidence hashes.
- **Project settings:** selected policy pack, selected Confluence space key, and the account ID of the administrator who changed them.
- **Signing key:** the site's ML-DSA-65 private key, in Forge encrypted secret storage. It is never displayed or exported.

The app does not keep the text of Jira descriptions or comments; it stores only hashes of that content.

## Data the app writes to your site

When used, the app can add the labels `clearance-sealed` / `clearance-drift-detected` and a drift alert comment to a Jira work item, create or update a Confluence "Audit Dossier" page, and add a Jira remote link to it. Dossier pages contain the verdict, controls, seal data and the attester name.

## Logs

Forge may provide the developer with operational logs (for example error messages and issue keys) when log sharing is enabled for the app in Atlassian Administration. The app does not intentionally log the contents of issues, comments or pages.

## Retention and deletion

Stored data remains in your site's Forge storage while the app is installed. Uninstalling the app removes its Forge-hosted data according to Atlassian's Forge data-handling policies. Audit dossier pages and Jira labels/comments created in your site are your content and remain until you delete them.

## Sharing

The app does not sell or share personal data. The only parties that process data are Atlassian (as the platform) and your own site administrators and users.

## Contact

Questions or requests: open an issue at https://github.com/Nicolas6879/clearance-forge/issues

## Changes

Changes to this policy are published in this repository and tracked in its git history.
