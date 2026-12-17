# Security

Tollgate runs beside your gateway, holds a Pontive secret key and decides every call to your API. A way to get a call allowed that should be refused, to charge a call to the wrong customer or not at all, to read the key, or to make Tollgate forward a header it should have removed is a security issue, not a bug report.

## Reporting a vulnerability

Report privately through GitHub: **Security → Report a vulnerability** on this repository. Please do not open a public issue.

Include the version, the gateway and its configuration, what an attacker sends or controls, and what Tollgate then allows or does. We aim to acknowledge reports within three working days.

## What protects this repository

- `main` is protected: every change goes through a reviewed pull request, CI must pass, and history cannot be rewritten.
- Images are published from this repository's own workflow, with build provenance and an SBOM attested through GitHub's OIDC.

For Pontive's services themselves (sign-in, the APIs, the MCP server) and the SDKs, use the same reporting channel on their repositories.
