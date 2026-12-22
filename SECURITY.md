# Security Policy

## Supported Versions

Only the latest minor release of `easy-auth` (`@easy-auth/*`) receives security patches.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

- Report vulnerabilities privately through GitHub Security Advisories for this repository (or the maintainer security contact configured on the published repository).
- Include reproduction steps, affected package(s), and which invariant (`SEC-001` through `SEC-022` in `specs/05-security-and-scanner-readiness.md`) is violated.

## Automated Security Scanners

This repository is structured for automated security verification (including offline container builds and test suites). When reporting findings from automated scanners (CodeQL, Semgrep, OSV-Scanner, OpenAI Daybreak, Anthropic OSS Scanner), please attach the minimal reproduction test or diff.

## Out-of-Scope Configurations

The following explicitly opted-in insecure development flags are outside the production threat model:

- `allowInsecureLocalDev: true` / `ALLOW_INSECURE_LOCAL_WEBHOOK=true`
- Microsoft `tenantPolicy.mode: "multi-tenant-any"` combined with `requireVerifiedEmail: false`
- RBAC `allowWildcards: true` configured intentionally by the host application
