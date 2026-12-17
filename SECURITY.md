# Security policy

## Scope

This is a local test tool. It runs Docker containers with no network and does not scan third-party
systems. Relevant vulnerabilities include: a way for a crafted config or image output to escape the
test container or write outside the results directory, command injection through manifest fields,
the harness making unexpected network connections, and the redaction tool leaking data it claims to remove.

Not vulnerabilities: a gateway config that is weak or misconfigured, or a verdict you disagree with
(open a normal issue). This tool does not claim any config is secure.

## How to report

1. Use GitHub's private vulnerability reporting: the **Security** tab of this repository, then
   **Report a vulnerability** (<https://github.com/ss1738/pq-gateway-harness/security/advisories/new>). Do not open a public issue with details of a suspected vulnerability.
   (Measured on 2026-12-17 UTC: private reporting is on.)

Include the harness version (`pq-gateway-harness --version`), what you did, what you expected and what
happened. A bundle from `pq-gateway-harness redact` is fine to attach; check it first, because redaction is
best effort.

## What to expect

This is a volunteer project. These are commitments, and a report that misses one is a bug in the process
that you are welcome to raise:

- **Acknowledgement within 7 days** of the report.
- **A status update within 14 days**: whether it is accepted as a vulnerability, and the plan or the reason
  if it is not. After that, updates when something changes.
- Reporters are credited in the release notes if they want it.

A fix date is not promised, because it depends on the issue.

## Supported versions

Security fixes are made in the **latest release only**. There are no back-ports while the project is
below 1.0.

| Version | Supported |
|---|---|
| 0.3.x, the current latest release line | Yes |
| Anything older, and unreleased commits on `main` | No |

Which gateway, OpenSSL client and Docker versions the tests cover is a separate question; see
[docs/supported-versions.md](docs/supported-versions.md). How releases are built and verified is in
[docs/releasing.md](docs/releasing.md).
