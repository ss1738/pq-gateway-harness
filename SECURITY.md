# Security policy

## Scope

This is a local test tool. It runs Docker containers with no network and does not scan third-party
systems. Relevant vulnerabilities include: a way for a crafted config or image output to escape the
test container or write outside the results directory, command injection through manifest fields,
the harness making unexpected network connections, and the redaction tool leaking data it claims to remove.

Not vulnerabilities: a gateway config that is weak or misconfigured, or a verdict you disagree with
(open a normal issue). This tool does not claim any config is secure.

## Reporting

Please use GitHub's private vulnerability reporting on this repository (Security tab, "Report a
vulnerability"). Do not open a public issue for a suspected vulnerability.

We aim to acknowledge a report within 5 working days and to share an assessment or fix plan within
30 days. This is a volunteer project; those are goals, not guarantees. We will credit reporters who want it.

## Supported versions

Only the latest release.
