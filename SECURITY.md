# Security Policy

## Supported Versions

Security updates are provided for the latest code on `main` and the most recent container image published to `ghcr.io/polarbearproducts/pqc:latest`.

| Version / Channel | Supported |
| :--- | :---: |
| `main` / `latest` (`0.1.x`) | :white_check_mark: |
| Older snapshots / tags | :x: |

---

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub Issues or Pull Requests.**

Instead, submit a private report using GitHub's Private Vulnerability Reporting:

* **Private Advisory Form:** https://github.com/polarbearproducts/pqc/security/advisories/new

When submitting a report, please include:
1. A clear description of the vulnerability and potential impact.
2. Steps to reproduce (or a minimal proof-of-concept).
3. Affected component(s) (e.g., `/api/scan`, `/api/batch-scan`, CSV parser, container image, or UI).
4. Any suggested remediation if known.

### Response & Disclosure Expectations
* **Initial acknowledgement:** Within **5 business days**.
* **Triage & fix:** We will investigate, confirm severity, and work on a patch in a private advisory branch.
* **Coordinated disclosure:** Once a fix is released, we will publish a GitHub Security Advisory (crediting the reporter if desired).

---

## Scope & Threat Model Notes

### In Scope
* **Command injection or argument injection** in backend scanning calls (e.g., OpenSSL CLI invocation).
* **Cross-Site Scripting (XSS)** or unsafe HTML/CSV handling in the dashboard or report exporter.
* **Denial-of-Service (DoS)** via malformed network responses, DNS/SSH packets, or CSV uploads.
* **Container & dependency vulnerabilities** in the published `node:26-alpine` Docker image.
* **Policy/parser bugs** that cause false-positive `CNSA 2.0`, `CNSA 1.0`, or `QUANTUM READY` verdicts.

### Deployment Considerations (Expected Behavior)
* **User-supplied network targets (SSRF):** Probing user-specified hostnames, IP addresses, and ports (including internal corporate networks when self-hosted) is intentional core functionality.
  * If you deploy this container inside a **corporate or private network**, restrict access using internal firewall rules, VPN, or an authenticating reverse proxy—**do not** expose an internal instance unauthenticated to the public internet.
* **Authorized testing only:** Only use this tool to audit systems and domains you own or have explicit authorization to test.
