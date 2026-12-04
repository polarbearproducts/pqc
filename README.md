# PQC Preparedness Auditor

A technical cybersecurity platform for auditing internet-facing and internal corporate services for **Post-Quantum Cryptography (PQC)** readiness and **NSA CNSA 1.0 / 2.0** compliance.

Built with **Astro (SSR)**, **React**, and **Vanilla CSS**, with zero external crypto dependencies—designed to run either inside an internal corporate Docker network or hosted publicly on Vercel.

---

## Dashboard Usage Overview

Open the web UI (default **`http://localhost:4321`**) to access the interactive audit dashboard.

### 1. Top Status Cards
* **`LOCAL_BROWSER_STATUS`:** Inspects the browser you are using to access the dashboard and reports whether it supports post-quantum hybrid TLS key exchange (`X25519MLKEM768`) by default (e.g., Chrome/Edge 131+, Firefox 132+).
* **`AUDIT_MATRIX`:** Quick reference of the TLS 1.3, PQC hybrid, and NSA CNSA 1.0/2.0 checks performed during scans.

### 2. Single Target Mode (`SINGLE TARGET`)
Select a **Protocol**, enter a target **Hostname / IP / Domain**, adjust the **Network Port** if your service uses a non-standard port (e.g., `8080`, `8443`, `25`, `2121`), and click the **RUN ... AUDIT** button.

| Protocol Option | Default Port | What It Tests & When to Use It |
| :--- | :---: | :--- |
| **`TLS / HTTPS (:443)`** | `443` | Connects over TLS, enumerates supported TLS versions (`1.0`–`1.3`) and key exchange groups (`MLKEM1024`, `SecP384r1MLKEM1024`, `X25519MLKEM768`, `secp384r1`, `X25519`, `prime256v1`, etc.), and inspects the X.509 certificate chain. Use for websites, APIs, and internal web apps. |
| **`DoT (:853)`** | `853` | Audits **DNS-over-TLS** transport encryption to a DNS resolver (e.g., `1.1.1.1`, `dns.quad9.net`, or an internal DoT resolver). |
| **`DoH (:443)`** | `443` | Audits **DNS-over-HTTPS** transport encryption to a DoH resolver (e.g., `cloudflare-dns.com`, `dns.google`). |
| **`DNSSEC (:53)`** | `53` | Queries `DNSKEY` (KSK/ZSK + RSA modulus bit lengths), parent `DS` digests, `RRSIG` expiration/algorithms, and the `AD` (Authenticated Data) chain-of-trust flag. Reveals an optional **`DNS_RESOLVER (OPT)`** field—leave blank to use the host's system resolver (with automatic DoH fallback if UDP/53 is blocked), or enter an internal corporate DNS server IP. |
| **`FTPS Explicit (:21)`** | `21` | Connects to FTP and upgrades via `AUTH TLS` (`-starttls ftp`), then runs the full TLS/PQC/CNSA audit. |
| **`FTPS Implicit (:990)`** | `990` | Connects directly over implicit TLS on port `990` and runs the full TLS/PQC/CNSA audit. |
| **`SMTP STARTTLS (:587)`** | `587` | Connects to SMTP (`220` → `EHLO` → `STARTTLS`), upgrades to TLS (`-starttls smtp`), and audits the mail relay. Change port to `25` for server-to-server MX relays. |
| **`SMTPS Implicit (:465)`** | `465` | Connects directly over implicit TLS on port `465` and audits the mail server. |
| **`SSH-2 (:22)`** | `22` | Performs a non-destructive RFC 4253 banner + `SSH_MSG_KEXINIT` read (never authenticates) to audit all advertised KEX, host key, cipher, and MAC algorithms. |

### 3. Multi-Site / CSV Batch Mode (`MULTI-SITE / CSV BATCH`)
Audit up to **50 targets** in parallel (4 concurrent workers):
* **Quick Paste:** Enter multiple hosts or URIs separated by commas or newlines (e.g., `cloudflare.com, github.com:22, internal.corp:8443`). URI schemes like `ssh://`, `dnssec://`, `dot://`, `doh://`, `ftps://`, `smtp://`, and `smtps://` are automatically recognized.
* **CSV Upload:** Click **`UPLOAD CSV FILE`** to import a `.csv` with columns `location,port,protocol,label` (click **`SAMPLE CSV`** to download a ready-to-edit template).
* **Inspect & Export:** The **`BATCH_AUDIT_RESULTS`** panel summarizes counts (`SCANNED`, `PQC / HYBRID`, `CNSA 2.0`, `CNSA 1.0`, `NON-CNSA`). Click any completed row to load its full detailed breakdown below, or click **`EXPORT CSV`** / **`EXPORT JSON`** to save a cryptographic inventory report.

### 4. Reading the Audit Report
Each detailed report displays two high-level badges (both include a `?` hover tooltip):
* **`PQC_READINESS`:**
  * **`QUANTUM READY`** — Both key establishment and authentication/certificates use post-quantum algorithms.
  * **`PQC HYBRID`** — Key establishment uses a PQC hybrid (e.g., `X25519MLKEM768`) to defend against *collect-today, decrypt-later*, while certificates/host keys remain classical.
  * **`CLASSIC ONLY`** — Uses only classical ECC/RSA/DH. (Note: even **CNSA 1.0** is classical, and **DNSSEC** is currently `CLASSIC ONLY` while IETF PQC DNSSEC standards are finalized.)
* **`Overall CNSA status`:** Uses a strict **weakest-link** rule across every inspected parameter:
  * **`CNSA 2.0`** — Meets NSA CNSA 2.0 (`TLSv1.3`, `ML-KEM-1024`, `ML-DSA-87`/`LMS`/`XMSS`, `AES-256-GCM` + `SHA-384/512`).
  * **`CNSA 1.0`** — Meets NSA CNSA 1.0 classical baseline (`P-384`/`P-521`, `RSA ≥ 3072`, `DH ≥ 3072`, `SHA-384/512`, `AES-256`).
  * **`NON-CNSA`** — One or more enabled protocols, key exchange groups, ciphers, or certificates use non-CNSA algorithms (e.g., `P-256`, `X25519`, `DSA`, `EdDSA`, `RSA < 3072`, `SHA-256`, `AES-128`, or sub-1024 `ML-KEM-768`).
* **Detailed Sections:**
  * `[1] TLS_HANDSHAKE_TELEMETRY` & `[2] REMEDIATION_ADVISORY`
  * `[3]` Protocol-specific breakdown: **TLS Version & Key Exchange Group Enumeration**, **DNSSEC Chain & Key Audit**, or **SSH `KEXINIT` Advertised Algorithms**
  * `[4] NSA_CNSA_1.0_/_2.0_POLICY_AUDIT` — Line-by-line pass/fail table with reasons
  * `[5] CERTIFICATE_CHAIN_AUDIT` — Per-certificate subject, issuer, key/signature algorithms, validity dates, and CNSA badges

---

## Containerized Deployment (Docker Quickstart)

The `Dockerfile` uses **`node:26-alpine`** (Alpine 3.24+ with **OpenSSL 3.5+**) so PQC key exchange groups (`MLKEM1024`, `SecP384r1MLKEM1024`, `X25519MLKEM768`) and `STARTTLS` probes work natively inside the container.

### 1. Run Pre-Built Image (GHCR) or Build Locally

**Option A — Pull pre-built multi-arch image (`linux/amd64` & `linux/arm64`) from [GitHub Container Registry](https://github.com/totalkit/pqc/pkgs/container/pqc):**
```bash
docker run -d --name pqc-preparedness-tester -p 4321:4321 ghcr.io/totalkit/pqc:latest
```

**Option B — Clone and build locally with Docker Compose:**
```bash
git clone https://github.com/totalkit/pqc.git
cd pqc
docker compose up --build -d
```
Open **`https://localhost:4321`** in your browser.

> **Built-in TLS 1.3 + PQC Encryption:** By default, the containerized server (`server.mjs`) serves **HTTPS (TLS 1.3, `TLS_AES_256_GCM_SHA384`, PQC hybrid KEX)** using an auto-generated self-signed **ECDSA P-384 + SHA-384** certificate (your browser will show a self-signed certificate warning—click *Proceed*).
> * **Strict CNSA-only KEX:** Set `TLS_STRICT_CNSA=true` to restrict key exchange to `SecP384r1MLKEM1024` / `MLKEM1024` / `secp384r1`.
> * **Bring Your Own Certificate (BYOC):** Mount your internal CA-signed cert/key and set `TLS_CERT_PATH` and `TLS_KEY_PATH`.
> * **Run Plaintext HTTP (behind external Ingress/proxy):** Set `DISABLE_TLS=true`.

Verify the OpenSSL version inside the running container:
```bash
docker exec pqc-preparedness-tester openssl version
```

Stop the container when finished:
```bash
docker compose down
```

### 2. Internal Corporate Networks & Split-Horizon DNS
When running inside a corporate network to scan internal hostnames or private DNSSEC zones:
* **Configure internal DNS resolvers in `docker-compose.yml`:** Add a `dns:` block under `pqc-tester` so the container resolves internal corporate domains and uses your internal resolvers by default:
  ```yaml
  services:
    pqc-tester:
      build:
        context: .
        dockerfile: Dockerfile
      container_name: pqc-preparedness-tester
      ports:
        - "4321:4321"
      dns:
        - 10.0.0.10   # Primary internal corporate DNS
        - 10.0.0.11   # Secondary internal corporate DNS
      environment:
        - NODE_ENV=production
        - HOST=0.0.0.0
        - PORT=4321
      restart: unless-stopped
  ```
* **Per-scan DNS override:** You can also enter any internal DNS server IP directly in the Dashboard's **`DNS_RESOLVER (OPT)`** input when running a `DNSSEC` audit.
* **Custom internal ports:** Use the **`NETWORK_PORT`** field (or `port` column in CSV batch uploads) to scan non-standard internal ports such as `8080`, `8443`, `2121`, or `2222`.

---

## Deploying to Vercel

`astro.config.mjs` automatically switches from `@astrojs/node` to `@astrojs/vercel` when `DEPLOY_PLATFORM=vercel` is set.

1. Push this repository to GitHub and import it into **Vercel**.
2. In **Project Settings → Environment Variables**, add:
   ```text
   DEPLOY_PLATFORM=vercel
   ```
3. Keep the default build command (`npm run build`) and deploy.

> **Note on Vercel vs. Docker:** On Vercel, serverless functions can audit **public internet** endpoints (and fall back to native Node TLS / DNS-over-HTTPS if the OpenSSL CLI or UDP/53 is unavailable). To audit **internal corporate endpoints** or guarantee full OpenSSL 3.5+ PQC group enumeration, run the **Docker container** on your internal network.

---

## Local Development & Testing

```bash
npm install
npm run dev          # Start dev server at http://localhost:4321
npm test             # Run all unit tests (CNSA, batch, SSH, DNSSEC, FTPS, SMTP)
npm run build        # Verify production SSR build
npm run mock:dnssec  # Optional local mock DNSSEC responder (udp://127.0.0.1:15353)
```

### Testing CNSA 1.0 DNSSEC Locally
Because most public domains use Algorithm 13 (`ECDSAP256SHA256`), you can test a passing **CNSA 1.0** DNSSEC zone locally:
1. Run `npm run mock:dnssec` (listens on `127.0.0.1:15353`).
2. In the Dashboard, choose **`DNSSEC (:53)`**, set **`DNS_RESOLVER (OPT)`** to `127.0.0.1`, set **`NETWORK_PORT`** to `15353`, and test `cnsa1.test.local`, `rsa4096.test.local`, `expired.test.local`, or `unsigned.test.local`.
