# `@syzygy-pqc/cbom-scan`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fcbom-scan?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/cbom-scan)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=cbom-scan&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

Zero-dependency **Post-Quantum Cryptography (PQC) Cryptographic Bill of Materials (CBOM)** scanner emitting valid **CycloneDX 1.6** JSON for **NSA CNSA 2.0**, **NIST FIPS 203/204/205**, **EU DORA**, and **NIS2** compliance pipelines.

Developed by **Syzygy Holdings B.V.** (Netherlands / EU) and **Syzygy Defense, Inc.** (Delaware, USA).

## Features

- **Zero Runtime Dependencies**: Runs natively on Node.js 20/22+ with zero third-party supply-chain exposure.
- **Valid CycloneDX 1.6 CBOM Output**: Emits `bomFormat: "CycloneDX"`, `specVersion: "1.6"`, standardized `cryptoProperties.algorithmProperties`, OIDs, `nistQuantumSecurityLevel`, and file/line `evidence.occurrences`.
- **OpenSSL 3.5+ PQC Runtime Audit**: Detects local OpenSSL versions (including OpenSSL 3.5.10) and probes native `ML-KEM-1024` (FIPS 203), `X25519MLKEM768`, `ML-DSA-87` (FIPS 204), and `SLH-DSA` (FIPS 205) support.
- **Optional Live TLS 1.3 Hybrid Probe**: `--tls host:443` checks whether a live endpoint negotiates `X25519MLKEM768` against Harvest-Now-Decrypt-Later (HNDL) threats.
- **GitHub Action Ready**: Includes composite `action.yml` with Node 24 compatible execution.

## Installation & Usage

Install via `yarn` (recommended):

```bash
yarn add --dev @syzygy-pqc/cbom-scan
yarn syzygy-cbom-scan --dir ./src --out ./cbom-cyclonedx-1.6.json
```

Or run directly with Node.js:

```bash
node bin/syzygy-cbom-scan.mjs --dir ./src --out /tmp/cbom_test.json
```

With live TLS 1.3 `X25519MLKEM768` endpoint probe:

```bash
node bin/syzygy-cbom-scan.mjs --dir ./src --tls cloudflare.com:443 --out /tmp/cbom_tls.json
```

## GitHub Actions Example

```yaml
jobs:
  pqc-cbom:
    runs-on: ubuntu-latest
    env:
      FORCE_JAVASCRIPT_ACTIONS_TO_NODE24: true
    steps:
      - uses: actions/checkout@v4
      - uses: syzygy-pqc/syzygy-pqc-cbom-scan@v1
        with:
          directory: src
          output: cbom-cyclonedx-1.6.json
```

## License

Apache-2.0 — Copyright © 2026 Syzygy Holdings B.V. & Syzygy Defense, Inc.

## Enterprise Pro & Autonomous AI-Agent (x402) Metering

- **Commercial Pro License (€1,950/mo)**: Instant SYZ-PAY-OS self-serve checkout (`skuId: syzygy-cbom-scan-pro`) via `https://syzygy-pqc.eu/api/pay/checkout?sku=syzygy-cbom-scan-pro` (billed via Standalone EU Entity **Syzygy Holdings B.V.**).
- **Autonomous AI-Agent Pay-Per-Call (`x402`)**: Machine-readable MCP/REST catalog at `https://syzygy-pqc.eu/.well-known/x402.json` and metered execution at `POST https://syzygy-pqc.eu/api/x402/invoke/cbom-scan`.

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, SARIF / CycloneDX CBOM | **€0 Forever** | `yarn add @syzygy-pqc/cbom-scan` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €349/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=cbom-scan&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Enterprise Suite (`Crypto v2 + CBOM Enterprise`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=cbom-scan&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/cbom-scan`) | **Micro-metered** | [`cbom-scan`](https://syzygy-pqc.eu/api/x402/invoke/cbom-scan) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
