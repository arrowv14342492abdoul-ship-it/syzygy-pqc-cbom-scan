# `@syzygy-pqc/cbom-scan`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fcbom-scan?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/cbom-scan)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=cbom-scan&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

Zero-dependency **Post-Quantum Cryptography (PQC) Cryptographic Bill of Materials (CBOM)** scanner (`v1.1.0`) emitting strict schema-valid **CycloneDX 1.6** JSON and **OASIS SARIF 2.1.0** for **NSA CNSA 2.0**, **NIST FIPS 203/204/205**, **EU DORA**, **EU CRA**, and **NIS2** compliance pipelines.

Engineered by **Syzygy Holdings B.V.** (Netherlands / EU) and independent standalone **Syzygy Defense, Inc.** (Delaware, USA).

## Features

- **Zero Runtime Dependencies**: Pure Node.js 22+ ESM CLI + programmatic library (`import { scanDirectory, buildCycloneDx16Cbom, buildSarif210 } from '@syzygy-pqc/cbom-scan'`).
- **Strict CycloneDX 1.6 CBOM Output**: Zero non-standard root keys (`metadata.properties` carries audit metrics), accurate per-parameter OIDs (`RSA-1024/2048/3072/4096`, `ECDSA P-256/P-384/secp256k1`, all 12 NIST FIPS 205 `SLH-DSA` OIDs, `HSS-LMS` vs `XMSS`, `SHA-384` NIST Level 3, and IANA `0x11EC` TLS NamedGroup for `X25519MLKEM768`).
- **Native OASIS SARIF 2.1.0 Export**: `--format sarif` / `--sarif` emits valid SARIF 2.1.0 ready for GitHub Code Scanning.
- **Real X.509 PEM Inspection**: Parses `-----BEGIN CERTIFICATE-----` blocks natively via `crypto.X509Certificate` and emits CycloneDX 1.6 `assetType: "certificate"` components.
- **Comment-Stripping & `--ignore`**: Strips code comments by default to suppress documentation false positives.
- **OpenSSL 3.5+ Runtime Audit & RFC 1123 Validated TLS 1.3 Probe**: Detects local OpenSSL PQC providers and optionally probes live endpoints for `X25519MLKEM768`.

## Installation & Usage

Install via `yarn`:

```bash
yarn add --dev @syzygy-pqc/cbom-scan
yarn syzygy-cbom-scan --dir ./src --out ./cbom-cyclonedx-1.6.json
yarn syzygy-cbom-scan --dir ./src --format sarif --out ./pqc-findings.sarif.json
yarn syzygy-cbom-scan --dir ./src --tls cloudflare.com:443 --out ./cbom-tls.json
yarn syzygy-cbom-scan selftest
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
      - uses: arrowv14342492abdoul-ship-it/syzygy-pqc-cbom-scan@v1.1.0
        with:
          directory: src
          format: cyclonedx
          output: cbom-cyclonedx-1.6.json
```

## License

Apache-2.0 — Copyright © 2026 Syzygy Holdings B.V. (Netherlands · Standalone EU Entity). See [LICENSE](./LICENSE) and [SECURITY.md](./SECURITY.md).

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, Programmatic SDK, GitHub Actions, CycloneDX 1.6 & SARIF 2.1.0 | **€0 Forever** | `yarn add --dev @syzygy-pqc/cbom-scan` |
| **PLG Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` (`syz-pqc-radar-mtc-starter-mo`, 100% credit-forward) | **€349/mo (€3,490/yr)** | [Start PLG / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=cbom-scan&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Commercial Pro (`syzygy-cbom-scan-pro`)** | Continuous CI/CD CBOM fleet + OpenSSL 3.5.10 remediation | **€4,800/mo** | [SYZ-PAY-OS Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&sku=syzygy-cbom-scan-pro) |
| **Enterprise Suite (`crypto-v2-suite`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=cbom-scan&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/cbom-scan`) | **Micro-metered** | [`cbom-scan`](https://syzygy-pqc.eu/api/x402/invoke/cbom-scan) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
