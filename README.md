# `@syzygy-pqc/cbom-scan`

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
