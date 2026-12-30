#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif') || a.startsWith('--format=cyclonedx'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({ pkgSlug: 'cbom-scan', starterSkuId: 'syz-pqc-radar-mtc-starter-mo', cliffSlug: 'cnsa2-cra-nis2-jan1', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/cbom-scan v1.1.0 — Standalone Zero-Dependency PQC CBOM Scanner CLI
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  TOOL_VERSION,
  buildCycloneDx16Cbom,
  buildSarif210,
  detectOpenSsl,
  probeTlsTarget,
  scanDirectory,
} from '../src/index.mjs';

export function parseArgs(argv) {
  const args = argv.slice(2);
  const opts = {
    selftest: false,
    dir: '.',
    out: null,
    summaryOut: null,
    tls: null,
    openssl: null,
    format: 'cyclonedx',
    ignore: [],
    includeComments: false,
    failOnQuantumVulnerable: false,
    quiet: false,
    help: false,
    version: false,
  };

  const readVal = (flag, i) => {
    if (args[i].includes('=')) return { val: args[i].slice(args[i].indexOf('=') + 1), next: i };
    if (i + 1 >= args.length || args[i + 1].startsWith('--')) {
      throw new Error(`Missing value for ${flag}`);
    }
    return { val: args[i + 1], next: i + 1 };
  };

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === 'selftest') opts.selftest = true;
    else if (arg === '--dir' || arg === '-d' || arg.startsWith('--dir=')) {
      const r = readVal('--dir', i);
      opts.dir = r.val;
      i = r.next;
    } else if (arg === '--out' || arg === '-o' || arg.startsWith('--out=')) {
      const r = readVal('--out', i);
      opts.out = r.val;
      i = r.next;
    } else if (arg === '--summary-out' || arg.startsWith('--summary-out=')) {
      const r = readVal('--summary-out', i);
      opts.summaryOut = r.val;
      i = r.next;
    } else if (arg === '--tls' || arg.startsWith('--tls=')) {
      const r = readVal('--tls', i);
      opts.tls = r.val;
      i = r.next;
    } else if (arg === '--openssl' || arg.startsWith('--openssl=')) {
      const r = readVal('--openssl', i);
      opts.openssl = r.val;
      i = r.next;
    } else if (arg === '--format' || arg.startsWith('--format=')) {
      const r = readVal('--format', i);
      opts.format = r.val.toLowerCase();
      i = r.next;
    } else if (arg === '--sarif') {
      opts.format = 'sarif';
    } else if (arg === '--json') {
      opts.format = 'cyclonedx';
    } else if (arg === '--ignore' || arg.startsWith('--ignore=')) {
      const r = readVal('--ignore', i);
      opts.ignore.push(...r.val.split(',').map((s) => s.trim()).filter(Boolean));
      i = r.next;
    } else if (arg === '--include-comments') {
      opts.includeComments = true;
    } else if (arg === '--fail-on-quantum-vulnerable') {
      opts.failOnQuantumVulnerable = true;
    } else if (arg === '--quiet' || arg === '-q') {
      opts.quiet = true;
    } else if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg === '--version' || arg === '-v') {
      opts.version = true;
    } else if (arg === '--license' || arg.startsWith('--license=') || arg === '--crl' || arg.startsWith('--crl=')) {
      if (!arg.includes('=')) i += 1;
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  if (!['cyclonedx', 'sarif', 'summary'].includes(opts.format)) {
    throw new Error(`Unsupported --format '${opts.format}'. Supported: cyclonedx | sarif | summary`);
  }
  return opts;
}

function runSelftest() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-cbom-selftest-'));
  try {
    fs.writeFileSync(
      path.join(tmpDir, 'sample.ts'),
      'export const kem = "ML-KEM-1024";\nexport const sig = "ML-DSA-87";\nexport const legacy = "RSA-2048";\n',
    );
    const opensslInfo = detectOpenSsl(null);
    const scan = scanDirectory(tmpDir);
    const { cbom, summary } = buildCycloneDx16Cbom({ ...scan, opensslInfo, tlsProbe: null });
    const sarif = buildSarif210({ findings: scan.findings, summary });
    if (cbom.bomFormat !== 'CycloneDX' || cbom.specVersion !== '1.6' || 'syzygyAuditSummary' in cbom) {
      throw new Error('CycloneDX 1.6 strict schema selftest failed');
    }
    if (sarif.version !== '2.1.0' || sarif.runs[0].results.length < 1) {
      throw new Error('SARIF 2.1.0 selftest failed');
    }
    console.log(
      JSON.stringify(
        {
          selftest: 'PASS',
          version: TOOL_VERSION,
          cyclonedxSchemaStrict: true,
          sarif210Results: sarif.runs[0].results.length,
          quantumReadinessScore: summary.quantumReadinessScore,
          opensslVersion: opensslInfo.version,
        },
        null,
        2,
      ),
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function main() {
  const opts = parseArgs(process.argv);
  if (opts.version) {
    console.log(`@syzygy-pqc/cbom-scan v${TOOL_VERSION}`);
    process.exit(0);
  }
  if (opts.help) {
    console.log(`@syzygy-pqc/cbom-scan v${TOOL_VERSION} — Strict CycloneDX 1.6 & SARIF 2.1.0 PQC CBOM Scanner

Usage:
  syzygy-cbom-scan --dir <path> [--out <file>] [--format cyclonedx|sarif|summary] [--ignore <glob>] [--tls <host:443>] [--fail-on-quantum-vulnerable]
  syzygy-cbom-scan selftest

Options:
  -d, --dir <path>                  Directory to scan (default: .)
  -o, --out <file>                  Write CycloneDX 1.6 or SARIF 2.1.0 JSON to file
  --summary-out <file>              Write standalone audit summary JSON separately
  --format <cyclonedx|sarif|summary> Output format (default: cyclonedx; alias: --sarif)
  --ignore <pattern[,pattern]>      Exclude files/directories (repeatable or comma-separated)
  --include-comments                Include source comments in static scan (default: stripped)
  --tls <host[:port]>               Run optional RFC 1123 validated TLS 1.3 X25519MLKEM768 probe
  --openssl <path>                  Explicit OpenSSL 3.5+ binary path
  --fail-on-quantum-vulnerable      Exit 2 if quantum-vulnerable or broken algorithms are detected
  --license <path|base64>           Optional offline ML-DSA-87 .syzygy-lic.json certificate
  --crl <path>                      Optional signed revocation list JSON
  -q, --quiet                       Suppress human-readable stdout summary
  -v, --version                     Print version
  -h, --help                        Show help`);
    process.exit(0);
  }

  if (opts.selftest) {
    runSelftest();
    process.exit(0);
  }

  const opensslInfo = detectOpenSsl(opts.openssl);
  const scan = scanDirectory(opts.dir, { ignore: opts.ignore, includeComments: opts.includeComments });
  const tlsProbe = opts.tls ? await probeTlsTarget(opts.tls, opensslInfo) : null;
  const { cbom, summary } = buildCycloneDx16Cbom({ ...scan, opensslInfo, tlsProbe });

  const payloadObj =
    opts.format === 'sarif'
      ? buildSarif210({ findings: scan.findings, summary })
      : opts.format === 'summary'
        ? summary
        : cbom;

  const jsonOut = `${JSON.stringify(payloadObj, null, 2)}\n`;
  if (opts.out) {
    fs.mkdirSync(path.dirname(path.resolve(opts.out)), { recursive: true });
    fs.writeFileSync(opts.out, jsonOut, 'utf8');
  } else {
    process.stdout.write(jsonOut);
  }

  if (opts.summaryOut) {
    fs.mkdirSync(path.dirname(path.resolve(opts.summaryOut)), { recursive: true });
    fs.writeFileSync(opts.summaryOut, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');
  }

  if (!opts.quiet && opts.out) {
    console.log(`[SYZYGY CBOM-SCAN v${TOOL_VERSION}] ${opts.format.toUpperCase()} generated`);
    console.log(`  Target: ${path.basename(scan.absDir)} (${summary.scannedFiles} files, ${summary.certificatesParsed} X.509 certs)`);
    console.log(`  OpenSSL Runtime: ${opensslInfo.version} | FIPS-203=${opensslInfo.fips203MlKem} FIPS-204=${opensslInfo.fips204MlDsa} FIPS-205=${opensslInfo.fips205SlhDsa} X25519MLKEM768=${opensslInfo.hybridTlsKem}`);
    console.log(`  Algorithms: ${summary.totalAlgorithmsDetected} total | Quantum-Safe=${summary.quantumSafeCount} Transitional=${summary.transitionalCount} Quantum-Vulnerable=${summary.quantumVulnerableCount} Broken=${summary.brokenDeprecatedCount}`);
    console.log(`  Quantum Readiness Score: ${summary.quantumReadinessScore}/100`);
    if (tlsProbe) {
      console.log(`  TLS Probe (${tlsProbe.target}): reachable=${tlsProbe.reachable} proto=${tlsProbe.protocol || 'N/A'} X25519MLKEM768=${tlsProbe.x25519MlKem768Negotiated}`);
    }
    console.log(`  Output written: ${opts.out}`);
  }

  if (opts.failOnQuantumVulnerable && (summary.quantumVulnerableCount > 0 || summary.brokenDeprecatedCount > 0)) {
    process.exit(2);
  }
}

main().catch((err) => {
  console.error(`[SYZYGY CBOM-SCAN ERROR] ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
