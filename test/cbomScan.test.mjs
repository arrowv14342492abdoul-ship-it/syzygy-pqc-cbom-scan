/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Comprehensive 32-Test node:test Suite for @syzygy-pqc/cbom-scan v1.1.0
 * Verifies strict CycloneDX 1.6 schema compliance, OASIS SARIF 2.1.0 export, all 12 distinct
 * FIPS 205 SLH-DSA OIDs, per-parameter RSA/ECDSA OIDs, SHA-384 Level 3, real X.509 PEM parsing,
 * comment stripping, --ignore, RFC 1123 --tls injection defense, and CLI exit codes 0/1/2.
 */

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  CRYPTO_SIGNATURES,
  TOOL_VERSION,
  buildCycloneDx16Cbom,
  buildSarif210,
  detectOpenSsl,
  inspectX509PemBlocks,
  parseTlsTarget,
  scanDirectory,
  stripCommentsPreservingLines,
} from '../src/index.mjs';

const PKG_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI_BIN = path.join(PKG_ROOT, 'bin', 'syzygy-cbom-scan.mjs');

const OFFICIAL_CDX_16_ROOT_KEYS = new Set([
  '$schema', 'bomFormat', 'specVersion', 'serialNumber', 'version',
  'metadata', 'components', 'services', 'externalReferences',
  'dependencies', 'compositions', 'vulnerabilities', 'annotations',
  'formulation', 'declarations', 'definitions', 'properties', 'signature',
]);

function withTmpFixture(files, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-cbom-unit-'));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const full = path.join(dir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content, 'utf8');
    }
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('1. Tool version is 1.1.0 and signature catalog covers 30+ distinct algorithms', () => {
  assert.equal(TOOL_VERSION, '1.1.0');
  assert.ok(CRYPTO_SIGNATURES.length >= 35);
});

test('2. P0 Regression — CycloneDX 1.6 root contains ZERO non-standard properties (no syzygyAuditSummary)', () => {
  withTmpFixture({ 'app.ts': 'const a = "ML-KEM-1024"; const b = "RSA-2048";' }, (dir) => {
    const scan = scanDirectory(dir);
    const { cbom, summary } = buildCycloneDx16Cbom({ ...scan, opensslInfo: detectOpenSsl(null), tlsProbe: null });
    assert.equal(cbom.bomFormat, 'CycloneDX');
    assert.equal(cbom.specVersion, '1.6');
    assert.equal('syzygyAuditSummary' in cbom, false);
    for (const k of Object.keys(cbom)) {
      assert.ok(OFFICIAL_CDX_16_ROOT_KEYS.has(k), `Unexpected non-standard CycloneDX 1.6 root key: ${k}`);
    }
    assert.ok(cbom.metadata.properties.some((p) => p.name === 'syzygy:quantumReadinessScore' && p.value === String(summary.quantumReadinessScore)));
  });
});

test('3. P0 Regression — All 12 NIST FIPS 205 SLH-DSA variants have exact distinct OIDs 2.16.840.1.101.3.4.3.20..31', () => {
  const slh = CRYPTO_SIGNATURES.filter((s) => s.id.startsWith('slh-dsa-'));
  assert.equal(slh.length, 12);
  const oids = new Set(slh.map((s) => s.oid));
  assert.equal(oids.size, 12);
  assert.equal(slh.find((s) => s.id === 'slh-dsa-sha2-128s').oid, '2.16.840.1.101.3.4.3.20');
  assert.equal(slh.find((s) => s.id === 'slh-dsa-shake-256s').oid, '2.16.840.1.101.3.4.3.30');
  assert.equal(slh.find((s) => s.id === 'slh-dsa-shake-256f').oid, '2.16.840.1.101.3.4.3.31');
});

test('4. P0 Regression — X25519MLKEM768 omits fake OpenSSH OID and sets IANA TLS NamedGroup 0x11EC', () => {
  withTmpFixture({ 'tls.ts': 'const g = "X25519MLKEM768";' }, (dir) => {
    const scan = scanDirectory(dir);
    const { cbom } = buildCycloneDx16Cbom({ ...scan, opensslInfo: detectOpenSsl(null), tlsProbe: null });
    const comp = cbom.components.find((c) => c['bom-ref'] === 'crypto-alg-x25519-mlkem768');
    assert.ok(comp);
    assert.equal(comp.cryptoProperties.oid, undefined);
    assert.ok(comp.properties.some((p) => p.name === 'syzygy:ianaTlsNamedGroup' && p.value === '0x11EC'));
  });
});

test('5. P0 Regression — SHA-384 is rated NIST Quantum Level 3 (not 5) while SHA-512 & SHA3-512 are Level 5', () => {
  assert.equal(CRYPTO_SIGNATURES.find((s) => s.id === 'sha-384').nistQuantumSecurityLevel, 3);
  assert.equal(CRYPTO_SIGNATURES.find((s) => s.id === 'sha-512').nistQuantumSecurityLevel, 5);
  assert.equal(CRYPTO_SIGNATURES.find((s) => s.id === 'sha3-512').nistQuantumSecurityLevel, 5);
});

test('6. P0 Regression — RSA-1024, RSA-2048, RSA-3072, RSA-4096 emit distinct parameterSetIdentifiers', () => {
  withTmpFixture({ 'rsa.ts': 'const a="RSA-1024", b="RSA-2048", c="RSA-3072", d="RSA-4096";' }, (dir) => {
    const scan = scanDirectory(dir);
    const { cbom } = buildCycloneDx16Cbom({ ...scan, opensslInfo: detectOpenSsl(null), tlsProbe: null });
    for (const bits of ['1024', '2048', '3072', '4096']) {
      const comp = cbom.components.find((c) => c['bom-ref'] === `crypto-alg-rsa-${bits}`);
      assert.ok(comp, `Missing rsa-${bits}`);
      assert.equal(comp.cryptoProperties.algorithmProperties.parameterSetIdentifier, bits);
    }
    const r1024 = cbom.components.find((c) => c['bom-ref'] === 'crypto-alg-rsa-1024');
    assert.ok(r1024.properties.some((p) => p.name === 'syzygy:quantumReadinessTier' && p.value === 'BROKEN_DEPRECATED'));
  });
});

test('7. P0 Regression — ECDSA P-256, P-384, and secp256k1 emit distinct curve OIDs', () => {
  assert.equal(CRYPTO_SIGNATURES.find((s) => s.id === 'ecdsa-p256').oid, '1.2.840.10045.3.1.7');
  assert.equal(CRYPTO_SIGNATURES.find((s) => s.id === 'ecdsa-p384').oid, '1.3.132.0.34');
  assert.equal(CRYPTO_SIGNATURES.find((s) => s.id === 'ecdsa-secp256k1').oid, '1.3.132.0.10');
});

test('8. P0 Regression — HSS-LMS and XMSS/XMSS^MT emit distinct entries and OIDs', () => {
  assert.equal(CRYPTO_SIGNATURES.find((s) => s.id === 'hss-lms').oid, '1.2.840.113549.1.9.16.3.17');
  assert.equal(CRYPTO_SIGNATURES.find((s) => s.id === 'xmss').oid, '0.4.0.127.0.15.1.1.13.0');
});

test('9. P0 Regression — DES, 3DES, and RC4 emit distinct primitives and OIDs', () => {
  const des = CRYPTO_SIGNATURES.find((s) => s.id === 'des');
  const tdes = CRYPTO_SIGNATURES.find((s) => s.id === '3des');
  const rc4 = CRYPTO_SIGNATURES.find((s) => s.id === 'rc4');
  assert.equal(des.oid, '1.3.14.3.2.7');
  assert.equal(tdes.oid, '1.2.840.113549.3.7');
  assert.equal(rc4.oid, '1.2.840.113549.3.4');
  assert.equal(rc4.primitive, 'stream-cipher');
});

test('10. P0 Regression — CLI --format sarif emits non-empty valid OASIS SARIF 2.1.0 JSON', () => {
  withTmpFixture({ 'legacy.ts': 'const h = createHash("md5"); const k = "RSA-2048";' }, (dir) => {
    const res = spawnSync(process.execPath, [CLI_BIN, '--dir', dir, '--format', 'sarif'], { encoding: 'utf8' });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.length > 100);
    const sarif = JSON.parse(res.stdout);
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].tool.driver.name, '@syzygy-pqc/cbom-scan');
    assert.ok(sarif.runs[0].results.some((r) => r.ruleId === 'PQC-MD5' && r.level === 'error'));
    assert.ok(sarif.runs[0].results.some((r) => r.ruleId === 'PQC-RSA-2048' && r.level === 'warning'));
  });
});

test('11. CLI --sarif shorthand alias and --format=sarif syntax both work identically', () => {
  withTmpFixture({ 'a.ts': 'const x = createHash("sha1");' }, (dir) => {
    const r1 = spawnSync(process.execPath, [CLI_BIN, `--dir=${dir}`, '--sarif'], { encoding: 'utf8' });
    const r2 = spawnSync(process.execPath, [CLI_BIN, `--dir=${dir}`, '--format=sarif'], { encoding: 'utf8' });
    assert.equal(r1.status, 0);
    assert.equal(r2.status, 0);
    assert.equal(JSON.parse(r1.stdout).version, '2.1.0');
    assert.equal(JSON.parse(r2.stdout).version, '2.1.0');
  });
});

test('12. P1 Regression — Comment stripping suppresses commented-out legacy mentions by default', () => {
  withTmpFixture(
    { 'clean.ts': '// Deprecated RSA-2048 and createHash("md5") removed\n/* old 3DES */\nexport const alg = "ML-KEM-1024";\n' },
    (dir) => {
      const stripped = scanDirectory(dir);
      assert.equal(stripped.findings.has('rsa-2048'), false);
      assert.equal(stripped.findings.has('md5'), false);
      assert.equal(stripped.findings.has('3des'), false);
      assert.equal(stripped.findings.has('ml-kem-1024'), true);

      const withComments = scanDirectory(dir, { includeComments: true });
      assert.equal(withComments.findings.has('rsa-2048'), true);
      assert.equal(withComments.findings.has('md5'), true);
    },
  );
});

test('13. stripCommentsPreservingLines preserves exact line numbers for SARIF/CBOM locations', () => {
  const src = '/* line 1\n line 2\n line 3 */\nconst x = "ML-DSA-87";\n';
  const out = stripCommentsPreservingLines(src, '.ts');
  assert.equal(out.split('\n').length, src.split('\n').length);
  assert.ok(out.split('\n')[3].includes('ML-DSA-87'));
});

test('14. --ignore flag excludes matching subdirectories and globs', () => {
  withTmpFixture(
    {
      'src/ok.ts': 'export const a = "ML-DSA-87";',
      'fixtures/old.ts': 'export const bad = createHash("md5");',
    },
    (dir) => {
      const scan = scanDirectory(dir, { ignore: ['fixtures'] });
      assert.equal(scan.findings.has('md5'), false);
      assert.equal(scan.findings.has('ml-dsa-87'), true);
    },
  );
});

test('15. Real X.509 PEM certificate parsing via native crypto.X509Certificate', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-cbom-x509-'));
  try {
    const certPath = path.join(dir, 'test.pem');
    const keyPath = path.join(dir, 'test.key');
    const gen = spawnSync('openssl', [
      'req', '-x509', '-newkey', 'rsa:2048', '-keyout', keyPath, '-out', certPath,
      '-days', '1', '-nodes', '-subj', '/CN=cbom-test.local',
    ], { encoding: 'utf8' });
    if (gen.status === 0 && fs.existsSync(certPath)) {
      fs.rmSync(keyPath, { force: true });
      const pem = fs.readFileSync(certPath, 'utf8');
      const certs = inspectX509PemBlocks(pem, 'test.pem');
      assert.equal(certs.length, 1);
      assert.equal(certs[0].keyType, 'rsa');
      assert.equal(certs[0].modulusLength, 2048);
      assert.equal(certs[0].mappedAlgId, 'rsa-2048');

      const scan = scanDirectory(dir);
      const { cbom, summary } = buildCycloneDx16Cbom({ ...scan, opensslInfo: detectOpenSsl(null), tlsProbe: null });
      assert.equal(summary.certificatesParsed, 1);
      assert.ok(cbom.components.some((c) => c.cryptoProperties.assetType === 'certificate'));
      assert.ok(cbom.components.some((c) => c['bom-ref'] === 'crypto-alg-rsa-2048'));
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('16. Real X.509 ECDSA P-384 PEM certificate maps to ecdsa-p384', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-cbom-ec-'));
  try {
    const certPath = path.join(dir, 'ec384.crt');
    const keyPath = path.join(dir, 'ec384.key');
    const gen = spawnSync('openssl', [
      'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1',
      '-keyout', keyPath, '-out', certPath, '-days', '1', '-nodes', '-subj', '/CN=ec384.local',
    ], { encoding: 'utf8' });
    if (gen.status === 0 && fs.existsSync(certPath)) {
      const certs = inspectX509PemBlocks(fs.readFileSync(certPath, 'utf8'), 'ec384.crt');
      assert.equal(certs.length, 1);
      assert.equal(certs[0].mappedAlgId, 'ecdsa-p384');
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('17. Malformed PEM block in .pem file is ignored cleanly without crashing', () => {
  const bad = '-----BEGIN CERTIFICATE-----\nNOT_VALID_BASE64!!!\n-----END CERTIFICATE-----';
  assert.deepEqual(inspectX509PemBlocks(bad, 'broken.pem'), []);
});

test('18. P1 Regression — parseTlsTarget rejects leading-dash OpenSSL flag injection (-help:443)', () => {
  assert.throws(() => parseTlsTarget('-help:443'), /Invalid --tls target/);
  assert.throws(() => parseTlsTarget('-engine:443'), /Invalid --tls target/);
});

test('19. P1 Regression — parseTlsTarget accepts valid RFC 1123 hostnames and IPv6 [::1]:443', () => {
  assert.deepEqual(parseTlsTarget('cloudflare.com:443'), { host: 'cloudflare.com', port: 443 });
  assert.deepEqual(parseTlsTarget('syzygy-pqc.eu'), { host: 'syzygy-pqc.eu', port: 443 });
  assert.deepEqual(parseTlsTarget('[::1]:8443'), { host: '::1', port: 8443 });
});

test('20. parseTlsTarget rejects out-of-range ports and invalid characters', () => {
  assert.throws(() => parseTlsTarget('example.com:99999'), /Invalid port/);
  assert.throws(() => parseTlsTarget('bad host;rm -rf /'), /Invalid RFC 1123/);
});

test('21. CLI rejects missing flag values cleanly with exit 1 (no TypeError crash)', () => {
  const res = spawnSync(process.execPath, [CLI_BIN, '--dir'], { encoding: 'utf8' });
  assert.equal(res.status, 1);
  assert.ok(res.stderr.includes('Missing value'));
});

test('22. CLI rejects unknown flags and unsupported --format with exit 1', () => {
  assert.equal(spawnSync(process.execPath, [CLI_BIN, '--bogus-flag'], { encoding: 'utf8' }).status, 1);
  assert.equal(spawnSync(process.execPath, [CLI_BIN, '--format=xml'], { encoding: 'utf8' }).status, 1);
});

test('23. CLI exits 2 on --fail-on-quantum-vulnerable when RSA-2048 or MD5 is detected', () => {
  withTmpFixture({ 'vuln.ts': 'const a = "RSA-2048";' }, (dir) => {
    const res = spawnSync(process.execPath, [CLI_BIN, '--dir', dir, '--fail-on-quantum-vulnerable'], { encoding: 'utf8' });
    assert.equal(res.status, 2);
  });
});

test('24. CLI exits 0 on --fail-on-quantum-vulnerable when only PQC-safe algorithms exist', () => {
  withTmpFixture({ 'pqc.ts': 'export const a = "ML-KEM-1024"; export const b = "ML-DSA-87"; export const c = "AES-256-GCM";' }, (dir) => {
    const res = spawnSync(process.execPath, [CLI_BIN, '--dir', dir, '--fail-on-quantum-vulnerable'], { encoding: 'utf8' });
    assert.equal(res.status, 0);
  });
});

test('25. CLI --out and --summary-out write strict CycloneDX 1.6 and separate summary JSON', () => {
  withTmpFixture({ 'pqc.ts': 'export const a = "ML-DSA-87";' }, (dir) => {
    const outPath = path.join(dir, 'out/cbom.json');
    const sumPath = path.join(dir, 'out/summary.json');
    const res = spawnSync(process.execPath, [CLI_BIN, '--dir', dir, '--out', outPath, '--summary-out', sumPath, '--quiet'], { encoding: 'utf8' });
    assert.equal(res.status, 0);
    const cbom = JSON.parse(fs.readFileSync(outPath, 'utf8'));
    const sum = JSON.parse(fs.readFileSync(sumPath, 'utf8'));
    assert.equal('syzygyAuditSummary' in cbom, false);
    assert.equal(sum.quantumSafeCount, 1);
  });
});

test('26. CLI selftest subcommand exits 0 and reports cyclonedxSchemaStrict=true', () => {
  const res = spawnSync(process.execPath, [CLI_BIN, 'selftest'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.selftest, 'PASS');
  assert.equal(parsed.cyclonedxSchemaStrict, true);
});

test('27. CLI --help and --version exit 0 with accurate v1.1.0 banner', () => {
  const h = spawnSync(process.execPath, [CLI_BIN, '--help'], { encoding: 'utf8' });
  const v = spawnSync(process.execPath, [CLI_BIN, '--version'], { encoding: 'utf8' });
  assert.equal(h.status, 0);
  assert.ok(h.stdout.includes('--format'));
  assert.equal(v.status, 0);
  assert.ok(v.stdout.includes('v1.1.0'));
});

test('28. Non-existent --dir exits 1 cleanly', () => {
  const res = spawnSync(process.execPath, [CLI_BIN, '--dir', '/nonexistent/path/w89'], { encoding: 'utf8' });
  assert.equal(res.status, 1);
  assert.ok(res.stderr.includes('does not exist'));
});

test('29. Symlinks inside scanned directory are safely skipped (anti-symlink-loop / traversal)', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-cbom-sym-'));
  try {
    fs.writeFileSync(path.join(dir, 'ok.ts'), 'export const k = "ML-KEM-1024";');
    fs.symlinkSync(dir, path.join(dir, 'loop_link'));
    const scan = scanDirectory(dir);
    assert.equal(scan.scannedFiles, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('30. OpenSSL runtime detection returns structured boolean capabilities without throwing', () => {
  const info = detectOpenSsl(null);
  assert.equal(typeof info.available, 'boolean');
  assert.equal(typeof info.fips203MlKem, 'boolean');
  assert.equal(typeof info.fips204MlDsa, 'boolean');
  assert.equal(typeof info.fips205SlhDsa, 'boolean');
});

test('31. CycloneDX 1.6 component primitive and cryptoFunctions enums strictly match official schema', () => {
  const validPrimitives = new Set(['drbg', 'mac', 'block-cipher', 'stream-cipher', 'signature', 'hash', 'pke', 'xof', 'kdf', 'key-agree', 'kem', 'ae', 'combiner', 'other', 'unknown']);
  const validFuncs = new Set(['generate', 'keygen', 'encrypt', 'decrypt', 'digest', 'tag', 'keyderive', 'sign', 'verify', 'encapsulate', 'decapsulate', 'other', 'unknown']);
  for (const sig of CRYPTO_SIGNATURES) {
    assert.ok(validPrimitives.has(sig.primitive), `Invalid primitive on ${sig.id}: ${sig.primitive}`);
    for (const fn of sig.cryptoFunctions) {
      assert.ok(validFuncs.has(fn), `Invalid cryptoFunction on ${sig.id}: ${fn}`);
    }
  }
});

test('32. SARIF 2.1.0 produces zero results on pure quantum-safe codebase', () => {
  withTmpFixture({ 'pure.ts': 'const k="ML-KEM-1024", s="ML-DSA-87", h="SHA3-512", a="AES-256-GCM";' }, (dir) => {
    const scan = scanDirectory(dir);
    const { summary } = buildCycloneDx16Cbom({ ...scan, opensslInfo: detectOpenSsl(null), tlsProbe: null });
    const sarif = buildSarif210({ findings: scan.findings, summary });
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].results.length, 0);
  });
});
