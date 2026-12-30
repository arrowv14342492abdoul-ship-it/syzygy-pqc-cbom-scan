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
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif'));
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
 * @syzygy-pqc/cbom-scan — Standalone Zero-Dependency PQC CBOM Scanner (CycloneDX 1.6)
 * Published by Syzygy Holdings B.V. (EU) & Syzygy Defense, Inc. (US).
 *
 * Capabilities:
 *  - Static cryptographic inventory across source, config, IaC, and PEM files
 *  - Local OpenSSL runtime version & FIPS-203 (ML-KEM) / FIPS-204 (ML-DSA) / FIPS-205 (SLH-DSA) audit
 *  - Optional live TLS 1.3 X25519MLKEM768 hybrid key-exchange probe
 *  - Valid CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON output
 */

import crypto from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';

const TOOL_VERSION = '1.0.0';

const IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  '.next',
  '.cache',
  'coverage',
  'public/assets',
  'public/downloads',
  'dist-github-teasers',
  '__pycache__',
  '.venv',
]);

const SCANNABLE_EXTS = new Set([
  '.ts', '.tsx', '.js', '.mjs', '.cjs', '.jsx',
  '.py', '.go', '.rs', '.java', '.kt', '.swift', '.c', '.cc', '.cpp', '.h', '.hpp', '.cs',
  '.yaml', '.yml', '.json', '.toml', '.ini', '.conf', '.cfg', '.env', '.properties',
  '.tf', '.hcl', '.sh', '.bash', '.dockerfile', '.pem', '.crt', '.cer', '.pub', '.xml', '.sql',
]);

/**
 * Cryptographic detection catalog mapped to CycloneDX 1.6 cryptoProperties + NIST/CNSA 2.0 tiers.
 */
const CRYPTO_SIGNATURES = [
  // --- Post-Quantum (NIST FIPS 203 / 204 / 205 / SP 800-208) ---
  {
    id: 'ml-kem-1024',
    name: 'ML-KEM-1024',
    standard: 'NIST FIPS 203 (CNSA 2.0 Cat 5)',
    primitive: 'kem',
    parameterSetIdentifier: '1024',
    nistQuantumSecurityLevel: 5,
    oid: '2.16.840.1.101.3.4.4.3',
    cryptoFunctions: ['encapsulate', 'decapsulate', 'keygen'],
    tier: 'QUANTUM_SAFE',
    remediation: 'Compliant with NSA CNSA 2.0 Category 5 and EU DORA/NIS2 PQC targets.',
    pattern: /\b(ML[-_]?KEM[-_]?1024|KYBER[-_]?1024|id-alg-ml-kem-1024)\b/gi,
  },
  {
    id: 'ml-kem-768',
    name: 'ML-KEM-768',
    standard: 'NIST FIPS 203 (Cat 3)',
    primitive: 'kem',
    parameterSetIdentifier: '768',
    nistQuantumSecurityLevel: 3,
    oid: '2.16.840.1.101.3.4.4.2',
    cryptoFunctions: ['encapsulate', 'decapsulate', 'keygen'],
    tier: 'QUANTUM_SAFE',
    remediation: 'Compliant with NIST Level 3; upgrade to ML-KEM-1024 for CNSA 2.0 NSS/TS workloads.',
    pattern: /\b(ML[-_]?KEM[-_]?768|KYBER[-_]?768|id-alg-ml-kem-768)\b/gi,
  },
  {
    id: 'x25519-mlkem768',
    name: 'X25519MLKEM768',
    standard: 'IETF TLS 1.3 Hybrid PQ KEM',
    primitive: 'kem',
    parameterSetIdentifier: 'X25519MLKEM768',
    nistQuantumSecurityLevel: 3,
    oid: '1.3.6.1.4.1.22554.5.7.1',
    cryptoFunctions: ['encapsulate', 'decapsulate', 'keyderive'],
    tier: 'QUANTUM_SAFE',
    remediation: 'Recommended hybrid TLS 1.3 key agreement against Harvest-Now-Decrypt-Later (HNDL).',
    pattern: /\b(X25519MLKEM768|X25519Kyber768)\b/gi,
  },
  {
    id: 'ml-dsa-87',
    name: 'ML-DSA-87',
    standard: 'NIST FIPS 204 (CNSA 2.0 Cat 5)',
    primitive: 'signature',
    parameterSetIdentifier: '87',
    nistQuantumSecurityLevel: 5,
    oid: '2.16.840.1.101.3.4.3.19',
    cryptoFunctions: ['sign', 'verify', 'keygen'],
    tier: 'QUANTUM_SAFE',
    remediation: 'Compliant with NSA CNSA 2.0 Category 5 software/firmware/artifact signing.',
    pattern: /\b(ML[-_]?DSA[-_]?87|MLDSA87|DILITHIUM[-_]?5|id-ml-dsa-87)\b/gi,
  },
  {
    id: 'ml-dsa-65',
    name: 'ML-DSA-65',
    standard: 'NIST FIPS 204 (Cat 3)',
    primitive: 'signature',
    parameterSetIdentifier: '65',
    nistQuantumSecurityLevel: 3,
    oid: '2.16.840.1.101.3.4.3.18',
    cryptoFunctions: ['sign', 'verify', 'keygen'],
    tier: 'QUANTUM_SAFE',
    remediation: 'NIST Level 3 compliant; use ML-DSA-87 for CNSA 2.0 Cat 5 attestation.',
    pattern: /\b(ML[-_]?DSA[-_]?65|MLDSA65|DILITHIUM[-_]?3|id-ml-dsa-65)\b/gi,
  },
  {
    id: 'slh-dsa',
    name: 'SLH-DSA',
    standard: 'NIST FIPS 205',
    primitive: 'signature',
    parameterSetIdentifier: 'SHAKE-256',
    nistQuantumSecurityLevel: 5,
    oid: '2.16.840.1.101.3.4.3.30',
    cryptoFunctions: ['sign', 'verify', 'keygen'],
    tier: 'QUANTUM_SAFE',
    remediation: 'Conservative stateless hash-based signature compliant with FIPS 205.',
    pattern: /\b(SLH[-_]?DSA(?:[-_]?(?:SHA2|SHAKE)[-_]?(?:128|192|256)[sf])?|SPHINCS\+?)\b/gi,
  },
  {
    id: 'lms-xmss',
    name: 'LMS/XMSS',
    standard: 'NIST SP 800-208',
    primitive: 'signature',
    parameterSetIdentifier: 'SP800-208',
    nistQuantumSecurityLevel: 5,
    oid: '1.2.840.113549.1.9.16.3.17',
    cryptoFunctions: ['sign', 'verify'],
    tier: 'QUANTUM_SAFE',
    remediation: 'Verify monotonic hardware state counters to prevent stateful leaf reuse.',
    pattern: /\b(LMS_SHA256|XMSSMT|SP\s*800-208)\b/gi,
  },

  // --- Symmetric & Hashing (Grover-Resistant) ---
  {
    id: 'aes-256-gcm',
    name: 'AES-256-GCM',
    standard: 'NIST FIPS 197 / SP 800-38D',
    primitive: 'ae',
    parameterSetIdentifier: '256',
    nistQuantumSecurityLevel: 5,
    oid: '2.16.840.1.101.3.4.1.46',
    cryptoFunctions: ['encrypt', 'decrypt', 'tag'],
    tier: 'QUANTUM_SAFE',
    remediation: 'CNSA 2.0 compliant symmetric AEAD; enforce unique 96-bit nonces per key.',
    pattern: /\b(aes[-_]?256[-_]?gcm|AES256-GCM)\b/gi,
  },
  {
    id: 'chacha20-poly1305',
    name: 'ChaCha20-Poly1305',
    standard: 'RFC 8439',
    primitive: 'ae',
    parameterSetIdentifier: '256',
    nistQuantumSecurityLevel: 3,
    oid: '1.2.840.113549.1.9.16.3.18',
    cryptoFunctions: ['encrypt', 'decrypt', 'tag'],
    tier: 'QUANTUM_SAFE',
    remediation: 'Strong 256-bit AEAD; use AES-256-GCM when FIPS 140-3 / CNSA 2.0 is mandated.',
    pattern: /\b(chacha20[-_]?poly1305)\b/gi,
  },
  {
    id: 'sha-384',
    name: 'SHA-384',
    standard: 'NIST FIPS 180-4 (CNSA 2.0)',
    primitive: 'hash',
    parameterSetIdentifier: '384',
    nistQuantumSecurityLevel: 5,
    oid: '2.16.840.1.101.3.4.2.2',
    cryptoFunctions: ['digest'],
    tier: 'QUANTUM_SAFE',
    remediation: 'CNSA 2.0 minimum compliant digest function.',
    pattern: /\b(sha[-_]?384)\b/gi,
  },
  {
    id: 'sha-512',
    name: 'SHA-512',
    standard: 'NIST FIPS 180-4 (CNSA 2.0)',
    primitive: 'hash',
    parameterSetIdentifier: '512',
    nistQuantumSecurityLevel: 5,
    oid: '2.16.840.1.101.3.4.2.3',
    cryptoFunctions: ['digest'],
    tier: 'QUANTUM_SAFE',
    remediation: 'CNSA 2.0 compliant 512-bit digest function.',
    pattern: /\b(sha[-_]?512)\b/gi,
  },
  {
    id: 'sha-256',
    name: 'SHA-256',
    standard: 'NIST FIPS 180-4',
    primitive: 'hash',
    parameterSetIdentifier: '256',
    nistQuantumSecurityLevel: 2,
    oid: '2.16.840.1.101.3.4.2.1',
    cryptoFunctions: ['digest'],
    tier: 'TRANSITIONAL',
    remediation: 'Acceptable for commercial integrity; upgrade to SHA-384/SHA-512 for CNSA 2.0 Cat 5.',
    pattern: /\b(sha[-_]?256)\b/gi,
  },
  {
    id: 'shake-256',
    name: 'SHAKE256',
    standard: 'NIST FIPS 202',
    primitive: 'xof',
    parameterSetIdentifier: '256',
    nistQuantumSecurityLevel: 5,
    oid: '2.16.840.1.101.3.4.2.12',
    cryptoFunctions: ['digest', 'keyderive'],
    tier: 'QUANTUM_SAFE',
    remediation: 'Quantum-resistant extensible output function used internally by FIPS 203/204.',
    pattern: /\b(shake[-_]?256)\b/gi,
  },

  // --- Quantum-Vulnerable Asymmetric (Shor's Algorithm HNDL Risk) ---
  {
    id: 'rsa-2048',
    name: 'RSA-2048',
    standard: 'PKCS #1 / FIPS 186-5 (Shor Vulnerable)',
    primitive: 'pke',
    parameterSetIdentifier: '2048',
    nistQuantumSecurityLevel: 0,
    oid: '1.2.840.113549.1.1.1',
    cryptoFunctions: ['encrypt', 'sign', 'verify', 'keyderive'],
    tier: 'QUANTUM_VULNERABLE',
    remediation: 'Migrate key exchange to ML-KEM-1024 (or X25519MLKEM768) and signatures to ML-DSA-87 before 2030.',
    pattern: /\b(RSA[-_ ]?(?:1024|2048|3072|4096)|RSA_PKCS1|RSASSA-PKCS1|RSA-OAEP|generateKeyPair(?:Sync)?\(['"]rsa['"])\b/gi,
  },
  {
    id: 'ecdsa-p256-p384',
    name: 'ECDSA (P-256/P-384)',
    standard: 'FIPS 186-5 (Shor Vulnerable)',
    primitive: 'signature',
    parameterSetIdentifier: 'prime256v1/secp384r1',
    nistQuantumSecurityLevel: 0,
    oid: '1.2.840.10045.4.3.2',
    cryptoFunctions: ['sign', 'verify'],
    tier: 'QUANTUM_VULNERABLE',
    remediation: 'Introduce hybrid ECDSA + ML-DSA-87 dual signatures and plan full cutover to FIPS 204.',
    pattern: /\b(ECDSA|prime256v1|secp256r1|secp384r1|secp256k1|P-256|P-384|ES256|ES384)\b/g,
  },
  {
    id: 'ed25519',
    name: 'Ed25519',
    standard: 'RFC 8032 (Shor Vulnerable)',
    primitive: 'signature',
    parameterSetIdentifier: '25519',
    nistQuantumSecurityLevel: 0,
    oid: '1.3.101.112',
    cryptoFunctions: ['sign', 'verify'],
    tier: 'QUANTUM_VULNERABLE',
    remediation: 'Pair with ML-DSA-65/87 composite signatures for long-lived code/artifact attestation.',
    pattern: /\b(Ed25519|ed25519)\b/g,
  },
  {
    id: 'ecdh-x25519',
    name: 'ECDH / X25519 (Classical)',
    standard: 'RFC 7748 (Shor Vulnerable standalone)',
    primitive: 'key-agree',
    parameterSetIdentifier: '25519',
    nistQuantumSecurityLevel: 0,
    oid: '1.3.101.110',
    cryptoFunctions: ['keyderive'],
    tier: 'QUANTUM_VULNERABLE',
    remediation: 'Upgrade standalone ECDH/X25519 to hybrid X25519MLKEM768 or pure ML-KEM-1024.',
    pattern: /\b(ECDH|createECDH|(?<!MLKEM)X25519(?!MLKEM|Kyber))\b/g,
  },
  {
    id: 'dh-classic',
    name: 'Diffie-Hellman (FFDHE)',
    standard: 'RFC 7919 (Shor Vulnerable)',
    primitive: 'key-agree',
    parameterSetIdentifier: '2048',
    nistQuantumSecurityLevel: 0,
    oid: '1.2.840.113549.1.3.1',
    cryptoFunctions: ['keyderive'],
    tier: 'QUANTUM_VULNERABLE',
    remediation: 'Replace classic Diffie-Hellman groups with ML-KEM-1024 / X25519MLKEM768.',
    pattern: /\b(createDiffieHellman|DHE-RSA|FFDHE2048|FFDHE3072)\b/g,
  },

  // --- Broken / Deprecated Classical ---
  {
    id: 'md5',
    name: 'MD5',
    standard: 'RFC 1321 (Cryptographically Broken)',
    primitive: 'hash',
    parameterSetIdentifier: '128',
    nistQuantumSecurityLevel: 0,
    oid: '1.2.840.113549.2.5',
    cryptoFunctions: ['digest'],
    tier: 'BROKEN_DEPRECATED',
    remediation: 'IMMEDIATE REMEDIATION: Replace MD5 with SHA-384 or SHA-256.',
    pattern: /createHash\(['"]md5['"]\)|\bHMAC-MD5\b/gi,
  },
  {
    id: 'sha-1',
    name: 'SHA-1',
    standard: 'FIPS 180-4 (Deprecated / Collision Broken)',
    primitive: 'hash',
    parameterSetIdentifier: '160',
    nistQuantumSecurityLevel: 0,
    oid: '1.3.14.3.2.26',
    cryptoFunctions: ['digest'],
    tier: 'BROKEN_DEPRECATED',
    remediation: 'IMMEDIATE REMEDIATION: Replace SHA-1 with SHA-384 or SHA-512.',
    pattern: /createHash\(['"]sha1['"]\)|\bHMAC-SHA1\b|\bSHA1WithRSA\b/gi,
  },
  {
    id: 'des-3des-rc4',
    name: 'DES / 3DES / RC4',
    standard: 'NIST SP 800-131A (Disallowed)',
    primitive: 'block-cipher',
    parameterSetIdentifier: '56/112',
    nistQuantumSecurityLevel: 0,
    oid: '1.2.840.113549.3.7',
    cryptoFunctions: ['encrypt', 'decrypt'],
    tier: 'BROKEN_DEPRECATED',
    remediation: 'IMMEDIATE REMEDIATION: Replace legacy DES/3DES/RC4 with AES-256-GCM.',
    pattern: /\b(des-ede3|3DES|RC4-SHA|createCipheriv\(['"](?:des|rc4))/gi,
  },
  {
    id: 'aes-ecb',
    name: 'AES-ECB Mode',
    standard: 'Insecure Electronic Codebook Mode',
    primitive: 'block-cipher',
    parameterSetIdentifier: '128/256-ECB',
    nistQuantumSecurityLevel: 0,
    oid: '2.16.840.1.101.3.4.1.1',
    cryptoFunctions: ['encrypt', 'decrypt'],
    tier: 'BROKEN_DEPRECATED',
    remediation: 'IMMEDIATE REMEDIATION: Replace ECB mode with authenticated AES-256-GCM.',
    pattern: /\baes-(?:128|192|256)-ecb\b/gi,
  },
];

function parseArgs(argv) {
  const opts = {
    dir: '.',
    out: null,
    tls: null,
    openssl: null,
    format: 'cyclonedx',
    failOnQuantumVulnerable: false,
    quiet: false,
    help: false,
    version: false,
  };
  for (let i = 2; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--dir' || arg === '-d') opts.dir = argv[++i];
    else if (arg === '--out' || arg === '-o') opts.out = argv[++i];
    else if (arg === '--tls') opts.tls = argv[++i];
    else if (arg === '--openssl') opts.openssl = argv[++i];
    else if (arg === '--format') opts.format = argv[++i];
    else if (arg === '--fail-on-quantum-vulnerable') opts.failOnQuantumVulnerable = true;
    else if (arg === '--quiet' || arg === '-q') opts.quiet = true;
    else if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--version' || arg === '-v') opts.version = true;
  }
  return opts;
}

function detectOpenSsl(explicitPath) {
  const candidates = [
    explicitPath,
    process.env.OPENSSL_3510_BIN,
    process.env.OPENSSL_BIN,
    path.join(os.homedir(), '.local', 'bin', 'openssl-3.5.10'),
    'openssl',
  ].filter(Boolean);

  for (const bin of candidates) {
    const res = spawnSync(bin, ['version'], { encoding: 'utf8', timeout: 5000 });
    if (res.status === 0 && res.stdout.trim()) {
      const versionStr = res.stdout.trim();
      const sigList = spawnSync(bin, ['list', '-signature-algorithms'], { encoding: 'utf8', timeout: 5000 });
      const kemList = spawnSync(bin, ['list', '-kem-algorithms'], { encoding: 'utf8', timeout: 5000 });
      const sigOut = sigList.stdout || '';
      const kemOut = kemList.stdout || '';
      const fips203MlKem = /ML-KEM-1024/i.test(kemOut);
      const hybridTlsKem = /X25519MLKEM768/i.test(kemOut);
      const fips204MlDsa = /ML-DSA-87/i.test(sigOut);
      const fips205SlhDsa = /SLH-DSA/i.test(sigOut);
      return {
        available: true,
        binary: bin,
        version: versionStr,
        isOpenSsl35Plus: /OpenSSL\s+3\.([5-9]|\d{2,})\./i.test(versionStr),
        fips203MlKem,
        hybridTlsKem,
        fips204MlDsa,
        fips205SlhDsa,
      };
    }
  }
  return {
    available: false,
    binary: null,
    version: 'NOT_FOUND',
    isOpenSsl35Plus: false,
    fips203MlKem: false,
    hybridTlsKem: false,
    fips204MlDsa: false,
    fips205SlhDsa: false,
  };
}

async function probeTlsTarget(target, opensslInfo) {
  const [host, portStr] = target.split(':');
  const port = Number(portStr || 443);
  const started = Date.now();

  if (opensslInfo.available && opensslInfo.hybridTlsKem) {
    const r = spawnSync(
      opensslInfo.binary,
      ['s_client', '-connect', `${host}:${port}`, '-servername', host, '-tls1_3', '-groups', 'X25519MLKEM768:X25519', '-brief'],
      { input: 'Q\n', encoding: 'utf8', timeout: 8000 },
    );
    const combined = `${r.stdout || ''}\n${r.stderr || ''}`;
    const negotiatedGroup = combined.match(/Server Temp Key:\s*(.+)|Negotiated TLS1\.3 group:\s*(.+)/i);
    const cipherMatch = combined.match(/Ciphersuite:\s*(\S+)/i);
    const protocolMatch = combined.match(/Protocol version:\s*(\S+)/i);
    const groupText = (negotiatedGroup?.[1] || negotiatedGroup?.[2] || '').trim();
    const pqNegotiated = /MLKEM|Kyber/i.test(groupText) || /X25519MLKEM768/i.test(combined);
    return {
      target: `${host}:${port}`,
      reachable: r.status === 0 || Boolean(cipherMatch),
      backend: opensslInfo.version,
      protocol: protocolMatch?.[1] || 'UNKNOWN',
      cipher: cipherMatch?.[1] || 'UNKNOWN',
      keyExchangeGroup: groupText || 'UNKNOWN',
      x25519MlKem768Negotiated: pqNegotiated,
      latencyMs: Date.now() - started,
    };
  }

  // Fallback to native Node TLS probe
  return new Promise((resolve) => {
    const socket = tls.connect({ host, port, servername: host, rejectUnauthorized: false, timeout: 6000 }, () => {
      const cipher = socket.getCipher();
      const protocol = socket.getProtocol();
      socket.end();
      resolve({
        target: `${host}:${port}`,
        reachable: true,
        backend: `Node.js ${process.version} TLS`,
        protocol: protocol || 'UNKNOWN',
        cipher: cipher?.name || 'UNKNOWN',
        keyExchangeGroup: 'NODE_TLS_DEFAULT',
        x25519MlKem768Negotiated: false,
        latencyMs: Date.now() - started,
      });
    });
    socket.on('error', (err) => {
      resolve({
        target: `${host}:${port}`,
        reachable: false,
        backend: opensslInfo.version,
        error: err.message,
        x25519MlKem768Negotiated: false,
        latencyMs: Date.now() - started,
      });
    });
    socket.on('timeout', () => {
      socket.destroy();
      resolve({
        target: `${host}:${port}`,
        reachable: false,
        backend: opensslInfo.version,
        error: 'TLS probe timed out after 6000ms',
        x25519MlKem768Negotiated: false,
        latencyMs: Date.now() - started,
      });
    });
  });
}

function collectFiles(rootDir, baseDir = rootDir, out = []) {
  const entries = fs.readdirSync(rootDir, { withFileTypes: true });
  for (const entry of entries) {
    const full = path.join(rootDir, entry.name);
    const rel = path.relative(baseDir, full).replace(/\\/g, '/');
    if (entry.isDirectory()) {
      if (IGNORED_DIRS.has(entry.name) || IGNORED_DIRS.has(rel)) continue;
      collectFiles(full, baseDir, out);
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      const base = entry.name.toLowerCase();
      if (!SCANNABLE_EXTS.has(ext) && base !== 'dockerfile') continue;
      const st = fs.statSync(full);
      if (st.size > 2 * 1024 * 1024) continue; // skip >2MB blobs
      out.push({ full, rel, size: st.size });
    }
  }
  return out;
}

function scanDirectory(targetDir) {
  const absDir = path.resolve(targetDir);
  if (!fs.existsSync(absDir)) {
    throw new Error(`Target directory does not exist: ${absDir}`);
  }
  const files = collectFiles(absDir);
  const findings = new Map();

  for (const file of files) {
    const content = fs.readFileSync(file.full, 'utf8');
    const lines = content.split('\n');
    for (const sig of CRYPTO_SIGNATURES) {
      sig.pattern.lastIndex = 0;
      if (!sig.pattern.test(content)) continue;
      const occurrences = [];
      for (let i = 0; i < lines.length; i += 1) {
        sig.pattern.lastIndex = 0;
        const m = sig.pattern.exec(lines[i]);
        if (m) {
          occurrences.push({
            location: file.rel,
            line: i + 1,
            additionalContext: lines[i].trim().slice(0, 120),
          });
          if (occurrences.length >= 8) break; // keep CBOM compact per file
        }
      }
      if (!findings.has(sig.id)) {
        findings.set(sig.id, { spec: sig, occurrences: [], fileSet: new Set() });
      }
      const entry = findings.get(sig.id);
      entry.fileSet.add(file.rel);
      for (const occ of occurrences) {
        if (entry.occurrences.length < 40) entry.occurrences.push(occ);
      }
    }
  }

  return { absDir, scannedFiles: files.length, findings };
}

function buildCycloneDx16Cbom({ absDir, scannedFiles, findings, opensslInfo, tlsProbe }) {
  const components = [];
  let quantumSafeCount = 0;
  let transitionalCount = 0;
  let quantumVulnerableCount = 0;
  let brokenCount = 0;

  for (const [, entry] of findings) {
    const { spec, occurrences, fileSet } = entry;
    if (spec.tier === 'QUANTUM_SAFE') quantumSafeCount += 1;
    else if (spec.tier === 'TRANSITIONAL') transitionalCount += 1;
    else if (spec.tier === 'QUANTUM_VULNERABLE') quantumVulnerableCount += 1;
    else if (spec.tier === 'BROKEN_DEPRECATED') brokenCount += 1;

    components.push({
      type: 'cryptographic-asset',
      'bom-ref': `crypto-alg-${spec.id}`,
      name: spec.name,
      version: spec.parameterSetIdentifier,
      description: `${spec.standard} — ${spec.remediation}`,
      cryptoProperties: {
        assetType: 'algorithm',
        oid: spec.oid,
        algorithmProperties: {
          primitive: spec.primitive,
          parameterSetIdentifier: spec.parameterSetIdentifier,
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: process.arch,
          cryptoFunctions: spec.cryptoFunctions,
          nistQuantumSecurityLevel: spec.nistQuantumSecurityLevel,
        },
      },
      evidence: {
        occurrences,
      },
      properties: [
        { name: 'syzygy:quantumReadinessTier', value: spec.tier },
        { name: 'syzygy:affectedFileCount', value: String(fileSet.size) },
        { name: 'syzygy:cnsa2Remediation', value: spec.remediation },
      ],
    });
  }

  // Compute deterministic Quantum Readiness Score (0..100)
  const totalAlgs = Math.max(1, components.length);
  const baseSafeRatio = (quantumSafeCount + 0.65 * transitionalCount) / totalAlgs;
  const opensslBonus = opensslInfo.fips203MlKem && opensslInfo.fips204MlDsa && opensslInfo.fips205SlhDsa ? 15 : 0;
  const brokenPenalty = brokenCount * 12;
  const vulnPenalty = Math.min(28, quantumVulnerableCount * 5);
  const quantumReadinessScore = Math.max(
    0,
    Math.min(100, Math.round(baseSafeRatio * 85 + opensslBonus - brokenPenalty - vulnPenalty)),
  );

  const cbom = {
    $schema: 'https://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: '@syzygy-pqc/cbom-scan',
            version: TOOL_VERSION,
            publisher: 'Syzygy Holdings B.V. / Syzygy Defense, Inc.',
          },
        ],
      },
      component: {
        type: 'application',
        'bom-ref': 'scanned-target-root',
        name: path.basename(absDir) || 'workspace',
        version: 'workspace-scan',
      },
      properties: [
        { name: 'syzygy:scannedFileCount', value: String(scannedFiles) },
        { name: 'syzygy:opensslVersion', value: opensslInfo.version },
        { name: 'syzygy:opensslFips203MlKem', value: String(opensslInfo.fips203MlKem) },
        { name: 'syzygy:opensslFips204MlDsa', value: String(opensslInfo.fips204MlDsa) },
        { name: 'syzygy:opensslFips205SlhDsa', value: String(opensslInfo.fips205SlhDsa) },
        { name: 'syzygy:opensslX25519MlKem768', value: String(opensslInfo.hybridTlsKem) },
        { name: 'syzygy:quantumReadinessScore', value: String(quantumReadinessScore) },
      ],
    },
    components,
    compositions: [
      {
        aggregate: 'complete',
        assemblies: components.map((c) => c['bom-ref']),
      },
    ],
    syzygyAuditSummary: {
      scannedFiles,
      totalAlgorithmsDetected: components.length,
      quantumSafeCount,
      transitionalCount,
      quantumVulnerableCount,
      brokenDeprecatedCount: brokenCount,
      quantumReadinessScore,
      cnsa2ReadyRuntime: opensslInfo.fips203MlKem && opensslInfo.fips204MlDsa && opensslInfo.fips205SlhDsa,
      opensslRuntime: opensslInfo,
      tlsProbe: tlsProbe || null,
    },
  };

  return cbom;
}

async function main() {
  const opts = parseArgs(process.argv);
  if (opts.version) {
    console.log(`@syzygy-pqc/cbom-scan v${TOOL_VERSION}`);
    process.exit(0);
  }
  if (opts.help) {
    console.log(`@syzygy-pqc/cbom-scan v${TOOL_VERSION} — CycloneDX 1.6 Post-Quantum CBOM Scanner

Usage:
  syzygy-cbom-scan --dir <path> [--out <cbom.json>] [--tls <host:443>] [--openssl <bin>] [--fail-on-quantum-vulnerable]

Options:
  -d, --dir <path>                  Directory to scan (default: .)
  -o, --out <file>                  Write CycloneDX 1.6 JSON to file
  --tls <host[:port]>               Run optional live TLS 1.3 X25519MLKEM768 probe
  --openssl <path>                  Explicit OpenSSL 3.5+ binary path
  --fail-on-quantum-vulnerable      Exit 2 if quantum-vulnerable or broken algorithms are detected
  -q, --quiet                       Suppress human-readable stdout summary
  -v, --version                     Print version
  -h, --help                        Show help`);
    process.exit(0);
  }

  const opensslInfo = detectOpenSsl(opts.openssl);
  const scan = scanDirectory(opts.dir);
  const tlsProbe = opts.tls ? await probeTlsTarget(opts.tls, opensslInfo) : null;
  const cbom = buildCycloneDx16Cbom({ ...scan, opensslInfo, tlsProbe });

  const jsonOut = `${JSON.stringify(cbom, null, 2)}\n`;
  if (opts.out) {
    fs.mkdirSync(path.dirname(path.resolve(opts.out)), { recursive: true });
    fs.writeFileSync(opts.out, jsonOut, 'utf8');
  } else if (opts.format === 'cyclonedx') {
    process.stdout.write(jsonOut);
  }

  if (!opts.quiet && (opts.out || opts.format === 'summary')) {
    const s = cbom.syzygyAuditSummary;
    console.log(`[SYZYGY CBOM-SCAN v${TOOL_VERSION}] CycloneDX 1.6 CBOM generated`);
    console.log(`  Target: ${path.basename(scan.absDir)} (${s.scannedFiles} files scanned)`);
    console.log(`  OpenSSL Runtime: ${opensslInfo.version} | FIPS-203=${opensslInfo.fips203MlKem} FIPS-204=${opensslInfo.fips204MlDsa} FIPS-205=${opensslInfo.fips205SlhDsa} X25519MLKEM768=${opensslInfo.hybridTlsKem}`);
    console.log(`  Algorithms: ${s.totalAlgorithmsDetected} total | Quantum-Safe=${s.quantumSafeCount} Transitional=${s.transitionalCount} Quantum-Vulnerable=${s.quantumVulnerableCount} Broken=${s.brokenDeprecatedCount}`);
    console.log(`  Quantum Readiness Score: ${s.quantumReadinessScore}/100`);
    if (tlsProbe) {
      console.log(`  TLS Probe (${tlsProbe.target}): reachable=${tlsProbe.reachable} proto=${tlsProbe.protocol || 'N/A'} X25519MLKEM768=${tlsProbe.x25519MlKem768Negotiated}`);
    }
    if (opts.out) console.log(`  Output written: ${opts.out}`);
  }

  if (opts.failOnQuantumVulnerable && (cbom.syzygyAuditSummary.quantumVulnerableCount > 0 || cbom.syzygyAuditSummary.brokenDeprecatedCount > 0)) {
    process.exit(2);
  }
}

main().catch((err) => {
  console.error(`[SYZYGY CBOM-SCAN ERROR] ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
