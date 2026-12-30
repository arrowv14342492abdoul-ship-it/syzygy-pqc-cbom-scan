/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/cbom-scan v1.1.0 — Zero-Dependency Post-Quantum CBOM Scanner Core Library
 * Engineered by Syzygy Holdings B.V. (Netherlands / EU) and independent standalone
 * Syzygy Defense, Inc. (Delaware, USA).
 *
 * Capabilities:
 *  - Strict schema-valid CycloneDX 1.6 Cryptographic Bill of Materials (zero non-standard root keys)
 *  - Real OASIS SARIF 2.1.0 output for GitHub Code Scanning / CI gates
 *  - Accurate per-parameter NIST FIPS 203 / 204 / 205 (all 12 SLH-DSA OIDs), RSA, ECDSA, and broken OIDs
 *  - Native Node crypto.X509Certificate PEM/CRT parsing
 *  - Comment-aware static analysis with --ignore filtering
 *  - Real OpenSSL 3.5+ PQC runtime audit & RFC 1123 validated TLS 1.3 X25519MLKEM768 probing
 */

import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';

export const TOOL_VERSION = '1.1.0';

export const DEFAULT_IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  '.next',
  '.cache',
  'coverage',
  '__pycache__',
  '.venv',
]);

export const SCANNABLE_EXTS = new Set([
  '.ts', '.tsx', '.js', '.mjs', '.cjs', '.jsx',
  '.py', '.go', '.rs', '.java', '.kt', '.swift', '.c', '.cc', '.cpp', '.h', '.hpp', '.cs',
  '.yaml', '.yml', '.json', '.toml', '.ini', '.conf', '.cfg', '.env', '.properties',
  '.tf', '.hcl', '.sh', '.bash', '.dockerfile', '.pem', '.crt', '.cer', '.pub', '.xml', '.sql',
]);

/**
 * Per-parameter cryptographic signature catalog mapped strictly to NIST/IETF OIDs & CycloneDX 1.6 enums.
 */
export const CRYPTO_SIGNATURES = [
  // --- NIST FIPS 203 (ML-KEM) ---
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
    remediation: 'NIST Level 3 compliant; use ML-KEM-1024 for CNSA 2.0 NSS/TS workloads.',
    pattern: /\b(ML[-_]?KEM[-_]?768|KYBER[-_]?768|id-alg-ml-kem-768)\b/gi,
  },
  {
    id: 'ml-kem-512',
    name: 'ML-KEM-512',
    standard: 'NIST FIPS 203 (Cat 1)',
    primitive: 'kem',
    parameterSetIdentifier: '512',
    nistQuantumSecurityLevel: 1,
    oid: '2.16.840.1.101.3.4.4.1',
    cryptoFunctions: ['encapsulate', 'decapsulate', 'keygen'],
    tier: 'QUANTUM_SAFE',
    remediation: 'NIST Level 1 compliant; prefer ML-KEM-768/1024 for long-term confidentiality.',
    pattern: /\b(ML[-_]?KEM[-_]?512|KYBER[-_]?512|id-alg-ml-kem-512)\b/gi,
  },
  {
    id: 'x25519-mlkem768',
    name: 'X25519MLKEM768',
    standard: 'IETF TLS 1.3 Hybrid PQ KEM (IANA NamedGroup 0x11EC)',
    primitive: 'kem',
    parameterSetIdentifier: 'X25519MLKEM768',
    nistQuantumSecurityLevel: 3,
    oid: null, // TLS NamedGroup 0x11EC has no NIST/IETF X.509 OID; never assign unrelated private/OpenSSH OIDs
    tlsNamedGroupHex: '0x11EC',
    cryptoFunctions: ['encapsulate', 'decapsulate', 'keyderive'],
    tier: 'QUANTUM_SAFE',
    remediation: 'Recommended hybrid TLS 1.3 key agreement against Harvest-Now-Decrypt-Later (HNDL).',
    pattern: /\b(X25519MLKEM768|X25519Kyber768)\b/gi,
  },

  // --- NIST FIPS 204 (ML-DSA) ---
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
    id: 'ml-dsa-44',
    name: 'ML-DSA-44',
    standard: 'NIST FIPS 204 (Cat 2)',
    primitive: 'signature',
    parameterSetIdentifier: '44',
    nistQuantumSecurityLevel: 2,
    oid: '2.16.840.1.101.3.4.3.17',
    cryptoFunctions: ['sign', 'verify', 'keygen'],
    tier: 'QUANTUM_SAFE',
    remediation: 'NIST Level 2 compliant; upgrade to ML-DSA-65/87 for high-assurance signing.',
    pattern: /\b(ML[-_]?DSA[-_]?44|MLDSA44|DILITHIUM[-_]?2|id-ml-dsa-44)\b/gi,
  },

  // --- NIST FIPS 205 (All 12 distinct SLH-DSA OIDs: 2.16.840.1.101.3.4.3.20..31) ---
  ...[
    ['slh-dsa-sha2-128s', 'SLH-DSA-SHA2-128s', 'SHA2-128s', 1, '2.16.840.1.101.3.4.3.20'],
    ['slh-dsa-sha2-128f', 'SLH-DSA-SHA2-128f', 'SHA2-128f', 1, '2.16.840.1.101.3.4.3.21'],
    ['slh-dsa-sha2-192s', 'SLH-DSA-SHA2-192s', 'SHA2-192s', 3, '2.16.840.1.101.3.4.3.22'],
    ['slh-dsa-sha2-192f', 'SLH-DSA-SHA2-192f', 'SHA2-192f', 3, '2.16.840.1.101.3.4.3.23'],
    ['slh-dsa-sha2-256s', 'SLH-DSA-SHA2-256s', 'SHA2-256s', 5, '2.16.840.1.101.3.4.3.24'],
    ['slh-dsa-sha2-256f', 'SLH-DSA-SHA2-256f', 'SHA2-256f', 5, '2.16.840.1.101.3.4.3.25'],
    ['slh-dsa-shake-128s', 'SLH-DSA-SHAKE-128s', 'SHAKE-128s', 1, '2.16.840.1.101.3.4.3.26'],
    ['slh-dsa-shake-128f', 'SLH-DSA-SHAKE-128f', 'SHAKE-128f', 1, '2.16.840.1.101.3.4.3.27'],
    ['slh-dsa-shake-192s', 'SLH-DSA-SHAKE-192s', 'SHAKE-192s', 3, '2.16.840.1.101.3.4.3.28'],
    ['slh-dsa-shake-192f', 'SLH-DSA-SHAKE-192f', 'SHAKE-192f', 3, '2.16.840.1.101.3.4.3.29'],
    ['slh-dsa-shake-256s', 'SLH-DSA-SHAKE-256s', 'SHAKE-256s', 5, '2.16.840.1.101.3.4.3.30'],
    ['slh-dsa-shake-256f', 'SLH-DSA-SHAKE-256f', 'SHAKE-256f', 5, '2.16.840.1.101.3.4.3.31'],
  ].map(([id, name, param, lvl, oid]) => ({
    id,
    name,
    standard: 'NIST FIPS 205 (Orthogonal Stateless Hash-Based Signature)',
    primitive: 'signature',
    parameterSetIdentifier: param,
    nistQuantumSecurityLevel: lvl,
    oid,
    cryptoFunctions: ['sign', 'verify', 'keygen'],
    tier: 'QUANTUM_SAFE',
    remediation: 'FIPS 205 stateless hash-based signature (orthogonal archival WORM anchor alongside CNSA 2.0).',
    pattern: new RegExp(`\\b${name.replace(/-/g, '[-_]?')}\\b`, 'gi'),
  })),

  // --- NIST SP 800-208 Stateful Hash-Based Signatures (distinct LMS vs XMSS) ---
  {
    id: 'hss-lms',
    name: 'HSS-LMS',
    standard: 'NIST SP 800-208 / RFC 8554 (CNSA 2.0 Firmware)',
    primitive: 'signature',
    parameterSetIdentifier: 'LMS-SHA256',
    nistQuantumSecurityLevel: 5,
    oid: '1.2.840.113549.1.9.16.3.17',
    cryptoFunctions: ['sign', 'verify'],
    tier: 'QUANTUM_SAFE',
    remediation: 'Verify monotonic hardware state counters to prevent stateful LMS leaf reuse.',
    pattern: /\b(HSS[-_]?LMS|LMS[-_]?SHA256|id-alg-hss-lms-hashsig)\b/gi,
  },
  {
    id: 'xmss',
    name: 'XMSS/XMSS^MT',
    standard: 'NIST SP 800-208 / RFC 8391 (CNSA 2.0 Firmware)',
    primitive: 'signature',
    parameterSetIdentifier: 'XMSS-SHA2',
    nistQuantumSecurityLevel: 5,
    oid: '0.4.0.127.0.15.1.1.13.0',
    cryptoFunctions: ['sign', 'verify'],
    tier: 'QUANTUM_SAFE',
    remediation: 'Verify monotonic hardware state counters to prevent stateful XMSS leaf reuse.',
    pattern: /\b(XMSSMT|XMSS\^MT|XMSS[-_]?SHA2)\b/gi,
  },

  // --- Symmetric & Hashing (Accurate NIST Quantum Levels) ---
  {
    id: 'aes-256-gcm',
    name: 'AES-256-GCM',
    standard: 'NIST FIPS 197 / SP 800-38D (CNSA 2.0)',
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
    standard: 'NIST FIPS 180-4 (CNSA 2.0 Minimum)',
    primitive: 'hash',
    parameterSetIdentifier: '384',
    nistQuantumSecurityLevel: 3, // Accurate NIST Level 3 (192-bit quantum preimage/collision bound)
    oid: '2.16.840.1.101.3.4.2.2',
    cryptoFunctions: ['digest'],
    tier: 'QUANTUM_SAFE',
    remediation: 'CNSA 2.0 minimum compliant digest function (NIST Quantum Level 3).',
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
    id: 'sha3-512',
    name: 'SHA3-512',
    standard: 'NIST FIPS 202',
    primitive: 'hash',
    parameterSetIdentifier: '512',
    nistQuantumSecurityLevel: 5,
    oid: '2.16.840.1.101.3.4.2.10',
    cryptoFunctions: ['digest'],
    tier: 'QUANTUM_SAFE',
    remediation: 'Quantum-resistant sponge hash (Keccak) ideal for dual-family hash combiners.',
    pattern: /\b(sha3[-_]?512)\b/gi,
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
    remediation: 'Acceptable for commercial integrity; upgrade to SHA-384/SHA-512 for CNSA 2.0.',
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
    remediation: 'Quantum-resistant extensible output function used internally by FIPS 203/204/205.',
    pattern: /\b(shake[-_]?256)\b/gi,
  },

  // --- Quantum-Vulnerable Asymmetric (Per-Keysize & Per-Curve Distinct Entries!) ---
  {
    id: 'rsa-1024',
    name: 'RSA-1024',
    standard: 'PKCS #1 (Disallowed by NIST SP 800-131A & Shor Vulnerable)',
    primitive: 'pke',
    parameterSetIdentifier: '1024',
    nistQuantumSecurityLevel: 0,
    oid: '1.2.840.113549.1.1.1',
    cryptoFunctions: ['encrypt', 'sign', 'verify'],
    tier: 'BROKEN_DEPRECATED',
    remediation: 'IMMEDIATE REMEDIATION: 1024-bit RSA is classically weak and quantum-broken; migrate to ML-KEM-1024 / ML-DSA-87.',
    pattern: /\bRSA[-_ ]?1024\b/gi,
  },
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
    remediation: 'Migrate key exchange to ML-KEM-1024 / X25519MLKEM768 and signatures to ML-DSA-87 before 2030.',
    pattern: /\b(RSA[-_ ]?2048|RSA_PKCS1|RSASSA-PKCS1|RSA-OAEP|generateKeyPair(?:Sync)?\(['"]rsa['"])\b/gi,
  },
  {
    id: 'rsa-3072',
    name: 'RSA-3072',
    standard: 'PKCS #1 / FIPS 186-5 (Shor Vulnerable)',
    primitive: 'pke',
    parameterSetIdentifier: '3072',
    nistQuantumSecurityLevel: 0,
    oid: '1.2.840.113549.1.1.1',
    cryptoFunctions: ['encrypt', 'sign', 'verify', 'keyderive'],
    tier: 'QUANTUM_VULNERABLE',
    remediation: 'Shor-vulnerable; transition to ML-KEM-1024 / ML-DSA-87 per CNSA 2.0 timeline.',
    pattern: /\bRSA[-_ ]?3072\b/gi,
  },
  {
    id: 'rsa-4096',
    name: 'RSA-4096',
    standard: 'PKCS #1 / FIPS 186-5 (Shor Vulnerable)',
    primitive: 'pke',
    parameterSetIdentifier: '4096',
    nistQuantumSecurityLevel: 0,
    oid: '1.2.840.113549.1.1.1',
    cryptoFunctions: ['encrypt', 'sign', 'verify', 'keyderive'],
    tier: 'QUANTUM_VULNERABLE',
    remediation: 'Larger RSA keys remain Shor-vulnerable; migrate to ML-KEM-1024 / ML-DSA-87.',
    pattern: /\bRSA[-_ ]?4096\b/gi,
  },
  {
    id: 'ecdsa-p256',
    name: 'ECDSA-P256',
    standard: 'FIPS 186-5 secp256r1 (Shor Vulnerable)',
    primitive: 'signature',
    parameterSetIdentifier: 'secp256r1',
    nistQuantumSecurityLevel: 0,
    oid: '1.2.840.10045.3.1.7',
    cryptoFunctions: ['sign', 'verify'],
    tier: 'QUANTUM_VULNERABLE',
    remediation: 'Pair with ML-DSA-87 composite signatures and cut over to FIPS 204.',
    pattern: /\b(prime256v1|secp256r1|P-256|ES256)\b/g,
  },
  {
    id: 'ecdsa-p384',
    name: 'ECDSA-P384',
    standard: 'FIPS 186-5 secp384r1 (Shor Vulnerable)',
    primitive: 'signature',
    parameterSetIdentifier: 'secp384r1',
    nistQuantumSecurityLevel: 0,
    oid: '1.3.132.0.34',
    cryptoFunctions: ['sign', 'verify'],
    tier: 'QUANTUM_VULNERABLE',
    remediation: 'Pair with ML-DSA-87 composite signatures and cut over to FIPS 204.',
    pattern: /\b(secp384r1|P-384|ES384)\b/g,
  },
  {
    id: 'ecdsa-secp256k1',
    name: 'ECDSA-secp256k1',
    standard: 'SEC 2 secp256k1 (Shor Vulnerable)',
    primitive: 'signature',
    parameterSetIdentifier: 'secp256k1',
    nistQuantumSecurityLevel: 0,
    oid: '1.3.132.0.10',
    cryptoFunctions: ['sign', 'verify'],
    tier: 'QUANTUM_VULNERABLE',
    remediation: 'Shor-vulnerable curve; add ML-DSA-87 co-signing for long-lived custody/attestations.',
    pattern: /\b(secp256k1)\b/g,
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

  // --- Broken / Deprecated Classical (Distinct per-algorithm OIDs!) ---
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
    remediation: 'IMMEDIATE REMEDIATION: Replace MD5 with SHA-384 or SHA-512.',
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
    id: 'des',
    name: 'DES',
    standard: 'NIST SP 800-131A (Disallowed 56-bit)',
    primitive: 'block-cipher',
    parameterSetIdentifier: '56',
    nistQuantumSecurityLevel: 0,
    oid: '1.3.14.3.2.7',
    cryptoFunctions: ['encrypt', 'decrypt'],
    tier: 'BROKEN_DEPRECATED',
    remediation: 'IMMEDIATE REMEDIATION: Replace DES with AES-256-GCM.',
    pattern: /createCipheriv\(['"]des(?:-cbc|-ecb)?['"]/gi,
  },
  {
    id: '3des',
    name: '3DES (Triple-DES)',
    standard: 'NIST SP 800-131A (Disallowed)',
    primitive: 'block-cipher',
    parameterSetIdentifier: '112',
    nistQuantumSecurityLevel: 0,
    oid: '1.2.840.113549.3.7',
    cryptoFunctions: ['encrypt', 'decrypt'],
    tier: 'BROKEN_DEPRECATED',
    remediation: 'IMMEDIATE REMEDIATION: Replace 3DES with AES-256-GCM.',
    pattern: /\b(des-ede3|3DES)\b/gi,
  },
  {
    id: 'rc4',
    name: 'RC4',
    standard: 'RFC 7465 (Prohibited Stream Cipher)',
    primitive: 'stream-cipher',
    parameterSetIdentifier: '128',
    nistQuantumSecurityLevel: 0,
    oid: '1.2.840.113549.3.4',
    cryptoFunctions: ['encrypt', 'decrypt'],
    tier: 'BROKEN_DEPRECATED',
    remediation: 'IMMEDIATE REMEDIATION: Replace RC4 with AES-256-GCM or ChaCha20-Poly1305.',
    pattern: /\bRC4-SHA\b|createCipheriv\(['"]rc4['"]/gi,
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

/**
 * Strip single-line and block comments while preserving line counts so file:line evidence stays exact.
 */
export function stripCommentsPreservingLines(content, ext) {
  if (['.pem', '.crt', '.cer', '.pub', '.json', '.xml'].includes(ext)) return content;
  // Preserve line breaks inside /* ... */ block comments
  let out = content.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '));
  if (['.py', '.sh', '.bash', '.yaml', '.yml', '.toml', '.ini', '.conf', '.cfg', '.env', '.properties'].includes(ext)) {
    out = out.replace(/(^|\s)#[^\n]*/g, (m, p1) => p1 + ' '.repeat(m.length - p1.length));
  } else {
    // JS/TS/Java/Go/Rust/C/C++ // comments (avoid stripping https:// URLs)
    out = out.replace(/(^|[^:])\/\/[^\n]*/g, (m, p1) => p1 + ' '.repeat(m.length - p1.length));
  }
  return out;
}

/**
 * Parse real X.509 certificates embedded in .pem/.crt/.cer files via native Node crypto.X509Certificate.
 */
export function inspectX509PemBlocks(content, relPath) {
  const certs = [];
  const blocks = content.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
  if (!blocks) return certs;
  for (let i = 0; i < blocks.length; i += 1) {
    try {
      const x509 = new crypto.X509Certificate(blocks[i]);
      const keyType = x509.publicKey.asymmetricKeyType || 'unknown';
      const details = x509.publicKey.asymmetricKeyDetails || {};
      let mappedAlgId = null;
      if (keyType === 'rsa' || keyType === 'rsa-pss') {
        const bits = details.modulusLength || 2048;
        mappedAlgId = bits <= 1024 ? 'rsa-1024' : bits >= 4096 ? 'rsa-4096' : bits >= 3072 ? 'rsa-3072' : 'rsa-2048';
      } else if (keyType === 'ec') {
        const curve = String(details.namedCurve || '').toLowerCase();
        mappedAlgId = curve.includes('384') ? 'ecdsa-p384' : curve.includes('256k1') ? 'ecdsa-secp256k1' : 'ecdsa-p256';
      } else if (keyType === 'ed25519') {
        mappedAlgId = 'ed25519';
      } else if (/ml-dsa-87/i.test(keyType)) {
        mappedAlgId = 'ml-dsa-87';
      } else if (/ml-dsa-65/i.test(keyType)) {
        mappedAlgId = 'ml-dsa-65';
      }
      certs.push({
        location: relPath,
        index: i + 1,
        subject: x509.subject,
        issuer: x509.issuer,
        validFrom: x509.validFrom,
        validTo: x509.validTo,
        fingerprint256: x509.fingerprint256,
        keyType,
        modulusLength: details.modulusLength || null,
        namedCurve: details.namedCurve || null,
        mappedAlgId,
      });
    } catch {
      // Ignore malformed PEM cert blocks cleanly
    }
  }
  return certs;
}

/**
 * RFC 1123 hostname & IPv6 [host]:port validator preventing OpenSSL CLI flag injection (e.g. `-help:443`).
 */
export function parseTlsTarget(rawTarget) {
  const s = String(rawTarget || '').trim();
  if (!s || s.startsWith('-')) {
    throw new Error(`Invalid --tls target '${s}': hostname must not start with '-'`);
  }
  let host;
  let port = 443;
  if (s.startsWith('[')) {
    const m = s.match(/^\[([0-9a-fA-F:]+)\](?::(\d{1,5}))?$/);
    if (!m) throw new Error(`Invalid IPv6 --tls target '${s}'`);
    host = m[1];
    if (m[2]) port = Number(m[2]);
  } else {
    const idx = s.lastIndexOf(':');
    if (idx !== -1 && s.indexOf(':') === idx) {
      host = s.slice(0, idx);
      port = Number(s.slice(idx + 1));
    } else {
      host = s;
    }
    if (!/^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(host)) {
      throw new Error(`Invalid RFC 1123 hostname in --tls target: '${host}'`);
    }
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid port in --tls target: '${rawTarget}'`);
  }
  return { host, port };
}

export function detectOpenSsl(explicitPath) {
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
      return {
        available: true,
        binary: bin,
        version: versionStr,
        isOpenSsl35Plus: /OpenSSL\s+3\.([5-9]|\d{2,})\./i.test(versionStr),
        fips203MlKem: /ML-KEM-1024/i.test(kemOut),
        hybridTlsKem: /X25519MLKEM768/i.test(kemOut),
        fips204MlDsa: /ML-DSA-87/i.test(sigOut),
        fips205SlhDsa: /SLH-DSA/i.test(sigOut),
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

export async function probeTlsTarget(target, opensslInfo) {
  const { host, port } = parseTlsTarget(target);
  const started = Date.now();
  const connectArg = host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`;

  if (opensslInfo.available && opensslInfo.hybridTlsKem) {
    const r = spawnSync(
      opensslInfo.binary,
      ['s_client', '-connect', connectArg, '-servername', host, '-tls1_3', '-groups', 'X25519MLKEM768:X25519', '-brief'],
      { input: 'Q\n', encoding: 'utf8', timeout: 8000 },
    );
    const combined = `${r.stdout || ''}\n${r.stderr || ''}`;
    const negotiatedGroup = combined.match(/Server Temp Key:\s*(.+)|Negotiated TLS1\.3 group:\s*(.+)/i);
    const cipherMatch = combined.match(/Ciphersuite:\s*(\S+)/i);
    const protocolMatch = combined.match(/Protocol version:\s*(\S+)/i);
    const groupText = (negotiatedGroup?.[1] || negotiatedGroup?.[2] || '').trim();
    const pqNegotiated = /MLKEM|Kyber/i.test(groupText) || /X25519MLKEM768/i.test(combined);
    return {
      target: connectArg,
      reachable: r.status === 0 || Boolean(cipherMatch),
      backend: opensslInfo.version,
      protocol: protocolMatch?.[1] || 'UNKNOWN',
      cipher: cipherMatch?.[1] || 'UNKNOWN',
      keyExchangeGroup: groupText || 'UNKNOWN',
      x25519MlKem768Negotiated: pqNegotiated,
      latencyMs: Date.now() - started,
    };
  }

  return new Promise((resolve) => {
    const socket = tls.connect({ host, port, servername: host, rejectUnauthorized: false, timeout: 6000 }, () => {
      const cipher = socket.getCipher();
      const protocol = socket.getProtocol();
      socket.end();
      resolve({
        target: connectArg,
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
        target: connectArg,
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
        target: connectArg,
        reachable: false,
        backend: opensslInfo.version,
        error: 'TLS probe timed out after 6000ms',
        x25519MlKem768Negotiated: false,
        latencyMs: Date.now() - started,
      });
    });
  });
}

function matchesIgnore(relPath, ignorePatterns) {
  for (const pat of ignorePatterns) {
    if (!pat) continue;
    const norm = pat.replace(/\\/g, '/').replace(/^\.\//, '');
    if (norm.includes('*')) {
      const rx = new RegExp(`^${norm.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*\*/g, '.*').replace(/\*/g, '[^/]*')}$`);
      if (rx.test(relPath)) return true;
    } else if (relPath === norm || relPath.startsWith(`${norm}/`) || relPath.includes(`/${norm}/`) || relPath.endsWith(`/${norm}`)) {
      return true;
    }
  }
  return false;
}

export function collectFiles(rootDir, { ignore = [] } = {}, baseDir = rootDir, out = []) {
  const entries = fs.readdirSync(rootDir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const full = path.join(rootDir, entry.name);
    const rel = path.relative(baseDir, full).replace(/\\/g, '/');
    if (matchesIgnore(rel, ignore)) continue;
    if (entry.isDirectory()) {
      if (DEFAULT_IGNORED_DIRS.has(entry.name) || DEFAULT_IGNORED_DIRS.has(rel)) continue;
      collectFiles(full, { ignore }, baseDir, out);
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      const base = entry.name.toLowerCase();
      if (!SCANNABLE_EXTS.has(ext) && base !== 'dockerfile') continue;
      try {
        const st = fs.statSync(full);
        if (st.size > 2 * 1024 * 1024) continue;
        out.push({ full, rel, ext, size: st.size });
      } catch {
        // Ignore transient vanished files
      }
    }
  }
  return out;
}

export function scanDirectory(targetDir, options = {}) {
  const absDir = path.resolve(targetDir);
  if (!fs.existsSync(absDir)) {
    throw new Error(`Target directory does not exist: ${absDir}`);
  }
  const ignore = Array.isArray(options.ignore) ? options.ignore : [];
  const includeComments = Boolean(options.includeComments);
  const files = collectFiles(absDir, { ignore });
  const findings = new Map();
  const certificates = [];

  const sigById = new Map(CRYPTO_SIGNATURES.map((s) => [s.id, s]));

  const addFinding = (sig, relPath, occ) => {
    if (!findings.has(sig.id)) {
      findings.set(sig.id, { spec: sig, occurrences: [], fileSet: new Set() });
    }
    const entry = findings.get(sig.id);
    entry.fileSet.add(relPath);
    if (entry.occurrences.length < 40) entry.occurrences.push(occ);
  };

  for (const file of files) {
    const rawContent = fs.readFileSync(file.full, 'utf8');

    // 1. Real native X.509 PEM certificate inspection via crypto.X509Certificate
    if (rawContent.includes('-----BEGIN CERTIFICATE-----')) {
      const parsedCerts = inspectX509PemBlocks(rawContent, file.rel);
      for (const c of parsedCerts) {
        certificates.push(c);
        if (c.mappedAlgId && sigById.has(c.mappedAlgId)) {
          addFinding(sigById.get(c.mappedAlgId), file.rel, {
            location: file.rel,
            line: 1,
            additionalContext: `X.509 cert #${c.index} (${c.keyType}${c.modulusLength ? ` ${c.modulusLength}b` : c.namedCurve ? ` ${c.namedCurve}` : ''}) subj=${c.subject.slice(0, 60)}`,
          });
        }
      }
    }

    // 2. Comment-stripped static cryptographic inventory
    const content = includeComments ? rawContent : stripCommentsPreservingLines(rawContent, file.ext);
    const lines = content.split('\n');
    for (const sig of CRYPTO_SIGNATURES) {
      sig.pattern.lastIndex = 0;
      if (!sig.pattern.test(content)) continue;
      let perFileCount = 0;
      for (let i = 0; i < lines.length; i += 1) {
        sig.pattern.lastIndex = 0;
        const m = sig.pattern.exec(lines[i]);
        if (m) {
          addFinding(sig, file.rel, {
            location: file.rel,
            line: i + 1,
            additionalContext: lines[i].trim().slice(0, 120),
          });
          perFileCount += 1;
          if (perFileCount >= 8) break;
        }
      }
    }
  }

  return { absDir, scannedFiles: files.length, findings, certificates };
}

/**
 * Build STRICT schema-valid CycloneDX 1.6 CBOM JSON (zero non-standard root properties!).
 * Returns `{ cbom, summary }`.
 */
export function buildCycloneDx16Cbom({ absDir, scannedFiles, findings, certificates = [], opensslInfo, tlsProbe }) {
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

    const cryptoProperties = {
      assetType: 'algorithm',
      algorithmProperties: {
        primitive: spec.primitive,
        parameterSetIdentifier: spec.parameterSetIdentifier,
        executionEnvironment: 'software-plain-ram',
        implementationPlatform: process.arch,
        cryptoFunctions: spec.cryptoFunctions,
        nistQuantumSecurityLevel: spec.nistQuantumSecurityLevel,
      },
    };
    if (spec.oid) {
      cryptoProperties.oid = spec.oid;
    }

    const props = [
      { name: 'syzygy:quantumReadinessTier', value: spec.tier },
      { name: 'syzygy:affectedFileCount', value: String(fileSet.size) },
      { name: 'syzygy:cnsa2Remediation', value: spec.remediation },
    ];
    if (spec.tlsNamedGroupHex) {
      props.push({ name: 'syzygy:ianaTlsNamedGroup', value: spec.tlsNamedGroupHex });
    }

    components.push({
      type: 'cryptographic-asset',
      'bom-ref': `crypto-alg-${spec.id}`,
      name: spec.name,
      version: spec.parameterSetIdentifier,
      description: `${spec.standard} — ${spec.remediation}`,
      cryptoProperties,
      evidence: { occurrences },
      properties: props,
    });
  }

  // Emit real CycloneDX 1.6 certificate components for parsed X.509 PEM files
  for (let i = 0; i < certificates.length; i += 1) {
    const cert = certificates[i];
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': `crypto-cert-${i + 1}`,
      name: `${cert.location}#cert-${cert.index}`,
      version: cert.keyType,
      cryptoProperties: {
        assetType: 'certificate',
        certificateProperties: {
          subjectName: cert.subject,
          issuerName: cert.issuer,
          notValidBefore: new Date(cert.validFrom).toISOString(),
          notValidAfter: new Date(cert.validTo).toISOString(),
          certificateFormat: 'X.509',
          certificateExtension: 'pem',
        },
      },
      properties: [
        { name: 'syzygy:fingerprintSha256', value: cert.fingerprint256 },
        { name: 'syzygy:publicKeyType', value: cert.keyType },
        ...(cert.mappedAlgId ? [{ name: 'syzygy:mappedAlgorithmId', value: cert.mappedAlgId }] : []),
      ],
    });
  }

  const algTotal = quantumSafeCount + transitionalCount + quantumVulnerableCount + brokenCount;
  const totalAlgs = Math.max(1, algTotal);
  const baseSafeRatio = algTotal === 0 ? 1 : (quantumSafeCount + 0.65 * transitionalCount) / totalAlgs;
  const opensslBonus = opensslInfo.fips203MlKem && opensslInfo.fips204MlDsa && opensslInfo.fips205SlhDsa ? 15 : 0;
  const brokenPenalty = brokenCount * 12;
  const vulnPenalty = Math.min(28, quantumVulnerableCount * 5);
  const quantumReadinessScore = Math.max(
    0,
    Math.min(100, Math.round(baseSafeRatio * 85 + opensslBonus - brokenPenalty - vulnPenalty)),
  );

  const cnsa2ReadyRuntime = Boolean(opensslInfo.fips203MlKem && opensslInfo.fips204MlDsa && opensslInfo.fips205SlhDsa);

  const summary = {
    scannedFiles,
    certificatesParsed: certificates.length,
    totalAlgorithmsDetected: algTotal,
    quantumSafeCount,
    transitionalCount,
    quantumVulnerableCount,
    brokenDeprecatedCount: brokenCount,
    quantumReadinessScore,
    cnsa2ReadyRuntime,
    opensslRuntime: opensslInfo,
    tlsProbe: tlsProbe || null,
  };

  const metadataProperties = [
    { name: 'syzygy:scannedFileCount', value: String(scannedFiles) },
    { name: 'syzygy:certificatesParsed', value: String(certificates.length) },
    { name: 'syzygy:totalAlgorithmsDetected', value: String(algTotal) },
    { name: 'syzygy:quantumSafeCount', value: String(quantumSafeCount) },
    { name: 'syzygy:transitionalCount', value: String(transitionalCount) },
    { name: 'syzygy:quantumVulnerableCount', value: String(quantumVulnerableCount) },
    { name: 'syzygy:brokenDeprecatedCount', value: String(brokenCount) },
    { name: 'syzygy:quantumReadinessScore', value: String(quantumReadinessScore) },
    { name: 'syzygy:cnsa2ReadyRuntime', value: String(cnsa2ReadyRuntime) },
    { name: 'syzygy:opensslVersion', value: opensslInfo.version },
    { name: 'syzygy:opensslFips203MlKem', value: String(opensslInfo.fips203MlKem) },
    { name: 'syzygy:opensslFips204MlDsa', value: String(opensslInfo.fips204MlDsa) },
    { name: 'syzygy:opensslFips205SlhDsa', value: String(opensslInfo.fips205SlhDsa) },
    { name: 'syzygy:opensslX25519MlKem768', value: String(opensslInfo.hybridTlsKem) },
  ];

  if (tlsProbe) {
    metadataProperties.push(
      { name: 'syzygy:tlsProbeTarget', value: String(tlsProbe.target) },
      { name: 'syzygy:tlsProbeReachable', value: String(tlsProbe.reachable) },
      { name: 'syzygy:tlsProbeX25519MlKem768', value: String(tlsProbe.x25519MlKem768Negotiated) },
    );
  }

  // Strictly CycloneDX 1.6 root properties ONLY (additionalProperties: false compliant!)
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
            publisher: 'Syzygy Holdings B.V.',
          },
        ],
      },
      component: {
        type: 'application',
        'bom-ref': 'scanned-target-root',
        name: path.basename(absDir) || 'workspace',
        version: 'workspace-scan',
      },
      properties: metadataProperties,
    },
    components,
    compositions: [
      {
        aggregate: 'complete',
        assemblies: components.map((c) => c['bom-ref']),
      },
    ],
  };

  return { cbom, summary };
}

/**
 * Emit valid OASIS SARIF 2.1.0 JSON for CI/CD Code Scanning upload (`--format sarif`).
 */
export function buildSarif210({ findings, summary }) {
  const results = [];
  const rules = [];
  for (const [, entry] of findings) {
    const { spec, occurrences } = entry;
    if (spec.tier !== 'QUANTUM_VULNERABLE' && spec.tier !== 'BROKEN_DEPRECATED') continue;
    const ruleId = `PQC-${spec.id.toUpperCase()}`;
    const level = spec.tier === 'BROKEN_DEPRECATED' ? 'error' : 'warning';
    rules.push({
      id: ruleId,
      name: spec.name,
      shortDescription: { text: `${spec.name} (${spec.standard})` },
      help: { text: spec.remediation },
      defaultConfiguration: { level },
      properties: {
        tags: ['cryptography', 'post-quantum', spec.tier.toLowerCase()],
        nistQuantumSecurityLevel: spec.nistQuantumSecurityLevel,
        ...(spec.oid ? { oid: spec.oid } : {}),
      },
    });
    for (const occ of occurrences) {
      results.push({
        ruleId,
        level,
        message: { text: `${spec.name} detected (${spec.tier}): ${spec.remediation}` },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: occ.location },
              region: { startLine: occ.line || 1 },
            },
          },
        ],
      });
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: '@syzygy-pqc/cbom-scan',
            version: TOOL_VERSION,
            informationUri: 'https://syzygy-pqc.eu/?dealroom=commercial&pkg=cbom-scan',
            rules,
          },
        },
        properties: {
          quantumReadinessScore: summary.quantumReadinessScore,
          quantumVulnerableCount: summary.quantumVulnerableCount,
          brokenDeprecatedCount: summary.brokenDeprecatedCount,
        },
        results,
      },
    ],
  };
}
