/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Real FIPS 203 (ML-KEM-1024), FIPS 204 (ML-DSA-87), and FIPS 205 (SLH-DSA-SHAKE-256s)
 * cryptographic primitives via @noble/post-quantum for @syzygy-pqc/telco-5g-rpki-verify v1.0.0.
 */

import crypto from 'node:crypto';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_shake_256s } from '@noble/post-quantum/slh-dsa.js';

export const ML_KEM_1024_PK_BYTES = 1568;
export const ML_KEM_1024_CT_BYTES = 1568;
export const ML_DSA_87_PK_BYTES = 2592;
export const ML_DSA_87_SIG_BYTES = 4627;
export const SLH_DSA_256S_PK_BYTES = 64;
export const SLH_DSA_256S_SIG_BYTES = 29792;

export function canonicalizeJson(value) {
  if (value === null) return 'null';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error(`Non-finite number: ${String(value)}`);
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => (v === undefined ? 'null' : canonicalizeJson(v))).join(',')}]`;
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(value[k])}`).join(',')}}`;
}

export function stripAttestations(bundle) {
  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) return {};
  const out = {};
  for (const k of Object.keys(bundle)) {
    if (k === 'pqcAttestation') continue;
    out[k] = bundle[k];
  }
  return out;
}

export function computeDualDigest(payload, domain = 'SYZYGY-TELCO-5G-RPKI-V1') {
  const canonical = `${domain}:${canonicalizeJson(payload)}`;
  const sha512Hex = crypto.createHash('sha512').update(canonical, 'utf8').digest('hex');
  const sha3_512Hex = crypto.createHash('sha3-512').update(canonical, 'utf8').digest('hex');
  const dualCombinerHex = crypto
    .createHash('sha3-512')
    .update(`${domain}:COMBINER:${sha512Hex}:${sha3_512Hex}`, 'utf8')
    .digest('hex');
  return { domain, sha512Hex, sha3_512Hex, dualCombinerHex };
}

export function timingSafeHexMatch(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (!/^[0-9a-f]{128}$/i.test(a) || !/^[0-9a-f]{128}$/i.test(b)) return false;
  const ba = Buffer.from(a.toLowerCase(), 'utf8');
  const bb = Buffer.from(b.toLowerCase(), 'utf8');
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

function buildSigningTranscript(dualCombinerHex, purpose) {
  return new TextEncoder().encode(`SYZYGY-TELCO-5G-RPKI-PQC-V1:${purpose}:${String(dualCombinerHex).toLowerCase()}`);
}

const KEY_CACHE = new Map();

export function generateTelcoPqcKeySet(seedLabel = 'SYZYGY-TELCO-CORE-KEYSET-V1') {
  if (seedLabel && KEY_CACHE.has(seedLabel)) return KEY_CACHE.get(seedLabel);
  const mlDsaSeed = seedLabel
    ? new Uint8Array(crypto.createHash('sha256').update(`${seedLabel}:mldsa87`).digest())
    : undefined;
  const slhSeed = seedLabel
    ? new Uint8Array(
        Buffer.concat([
          crypto.createHash('sha256').update(`${seedLabel}:slh1`).digest(),
          crypto.createHash('sha256').update(`${seedLabel}:slh2`).digest(),
          crypto.createHash('sha256').update(`${seedLabel}:slh3`).digest(),
        ]),
      )
    : undefined;
  const kemSeed = seedLabel
    ? new Uint8Array(
        Buffer.concat([
          crypto.createHash('sha256').update(`${seedLabel}:kem1`).digest(),
          crypto.createHash('sha256').update(`${seedLabel}:kem2`).digest(),
        ]),
      )
    : undefined;

  const keySet = {
    mlDsa87: mlDsaSeed ? ml_dsa87.keygen(mlDsaSeed) : ml_dsa87.keygen(),
    slhDsa256s: slhSeed ? slh_dsa_shake_256s.keygen(slhSeed) : slh_dsa_shake_256s.keygen(),
    mlKem1024: kemSeed ? ml_kem1024.keygen(kemSeed) : ml_kem1024.keygen(),
  };
  if (seedLabel) KEY_CACHE.set(seedLabel, keySet);
  return keySet;
}

export function verifyMlDsa87Seal(dualCombinerHex, seal, purpose = 'ORAN-XAPP-HI1') {
  if (!seal || typeof seal !== 'object') return { valid: false, reason: 'Missing ML-DSA-87 attestation object.' };
  if (seal.algorithm !== 'ML-DSA-87' && seal.algorithm !== 'FIPS-204-ML-DSA-87') {
    return { valid: false, reason: `Unsupported ML-DSA algorithm: ${String(seal.algorithm)}` };
  }
  if (!timingSafeHexMatch(seal.signedDigestHex, dualCombinerHex)) {
    return { valid: false, reason: 'ML-DSA-87 signedDigestHex does not match recomputed dualCombinerHex.' };
  }
  const pkBuf = typeof seal.publicKeyBase64 === 'string' ? Buffer.from(seal.publicKeyBase64.trim(), 'base64') : null;
  const sigBuf = typeof seal.signatureBase64 === 'string' ? Buffer.from(seal.signatureBase64.trim(), 'base64') : null;
  if (!pkBuf || pkBuf.byteLength !== ML_DSA_87_PK_BYTES) {
    return { valid: false, reason: `Invalid ML-DSA-87 publicKey length: ${pkBuf ? pkBuf.byteLength : 0} (expected ${ML_DSA_87_PK_BYTES} B).` };
  }
  if (!sigBuf || sigBuf.byteLength !== ML_DSA_87_SIG_BYTES) {
    return { valid: false, reason: `Invalid ML-DSA-87 signature length: ${sigBuf ? sigBuf.byteLength : 0} (expected ${ML_DSA_87_SIG_BYTES} B).` };
  }
  try {
    const msg = buildSigningTranscript(dualCombinerHex, purpose);
    const ok = ml_dsa87.verify(new Uint8Array(sigBuf), msg, new Uint8Array(pkBuf));
    return ok ? { valid: true, reason: 'FIPS 204 ML-DSA-87 verified live via @noble/post-quantum.' } : { valid: false, reason: 'ML-DSA-87 cryptographic signature verification FAILED.' };
  } catch (err) {
    return { valid: false, reason: `ML-DSA-87 verify error: ${err instanceof Error ? err.message : String(err)}` };
  }
}

export function verifySlhDsa256sSeal(dualCombinerHex, seal, purpose = 'LI-RPKI-AUDIT') {
  if (!seal || typeof seal !== 'object') return { valid: false, reason: 'Missing SLH-DSA-SHAKE-256s archival audit seal.' };
  if (seal.algorithm !== 'SLH-DSA-SHAKE-256s' && seal.algorithm !== 'FIPS-205-SLH-DSA-SHAKE-256s') {
    return { valid: false, reason: `Unsupported SLH-DSA algorithm: ${String(seal.algorithm)}` };
  }
  if (!timingSafeHexMatch(seal.signedDigestHex, dualCombinerHex)) {
    return { valid: false, reason: 'SLH-DSA-256s signedDigestHex does not match recomputed dualCombinerHex.' };
  }
  const pkBuf = typeof seal.publicKeyBase64 === 'string' ? Buffer.from(seal.publicKeyBase64.trim(), 'base64') : null;
  const sigBuf = typeof seal.signatureBase64 === 'string' ? Buffer.from(seal.signatureBase64.trim(), 'base64') : null;
  if (!pkBuf || pkBuf.byteLength !== SLH_DSA_256S_PK_BYTES) {
    return { valid: false, reason: `Invalid SLH-DSA-256s publicKey length: ${pkBuf ? pkBuf.byteLength : 0} (expected ${SLH_DSA_256S_PK_BYTES} B).` };
  }
  if (!sigBuf || sigBuf.byteLength !== SLH_DSA_256S_SIG_BYTES) {
    return { valid: false, reason: `Invalid SLH-DSA-256s signature length: ${sigBuf ? sigBuf.byteLength : 0} (expected ${SLH_DSA_256S_SIG_BYTES} B).` };
  }
  try {
    const msg = buildSigningTranscript(dualCombinerHex, purpose);
    const ok = slh_dsa_shake_256s.verify(new Uint8Array(sigBuf), msg, new Uint8Array(pkBuf));
    return ok ? { valid: true, reason: 'FIPS 205 SLH-DSA-SHAKE-256s verified live via @noble/post-quantum.' } : { valid: false, reason: 'SLH-DSA-SHAKE-256s cryptographic signature verification FAILED.' };
  } catch (err) {
    return { valid: false, reason: `SLH-DSA-256s verify error: ${err instanceof Error ? err.message : String(err)}` };
  }
}

export function verifyMlKem1024Capsule(kemObj) {
  if (!kemObj || typeof kemObj !== 'object') return { valid: false, reason: 'Missing ML-KEM-1024 SEPP/SUCI key encapsulation.' };
  if (kemObj.algorithm !== 'ML-KEM-1024' && kemObj.algorithm !== 'FIPS-203-ML-KEM-1024') {
    return { valid: false, reason: `Unsupported KEM algorithm: ${String(kemObj.algorithm)} (expected ML-KEM-1024).` };
  }
  const pkBuf = typeof kemObj.publicKeyBase64 === 'string' ? Buffer.from(kemObj.publicKeyBase64.trim(), 'base64') : null;
  const ctBuf = typeof kemObj.cipherTextBase64 === 'string' ? Buffer.from(kemObj.cipherTextBase64.trim(), 'base64') : null;
  if (!pkBuf || pkBuf.byteLength !== ML_KEM_1024_PK_BYTES) {
    return { valid: false, reason: `Invalid ML-KEM-1024 publicKey length: ${pkBuf ? pkBuf.byteLength : 0} (expected ${ML_KEM_1024_PK_BYTES} B).` };
  }
  if (!ctBuf || ctBuf.byteLength !== ML_KEM_1024_CT_BYTES) {
    return { valid: false, reason: `Invalid ML-KEM-1024 cipherText length: ${ctBuf ? ctBuf.byteLength : 0} (expected ${ML_KEM_1024_CT_BYTES} B).` };
  }
  try {
    const probe = ml_kem1024.encapsulate(new Uint8Array(pkBuf));
    if (probe.cipherText.length !== ML_KEM_1024_CT_BYTES || probe.sharedSecret.length !== 32) {
      return { valid: false, reason: 'ML-KEM-1024 public key live encapsulation probe failed.' };
    }
    return { valid: true, reason: 'FIPS 203 ML-KEM-1024 public key & 1,568-byte ciphertext validated live via @noble/post-quantum.' };
  } catch (err) {
    return { valid: false, reason: `ML-KEM-1024 key validation error: ${err instanceof Error ? err.message : String(err)}` };
  }
}

export function signTelcoBundle(unsignedBundle, options = {}) {
  const includeSlhDsa = options.includeSlhDsa !== false;
  const keySet = options.keySet || generateTelcoPqcKeySet(options.seedLabel || 'SYZYGY-TELCO-CORE-KEYSET-V1');
  const clean = stripAttestations(unsignedBundle);
  const digest = computeDualDigest(clean);

  const mlMsg = buildSigningTranscript(digest.dualCombinerHex, 'ORAN-XAPP-HI1');
  const mlSig = ml_dsa87.sign(mlMsg, keySet.mlDsa87.secretKey);
  const kemEnc = ml_kem1024.encapsulate(keySet.mlKem1024.publicKey);

  let slhSeal = options.precomputedSlhDsa || null;
  if (!slhSeal && includeSlhDsa) {
    const slhMsg = buildSigningTranscript(digest.dualCombinerHex, 'LI-RPKI-AUDIT');
    const slhSig = slh_dsa_shake_256s.sign(slhMsg, keySet.slhDsa256s.secretKey);
    slhSeal = {
      algorithm: 'SLH-DSA-SHAKE-256s',
      keyId: 'syzygy-telco-slhdsa256s-2026',
      publicKeyBase64: Buffer.from(keySet.slhDsa256s.publicKey).toString('base64'),
      signatureBase64: Buffer.from(slhSig).toString('base64'),
      signedDigestHex: digest.dualCombinerHex,
    };
  }

  return {
    ...clean,
    pqcAttestation: {
      digests: digest,
      mlDsa87: {
        algorithm: 'ML-DSA-87',
        keyId: 'syzygy-telco-mldsa87-2026',
        publicKeyBase64: Buffer.from(keySet.mlDsa87.publicKey).toString('base64'),
        signatureBase64: Buffer.from(mlSig).toString('base64'),
        signedDigestHex: digest.dualCombinerHex,
      },
      mlKem1024: {
        algorithm: 'ML-KEM-1024',
        keyId: 'syzygy-telco-mlkem1024-2026',
        publicKeyBase64: Buffer.from(keySet.mlKem1024.publicKey).toString('base64'),
        cipherTextBase64: Buffer.from(kemEnc.cipherText).toString('base64'),
        sharedSecretSha3_256Hex: crypto.createHash('sha3-256').update(kemEnc.sharedSecret).digest('hex'),
      },
      ...(slhSeal ? { slhDsa256s: slhSeal } : {}),
    },
  };
}
