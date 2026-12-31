import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  ASPA_DRAFT_STATUS_TAG,
  FCC_WC24_146_NPRM_TAG,
  ML_DSA_87_PK_BYTES,
  ML_DSA_87_SIG_BYTES,
  ML_KEM_1024_CT_BYTES,
  ML_KEM_1024_PK_BYTES,
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PQC_RPKI_EXPANDED_GIB,
  PQC_RPKI_EXPANSION_FACTOR,
  SLH_DSA_256S_PK_BYTES,
  SLH_DSA_256S_SIG_BYTES,
  SUCI_HONESTY_TAG,
  TELCO_RULE_FAMILIES,
  TELCO_VERIFY_RULES,
  WG11_LIAISON_2198_TAG,
  canonicalizeJson,
  computeDualDigest,
  createGoldenTelcoBundle,
  evaluateAspaValleyFreePath,
  evaluatePqcRpkiSizing,
  formatTelcoCycloneDxCbom,
  formatTelcoSarif,
  formatTelcoTextReport,
  generateTelcoPqcKeySet,
  getRuleById,
  listRulesByProfile,
  signTelcoBundle,
  verifyTelcoBundle,
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(PKG_ROOT, 'bin', 'telco-verify.mjs');
const ACTION_BUNDLE_PATH = path.join(PKG_ROOT, 'dist', 'action.mjs');

const CANONICAL_LICENSE_SHA256 = 'cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30';
const CANONICAL_LICENSE_CLIENT_SHA256 = '7a14fbe29e17a40706239d961ae396a412741d275e82761c9d6c5e99c3da5222';

function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function getFinding(report, ruleId) {
  const f = report.findings.find((item) => item.ruleId === ruleId);
  assert.ok(f, `Expected finding ${ruleId}`);
  return f;
}

function cloneGolden(mutator) {
  const b = createGoldenTelcoBundle();
  mutator(b);
  return b;
}

// =========================================================================
// 1. Catalog, Golden Bundle, Shared Stamps & Integrity (Tests 1-6)
// =========================================================================

test('01. Catalog defines exactly 24 unique rules TELCO-01..TELCO-24 across 4 families', () => {
  assert.equal(TELCO_VERIFY_RULES.length, 24);
  assert.equal(TELCO_RULE_FAMILIES.length, 4);
  for (let i = 1; i <= 24; i += 1) {
    const id = `TELCO-${String(i).padStart(2, '0')}`;
    const r = getRuleById(id);
    assert.ok(r, `Missing rule ${id}`);
    assert.ok(r.title.length > 5);
    assert.ok(r.basis.length > 5);
  }
});

test('02. Golden bundle passes 24/24 strict rules with real ML-KEM-1024 + ML-DSA-87 + SLH-DSA-256s', () => {
  const g = createGoldenTelcoBundle();
  const rep = verifyTelcoBundle(g, { strict: true });
  assert.equal(rep.ok, true);
  assert.equal(rep.verdict, 'TELCO_CORE_CERTIFIED');
  assert.equal(rep.passedCount, 24);
  assert.equal(rep.failedCount, 0);
  assert.equal(rep.warningCount, 0);
  assert.equal(rep.scorePct, 100);
});

test('03. Bit-for-bit shared LICENSE & _syzygyLicenseClient.mjs with standalone SHA-256 fallback', () => {
  const licPath = path.join(PKG_ROOT, 'LICENSE');
  const clientPath = path.join(PKG_ROOT, 'bin', '_syzygyLicenseClient.mjs');
  const sharedLic = path.resolve(PKG_ROOT, '../_shared/LICENSE-2.0-OFFICIAL.txt');
  const sharedClient = path.resolve(PKG_ROOT, '../_shared/syzygyLicenseClient.mjs');

  if (fs.existsSync(sharedLic)) assert.equal(fs.readFileSync(licPath, 'utf8'), fs.readFileSync(sharedLic, 'utf8'));
  assert.equal(sha256File(licPath), CANONICAL_LICENSE_SHA256);

  if (fs.existsSync(sharedClient)) assert.equal(fs.readFileSync(clientPath, 'utf8'), fs.readFileSync(sharedClient, 'utf8'));
  assert.equal(sha256File(clientPath), CANONICAL_LICENSE_CLIENT_SHA256);
});

test('04. Strict 1-dep policy (@noble/post-quantum), clean bin without leading ./, and zero false zero-dep claims', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.name, '@syzygy-pqc/telco-5g-rpki-verify');
  assert.equal(pkg.version, '1.0.0');
  assert.equal(pkg.license, 'Apache-2.0');
  assert.deepEqual(Object.keys(pkg.dependencies || {}), ['@noble/post-quantum']);
  assert.equal(pkg.bin['syzygy-telco-verify'], 'bin/telco-verify.mjs');
  assert.ok(!pkg.bin['syzygy-telco-verify'].startsWith('./'));

  for (const rel of ['package.json', 'README.md', 'SECURITY.md', 'CONTRIBUTING.md', 'NOTICE', 'action.yml', 'bin/telco-verify.mjs']) {
    const txt = fs.readFileSync(path.join(PKG_ROOT, rel), 'utf8');
    assert.doesNotMatch(txt, /zero[- ]dependenc/i, `False zero-dep claim in ${rel}`);
    assert.doesNotMatch(txt, /0 runtime deps/i, `False 0-dep claim in ${rel}`);
    assert.doesNotMatch(txt, /\bnpx\b/i, `Bare npx found in ${rel}`);
    assert.doesNotMatch(txt, /cloudfront\.net/i, `Legacy CloudFront URL in ${rel}`);
  }
});

test('05. Profile filtering selects exact 6-rule subsets for 5g, oran, bgp, and li', () => {
  assert.equal(listRulesByProfile('all').length, 24);
  assert.equal(listRulesByProfile('5g').length, 6);
  assert.equal(listRulesByProfile('oran').length, 6);
  assert.equal(listRulesByProfile('bgp').length, 6);
  assert.equal(listRulesByProfile('li').length, 6);
});

test('06. Null, empty {}, and malformed bundles fail 24/24 closed with zero uncaught exceptions', () => {
  for (const bad of [null, undefined, {}, [], 'invalid', 42]) {
    const rep = verifyTelcoBundle(bad);
    assert.equal(rep.ok, false);
    assert.equal(rep.verdict, 'TELCO_CORE_VETOED');
    assert.equal(rep.passedCount, 0);
    assert.equal(rep.failedCount, 24);
  }
});

// =========================================================================
// 2. Family 1: 5G SA PQC & Live ML-KEM-1024 (Tests 7-14)
// =========================================================================

test('07. TELCO-01 enforces TR 33.703 pre-normative SUCI IDs 12-15 honesty & symmetric 5G-AKA recognition', () => {
  const b1 = cloneGolden((x) => { x.fiveGSa.suciHonestyTag = 'FINAL_NORMATIVE_3GPP_PROFILE_C'; });
  assert.equal(getFinding(verifyTelcoBundle(b1), 'TELCO-01').status, 'FAIL');
  const b2 = cloneGolden((x) => { x.fiveGSa.akaSymmetricGroverOnlyAcknowledged = false; });
  assert.equal(getFinding(verifyTelcoBundle(b2), 'TELCO-01').status, 'FAIL');
  assert.equal(SUCI_HONESTY_TAG, 'PRE_NORMATIVE_TR33703_PROPRIETARY_ID_12_15_HYBRID');
});

test('08. TELCO-02 enforces RFC 9954 hybrid PQ-TLS 1.3 (ML-KEM-1024) on SEPP N32-c/N32-f', () => {
  const b1 = cloneGolden((x) => { x.fiveGSa.seppN32Rfc9954HybridPqTls13 = false; });
  assert.equal(getFinding(verifyTelcoBundle(b1), 'TELCO-02').status, 'FAIL');
  const b2 = cloneGolden((x) => { x.fiveGSa.seppN32KemSuite = 'X25519-only'; });
  assert.equal(getFinding(verifyTelcoBundle(b2), 'TELCO-02').status, 'FAIL');
});

test('09. TELCO-03 enforces RFC 9370 hybrid PQ-IKEv2/IPsec on N2/N3 backhaul', () => {
  const b = cloneGolden((x) => { x.fiveGSa.n2n3Rfc9370HybridIpsec = false; });
  assert.equal(getFinding(verifyTelcoBundle(b), 'TELCO-03').status, 'FAIL');
});

test('10. TELCO-04 HARD-FAILS if silent Diameter/SS7 roaming downgrade is permitted', () => {
  const b = cloneGolden((x) => { x.fiveGSa.diameterSs7SilentDowngradeBlocked = false; });
  assert.equal(getFinding(verifyTelcoBundle(b), 'TELCO-04').status, 'FAIL');
});

test('11. TELCO-05 detects post-seal bundle tampering via SHA-512||SHA3-512 mismatch', () => {
  const b = cloneGolden((x) => { x.operator = 'Spoofed Carrier AS666'; });
  assert.equal(getFinding(verifyTelcoBundle(b), 'TELCO-05').status, 'FAIL');
  assert.equal(getFinding(verifyTelcoBundle(b), 'TELCO-12').status, 'FAIL');
});

test('12. TELCO-06 validates live FIPS 203 ML-KEM-1024 1,568-byte pk & ct via @noble/post-quantum', () => {
  const g = createGoldenTelcoBundle();
  assert.equal(Buffer.from(g.pqcAttestation.mlKem1024.publicKeyBase64, 'base64').length, ML_KEM_1024_PK_BYTES);
  assert.equal(Buffer.from(g.pqcAttestation.mlKem1024.cipherTextBase64, 'base64').length, ML_KEM_1024_CT_BYTES);
  assert.equal(getFinding(verifyTelcoBundle(g), 'TELCO-06').status, 'PASS');
});

test('13. TELCO-06 REJECTS classical ECDHE/X25519 or truncated ML-KEM-1024 ciphertext', () => {
  const b1 = cloneGolden((x) => { x.pqcAttestation.mlKem1024.algorithm = 'ECDHE-P256'; });
  assert.equal(getFinding(verifyTelcoBundle(b1), 'TELCO-06').status, 'FAIL');
  const b2 = cloneGolden((x) => { x.pqcAttestation.mlKem1024.cipherTextBase64 = Buffer.alloc(1088, 3).toString('base64'); });
  assert.equal(getFinding(verifyTelcoBundle(b2), 'TELCO-06').status, 'FAIL');
});

test('14. TELCO-06 REJECTS missing ML-KEM-1024 object', () => {
  const b = cloneGolden((x) => { delete x.pqcAttestation.mlKem1024; });
  assert.equal(getFinding(verifyTelcoBundle(b), 'TELCO-06').status, 'FAIL');
});

// =========================================================================
// 3. Family 2: O-RAN WG11 & Real FIPS 204 ML-DSA-87 (Tests 15-22)
// =========================================================================

test('15. TELCO-07 enforces exact O-RAN Near-RT RIC 10 ms - 1,000 ms bound (rejects <10 ms PHY conflation)', () => {
  const bLow = cloneGolden((x) => { x.oranWg11.nearRtRicLoopMs = 5; });
  assert.equal(getFinding(verifyTelcoBundle(bLow), 'TELCO-07').status, 'FAIL');
  const bHigh = cloneGolden((x) => { x.oranWg11.nearRtRicLoopMs = 2500; });
  assert.equal(getFinding(verifyTelcoBundle(bHigh), 'TELCO-07').status, 'FAIL');
  const bEdge = cloneGolden((x) => { x.oranWg11.nearRtRicLoopMs = 10; });
  assert.equal(getFinding(verifyTelcoBundle(bEdge), 'TELCO-07').status, 'PASS');
});

test('16. TELCO-08 enforces ETSI TS 104 104 V9.1.0 E2 IPsec & A1/O1/O2 mTLS', () => {
  const b1 = cloneGolden((x) => { x.oranWg11.etsiTs104104E2Ipsec = false; });
  assert.equal(getFinding(verifyTelcoBundle(b1), 'TELCO-08').status, 'FAIL');
  const b2 = cloneGolden((x) => { x.oranWg11.etsiTs104104A1O1O2Mtls = false; });
  assert.equal(getFinding(verifyTelcoBundle(b2), 'TELCO-08').status, 'FAIL');
});

test('17. TELCO-09 enforces signed xApp & WG11 IETF Liaison #2198 PQC honesty tag', () => {
  assert.equal(WG11_LIAISON_2198_TAG, 'WG11_LIAISON_2198_STUDY_READINESS');
  const b = cloneGolden((x) => { x.oranWg11.wg11Liaison2198Tag = 'MANDATORY_ORAN_PQC_2026'; });
  assert.equal(getFinding(verifyTelcoBundle(b), 'TELCO-09').status, 'FAIL');
});

test('18. TELCO-10 blocks wildcard E2SM RIC control subscriptions', () => {
  const b = cloneGolden((x) => { x.oranWg11.wildcardControlSubscriptionBlocked = false; });
  assert.equal(getFinding(verifyTelcoBundle(b), 'TELCO-10').status, 'FAIL');
});

test('19. TELCO-11 rejects default credentials or SMO/RIC mTLS certs > 90 days', () => {
  const b1 = cloneGolden((x) => { x.oranWg11.zeroDefaultCredentials = false; });
  assert.equal(getFinding(verifyTelcoBundle(b1), 'TELCO-11').status, 'FAIL');
  const b2 = cloneGolden((x) => { x.oranWg11.mtlsCertMaxLifetimeDays = 365; });
  assert.equal(getFinding(verifyTelcoBundle(b2), 'TELCO-11').status, 'FAIL');
});

test('20. TELCO-12 REJECTS forged random 4,627-byte ML-DSA-87 signature', () => {
  const b = cloneGolden((x) => {
    x.pqcAttestation.mlDsa87.signatureBase64 = crypto.randomBytes(ML_DSA_87_SIG_BYTES).toString('base64');
  });
  assert.equal(getFinding(verifyTelcoBundle(b), 'TELCO-12').status, 'FAIL');
});

test('21. TELCO-12 REJECTS 1-bit flipped real ML-DSA-87 signature', () => {
  const b = createGoldenTelcoBundle();
  const raw = Buffer.from(b.pqcAttestation.mlDsa87.signatureBase64, 'base64');
  raw[311] ^= 0x04;
  b.pqcAttestation.mlDsa87.signatureBase64 = raw.toString('base64');
  assert.equal(getFinding(verifyTelcoBundle(b), 'TELCO-12').status, 'FAIL');
});

test('22. TELCO-12 REJECTS wrong ML-DSA-87 public key', () => {
  const other = generateTelcoPqcKeySet('UNRELATED-TELCO-KEY');
  const b = cloneGolden((x) => {
    x.pqcAttestation.mlDsa87.publicKeyBase64 = Buffer.from(other.mlDsa87.publicKey).toString('base64');
  });
  assert.equal(getFinding(verifyTelcoBundle(b), 'TELCO-12').status, 'FAIL');
  assert.equal(Buffer.from(createGoldenTelcoBundle().pqcAttestation.mlDsa87.publicKeyBase64, 'base64').length, ML_DSA_87_PK_BYTES);
});

// =========================================================================
// 4. Family 3: BGP RPKI, ASPA draft-34 & 4.74x PQC RPKI Sizing (Tests 23-33)
// =========================================================================

test('23. TELCO-13 enforces RFC 6811 ROV invalid-drop & RFC 9234 BGP Roles OTC', () => {
  const b1 = cloneGolden((x) => { x.bgpRpki.rfc6811RovInvalidDrop = false; });
  assert.equal(getFinding(verifyTelcoBundle(b1), 'TELCO-13').status, 'FAIL');
  const b2 = cloneGolden((x) => { x.bgpRpki.rfc9234BgpRolesOtcEnabled = false; });
  assert.equal(getFinding(verifyTelcoBundle(b2), 'TELCO-13').status, 'FAIL');
});

test('24. TELCO-14 enforces ASPA draft-34 I-D honesty (no RFC yet) & §7.4 prepend caveat', () => {
  assert.equal(ASPA_DRAFT_STATUS_TAG, 'IESG_CLEARED_DRAFT_34_NO_RFC_YET');
  const b1 = cloneGolden((x) => { x.bgpRpki.aspaDraftStatusTag = 'RFC_9999_FINAL'; });
  assert.equal(getFinding(verifyTelcoBundle(b1), 'TELCO-14').status, 'FAIL');
  const b2 = cloneGolden((x) => { x.bgpRpki.aspaSection7_4PrependCaveatDocumented = false; });
  assert.equal(getFinding(verifyTelcoBundle(b2), 'TELCO-14').status, 'FAIL');
});

test('25. TELCO-15 enforces 4.74x PQC RPKI RP sizing (1.017 -> 4.825 GiB) & RTR edge offload', () => {
  assert.equal(PQC_RPKI_EXPANSION_FACTOR, 4.74);
  assert.equal(PQC_RPKI_EXPANDED_GIB, 4.825);
  assert.equal(evaluatePqcRpkiSizing({ rpAllocatedRamGib: 2, rpAllocatedDiskGib: 4 }).compliant, false);
  assert.equal(evaluatePqcRpkiSizing({ rpAllocatedRamGib: 16, rpAllocatedDiskGib: 32, edgeRouterVerifiesRpkiSignatures: true }).compliant, false);

  const b = cloneGolden((x) => { x.bgpRpki.pqcRpkiSizing.edgeRouterVerifiesRpkiSignatures = true; });
  assert.equal(getFinding(verifyTelcoBundle(b), 'TELCO-15').status, 'FAIL');
});

test('26. TELCO-16 enforces MANRS filtering, uRPF anti-spoofing, and global validation', () => {
  const b = cloneGolden((x) => { x.bgpRpki.manrsAntiSpoofingUrpf = false; });
  assert.equal(getFinding(verifyTelcoBundle(b), 'TELCO-16').status, 'FAIL');
});

test('27. TELCO-17 HARD-FAILS if FCC WC 24-146 BGP NPRM is falsely tagged as adopted mandate', () => {
  const b = cloneGolden((x) => { x.bgpRpki.fccWc24_146StatusTag = 'ADOPTED_FCC_FINAL_RULE'; });
  assert.equal(getFinding(verifyTelcoBundle(b), 'TELCO-17').status, 'FAIL');
});

test('28. TELCO-17 emits advisory WARN (not FAIL) when WC 24-146 readiness plan is absent (strict escalates)', () => {
  const b = cloneGolden((x) => {
    x.bgpRpki.fccWc24_146StatusTag = FCC_WC24_146_NPRM_TAG;
    x.bgpRpki.fccWc24_146ReadinessPlanPrepared = false;
  });
  const lax = verifyTelcoBundle(b, { profile: 'bgp', strict: false });
  assert.equal(getFinding(lax, 'TELCO-17').status, 'WARN');
  assert.equal(lax.ok, true);
  assert.equal(verifyTelcoBundle(b, { profile: 'bgp', strict: true }).ok, false);
});

test('29. ASPA solver detects valley-free customer route leak (unauthorized transit hop)', () => {
  const leak = evaluateAspaValleyFreePath({
    asPath: [64512, 64599, 64530],
    receivedFromRole: 'customer',
    roaValidOrigin: true,
    aspaProvidersByAsn: { 64530: [64520], 64599: [64512] },
  });
  assert.equal(leak.valid, false);
  assert.equal(leak.status, 'INVALID');
  assert.equal(leak.routeLeakDetected, true);
});

test('30. ASPA solver detects valley breach on provider-received path (customer -> provider -> customer -> provider)', () => {
  const valley = evaluateAspaValleyFreePath({
    asPath: [64510, 64520, 64530, 64540],
    receivedFromRole: 'provider',
    roaValidOrigin: true,
    aspaProvidersByAsn: {
      64540: [64530],
      64530: [99999], // 64520 is NOT provider of 64530 -> up-ramp stops at 64530 (idx 1)
      64520: [99998], // 64530 is NOT provider of 64520 -> valley between 64530 and 64510!
      64510: [99997], // 64520 is NOT provider of 64510 -> minDown=3, maxUp+1=2 < 3 -> VALLEY!
    },
  });
  assert.equal(valley.valid, false);
  assert.equal(valley.routeLeakDetected, true);
});

test('31. ASPA solver collapses prepends cleanly and sets section7_4PrependCaveat=true', () => {
  const prep = evaluateAspaValleyFreePath({
    asPath: [64512, 64520, 64520, 64530, 64530, 64530],
    receivedFromRole: 'customer',
    roaValidOrigin: true,
    aspaProvidersByAsn: { 64530: [64520], 64520: [64512] },
  });
  assert.equal(prep.valid, true);
  assert.equal(prep.prependsDetected, true);
  assert.equal(prep.section7_4PrependCaveat, true);
  assert.deepEqual(prep.collapsedPath, [64512, 64520, 64530]);
});

test('32. ASPA solver catches RFC 6811 ROV INVALID origin hijack even on valid ASPA path', () => {
  const hijack = evaluateAspaValleyFreePath({
    asPath: [64512, 64520, 64530],
    receivedFromRole: 'customer',
    roaValidOrigin: false,
    aspaProvidersByAsn: { 64530: [64520], 64520: [64512] },
  });
  assert.equal(hijack.valid, false);
  assert.equal(hijack.status, 'INVALID');
});

test('33. TELCO-18 fails closed on BGP route-leak injection inside bundle', () => {
  const b = cloneGolden((x) => { x.bgpRpki.sampleRouteCheck.asPath = [64512, 64599, 64530]; });
  assert.equal(getFinding(verifyTelcoBundle(b), 'TELCO-18').status, 'FAIL');
});

// =========================================================================
// 5. Family 4: Defensive LI Isolation, AA25-239A, Title III & SLH-DSA (Tests 34-46)
// =========================================================================

test('34. TELCO-19 HARD-VETOES offensive interception or failure to acknowledge FCC 25-81 rescission of FCC 25-9', () => {
  const b1 = cloneGolden((x) => { x.defensiveLi.offensiveInterceptionCapabilitiesPresent = true; });
  assert.equal(getFinding(verifyTelcoBundle(b1), 'TELCO-19').status, 'FAIL');
  const b2 = cloneGolden((x) => { x.defensiveLi.fcc25_9RescindedByFcc25_81Acknowledged = false; });
  assert.equal(getFinding(verifyTelcoBundle(b2), 'TELCO-19').status, 'FAIL');
});

test('35. TELCO-20 enforces 3GPP TS 33.126/127/128 ADMF/LIPF/MDF2/MDF3 separation & OOB ACLs', () => {
  const b1 = cloneGolden((x) => { x.defensiveLi.admfLipfMdf2Mdf3LogicallySeparated = false; });
  assert.equal(getFinding(verifyTelcoBundle(b1), 'TELCO-20').status, 'FAIL');
  const b2 = cloneGolden((x) => { x.defensiveLi.oobManagementAclEnforced = false; });
  assert.equal(getFinding(verifyTelcoBundle(b2), 'TELCO-20').status, 'FAIL');
});

test('36. TELCO-21 HARD-FAILS on unpatched AA25-239A edge CVEs or rogue GRE/ACL drift', () => {
  const b1 = cloneGolden((x) => { x.defensiveLi.unpatchedAa25_239aEdgeCveCount = 1; });
  assert.equal(getFinding(verifyTelcoBundle(b1), 'TELCO-21').status, 'FAIL');
  const b2 = cloneGolden((x) => { x.defensiveLi.rogueGreOrAclDriftCount = 2; });
  assert.equal(getFinding(verifyTelcoBundle(b2), 'TELCO-21').status, 'FAIL');
});

test('37. TELCO-22 HARD-VETOES Title III warrant duration > 30 days or disabled auto-expiry kill-switch', () => {
  const b1 = cloneGolden((x) => { x.defensiveLi.maxActiveWarrantDurationDays = 31; });
  assert.equal(getFinding(verifyTelcoBundle(b1), 'TELCO-22').status, 'FAIL');
  const b2 = cloneGolden((x) => { x.defensiveLi.titleIIIAutoExpiryKillSwitchEnabled = false; });
  assert.equal(getFinding(verifyTelcoBundle(b2), 'TELCO-22').status, 'FAIL');
});

test('38. TELCO-23 rejects single-custodian HI1 authorization (< 2 custodians)', () => {
  const b = cloneGolden((x) => { x.defensiveLi.hi1DualControlCustodiansCount = 1; });
  assert.equal(getFinding(verifyTelcoBundle(b), 'TELCO-23').status, 'FAIL');
});

test('39. TELCO-24 validates real 29,792-byte SLH-DSA-SHAKE-256s immutable audit seal & 64-byte pk', () => {
  const g = createGoldenTelcoBundle();
  assert.equal(Buffer.from(g.pqcAttestation.slhDsa256s.signatureBase64, 'base64').length, SLH_DSA_256S_SIG_BYTES);
  assert.equal(Buffer.from(g.pqcAttestation.slhDsa256s.publicKeyBase64, 'base64').length, SLH_DSA_256S_PK_BYTES);
  assert.equal(getFinding(verifyTelcoBundle(g), 'TELCO-24').status, 'PASS');
});

test('40. TELCO-24 REJECTS forged random 29,792-byte SLH-DSA-SHAKE-256s signature', () => {
  const b = cloneGolden((x) => {
    x.pqcAttestation.slhDsa256s.signatureBase64 = crypto.randomBytes(SLH_DSA_256S_SIG_BYTES).toString('base64');
  });
  assert.equal(getFinding(verifyTelcoBundle(b), 'TELCO-24').status, 'FAIL');
});

test('41. TELCO-24 REJECTS 1-bit flipped real SLH-DSA-SHAKE-256s signature', () => {
  const b = createGoldenTelcoBundle();
  const raw = Buffer.from(b.pqcAttestation.slhDsa256s.signatureBase64, 'base64');
  raw[9000] ^= 0x10;
  b.pqcAttestation.slhDsa256s.signatureBase64 = raw.toString('base64');
  assert.equal(getFinding(verifyTelcoBundle(b), 'TELCO-24').status, 'FAIL');
});

test('42. canonicalizeJson normalizes -0 to 0 and rejects NaN / Infinity', () => {
  assert.equal(canonicalizeJson({ b: -0, a: [1, -0] }), '{"a":[1,0],"b":0}');
  assert.throws(() => canonicalizeJson({ x: NaN }));
  assert.throws(() => canonicalizeJson({ x: Infinity }));
  assert.equal(computeDualDigest({ b: 1, a: 2 }).dualCombinerHex, computeDualDigest({ a: 2, b: 1 }).dualCombinerHex);
});

test('43. signTelcoBundle() live ML-DSA-87 + ML-KEM-1024 sealing passes TELCO-05, TELCO-06, TELCO-12 fresh', () => {
  const raw = createGoldenTelcoBundle();
  raw.oranWg11.nearRtRicLoopMs = 60;
  const resigned = signTelcoBundle(raw, { includeSlhDsa: false });
  const rep = verifyTelcoBundle(resigned);
  assert.equal(getFinding(rep, 'TELCO-05').status, 'PASS');
  assert.equal(getFinding(rep, 'TELCO-06').status, 'PASS');
  assert.equal(getFinding(rep, 'TELCO-12').status, 'PASS');
  assert.equal(getFinding(rep, 'TELCO-24').status, 'FAIL'); // SLH-DSA intentionally omitted -> fail-closed
});

// =========================================================================
// 6. SARIF 2.1.0, CycloneDX 1.6 CBOM, Text Report, CLI & Pre-Bundled Action (Tests 44-55)
// =========================================================================

test('44. formatTelcoSarif emits valid OASIS SARIF 2.1.0 with 24 driver rules & exact non-passing results', () => {
  const bad = cloneGolden((x) => {
    x.oranWg11.nearRtRicLoopMs = 1;
    x.defensiveLi.maxActiveWarrantDurationDays = 90;
  });
  const rep = verifyTelcoBundle(bad);
  const sarif = formatTelcoSarif(rep, 'carrier/audit.json');
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.rules.length, 24);
  assert.equal(sarif.runs[0].results.length, rep.failedCount + rep.warningCount);
  assert.ok(sarif.runs[0].results.some((r) => r.ruleId === 'TELCO-07'));
  assert.ok(sarif.runs[0].results.some((r) => r.ruleId === 'TELCO-22'));
});

test('45. formatTelcoCycloneDxCbom emits valid CycloneDX 1.6 CBOM with RFC 4122 UUID & 6 crypto assets', () => {
  const okRep = verifyTelcoBundle(createGoldenTelcoBundle(), { strict: true });
  const cbom = formatTelcoCycloneDxCbom(okRep, 'golden.json');
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
  assert.match(cbom.serialNumber, /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  const names = cbom.components.map((c) => c.name);
  for (const expected of ['SHA-512', 'SHA3-512', 'ML-KEM-1024', 'AES-256-GCM', 'ML-DSA-87', 'SLH-DSA-SHAKE-256s']) {
    assert.ok(names.includes(expected), `Expected ${expected} in CBOM`);
  }
});

test('46. formatTelcoCycloneDxCbom dynamically omits ML-DSA-87 & SLH-DSA-256s on signature failure', () => {
  const bad = cloneGolden((x) => {
    x.pqcAttestation.mlDsa87.signatureBase64 = Buffer.alloc(ML_DSA_87_SIG_BYTES, 0).toString('base64');
    x.pqcAttestation.slhDsa256s.signatureBase64 = Buffer.alloc(SLH_DSA_256S_SIG_BYTES, 0).toString('base64');
  });
  const cbom = formatTelcoCycloneDxCbom(verifyTelcoBundle(bad), 'bad.json');
  assert.ok(!cbom.components.some((c) => c.name === 'ML-DSA-87'));
  assert.ok(!cbom.components.some((c) => c.name === 'SLH-DSA-SHAKE-256s'));
});

test('47. formatTelcoTextReport renders verdict, ASPA, and 4.74x PQC-RPKI sizing cleanly', () => {
  const txt = formatTelcoTextReport(verifyTelcoBundle(createGoldenTelcoBundle()));
  assert.match(txt, /TELCO_CORE_CERTIFIED/);
  assert.match(txt, /24\/24 PASS/);
  assert.match(txt, /4\.74x/);
});

test('48. CLI --self-test, version, --help, and rules --json succeed with exit 0', () => {
  const st = JSON.parse(execFileSync(process.execPath, [CLI_PATH, '--self-test', '--quiet'], { encoding: 'utf8' }));
  assert.equal(st.status, 'SELF_TEST_PASS');
  assert.equal(st.goldenPassed, '24/24');
  assert.deepEqual(st.adversarialBlocked, ['TELCO-07', 'TELCO-12', 'TELCO-18', 'TELCO-22']);

  assert.equal(execFileSync(process.execPath, [CLI_PATH, 'version'], { encoding: 'utf8' }).trim(), `${PACKAGE_NAME} v${PACKAGE_VERSION}`);
  assert.match(execFileSync(process.execPath, [CLI_PATH, '--help'], { encoding: 'utf8' }), /USAGE:/);
  assert.equal(JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'rules', '--json'], { encoding: 'utf8' })).totalRules, 24);
});

test('49. CLI sample -> verify --strict --sarif-out --cbom-out succeeds end-to-end (exit 0)', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'telco-cli-'));
  try {
    const samplePath = path.join(tmpDir, 'telco.json');
    const sarifPath = path.join(tmpDir, 'telco.sarif');
    const cbomPath = path.join(tmpDir, 'telco.cdx.json');

    assert.equal(spawnSync(process.execPath, [CLI_PATH, 'sample', '--out', samplePath, '--quiet'], { encoding: 'utf8' }).status, 0);
    const run = spawnSync(
      process.execPath,
      [CLI_PATH, 'verify', samplePath, '--strict', '--json', '--sarif-out', sarifPath, '--cbom-out', cbomPath, '--quiet'],
      { encoding: 'utf8' },
    );
    assert.equal(run.status, 0);
    assert.equal(JSON.parse(run.stdout).verdict, 'TELCO_CORE_CERTIFIED');
    assert.equal(JSON.parse(fs.readFileSync(sarifPath, 'utf8')).version, '2.1.0');
    assert.equal(JSON.parse(fs.readFileSync(cbomPath, 'utf8')).specVersion, '1.6');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('50. CLI verify exits 2 on route-leak / Title III breach and accepts --license / --crl / --quiet cleanly', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'telco-fail-'));
  try {
    const badPath = path.join(tmpDir, 'bad.json');
    const bad = cloneGolden((x) => { x.defensiveLi.maxActiveWarrantDurationDays = 60; });
    fs.writeFileSync(badPath, JSON.stringify(bad, null, 2));

    const rFail = spawnSync(process.execPath, [CLI_PATH, 'verify', badPath, '--license', '/tmp/none.json', '--crl', '/tmp/none.json', '--quiet'], { encoding: 'utf8' });
    assert.equal(rFail.status, 2);

    const rMissing = spawnSync(process.execPath, [CLI_PATH, 'verify', path.join(tmpDir, 'missing.json'), '--quiet'], { encoding: 'utf8' });
    assert.equal(rMissing.status, 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('51. CLI profile-scoped verify (--profile bgp --strict) passes on golden bundle', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'telco-prof-'));
  try {
    const p = path.join(tmpDir, 'g.json');
    fs.writeFileSync(p, JSON.stringify(createGoldenTelcoBundle()));
    const r = spawnSync(process.execPath, [CLI_PATH, 'verify', p, '--profile', 'bgp', '--strict', '--json', '--quiet'], { encoding: 'utf8' });
    assert.equal(r.status, 0);
    const parsed = JSON.parse(r.stdout);
    assert.equal(parsed.totalRules, 6);
    assert.equal(parsed.passedCount, 6);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('52. CLI handles unknown command with exit 1 cleanly (no stack trace)', () => {
  const r = spawnSync(process.execPath, [CLI_PATH, 'not-a-command'], { encoding: 'utf8' });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /Unknown command/);
});

test('53. Pre-bundled offline Node 24 Action dist/action.mjs passes golden self-test (exit 0) & writes SARIF/CBOM', () => {
  assert.ok(fs.existsSync(ACTION_BUNDLE_PATH), 'Expected pre-bundled dist/action.mjs to exist');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'telco-action-'));
  try {
    const sarifOut = path.join(tmpDir, 'action.sarif');
    const cbomOut = path.join(tmpDir, 'action.cdx.json');
    const ghOut = path.join(tmpDir, 'gh_out.txt');
    const ghSum = path.join(tmpDir, 'gh_sum.md');
    fs.writeFileSync(ghOut, '');
    fs.writeFileSync(ghSum, '');

    const run = spawnSync(process.execPath, [ACTION_BUNDLE_PATH], {
      encoding: 'utf8',
      env: {
        ...process.env,
        INPUT_PROFILE: 'all',
        INPUT_STRICT: 'true',
        'INPUT_SARIF-OUT': sarifOut,
        'INPUT_CBOM-OUT': cbomOut,
        GITHUB_OUTPUT: ghOut,
        GITHUB_STEP_SUMMARY: ghSum,
      },
    });
    assert.equal(run.status, 0, run.stderr);
    assert.equal(JSON.parse(run.stdout.trim()).verdict, 'TELCO_CORE_CERTIFIED');
    assert.equal(JSON.parse(fs.readFileSync(sarifOut, 'utf8')).version, '2.1.0');
    assert.equal(JSON.parse(fs.readFileSync(cbomOut, 'utf8')).specVersion, '1.6');
    assert.match(fs.readFileSync(ghSum, 'utf8'), /TELCO_CORE_CERTIFIED/);
    assert.match(fs.readFileSync(ghSum, 'utf8'), /1 \(`@noble\/post-quantum`\)/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('54. Pre-bundled dist/action.mjs fails closed (exit 2) on Salt Typhoon AA25-239A drift', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'telco-action-bad-'));
  try {
    const badPath = path.join(tmpDir, 'bad.json');
    const bad = cloneGolden((x) => { x.defensiveLi.rogueGreOrAclDriftCount = 1; });
    fs.writeFileSync(badPath, JSON.stringify(bad, null, 2));

    const run = spawnSync(process.execPath, [ACTION_BUNDLE_PATH], {
      encoding: 'utf8',
      env: { ...process.env, INPUT_BUNDLE: badPath, INPUT_STRICT: 'true' },
    });
    assert.equal(run.status, 2);
    assert.equal(JSON.parse(run.stdout.trim()).verdict, 'TELCO_CORE_VETOED');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('55. Cleanroom check: zero COGS/GM/subsidiary/offensive strings across entire package', () => {
  for (const rel of ['package.json', 'README.md', 'SECURITY.md', 'CONTRIBUTING.md', 'NOTICE', 'src/rules.mjs', 'src/engines.mjs', 'src/pqc.mjs', 'bin/telco-verify.mjs']) {
    const txt = fs.readFileSync(path.join(PKG_ROOT, rel), 'utf8');
    assert.doesNotMatch(txt, /\b(COGS|grossMargin|unitCost|EU parent|US subsidiary)\b/i, `Cleanroom leak in ${rel}`);
  }
});
