/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Core deterministic 24-rule fail-closed telecom verification engine (`TELCO-01`..`TELCO-24`)
 * for `@syzygy-pqc/telco-5g-rpki-verify` v1.0.0.
 */

import { PACKAGE_AUTHOR, PACKAGE_NAME, PACKAGE_VERSION, listRulesByProfile } from './rules.mjs';
import {
  computeDualDigest,
  signTelcoBundle,
  stripAttestations,
  timingSafeHexMatch,
  verifyMlDsa87Seal,
  verifyMlKem1024Capsule,
  verifySlhDsa256sSeal,
} from './pqc.mjs';
import { PRECOMPUTED_GOLDEN_SLH_SEAL } from './goldenSlhSeal.mjs';

export const SUCI_HONESTY_TAG = 'PRE_NORMATIVE_TR33703_PROPRIETARY_ID_12_15_HYBRID';
export const WG11_LIAISON_2198_TAG = 'WG11_LIAISON_2198_STUDY_READINESS';
export const ASPA_DRAFT_STATUS_TAG = 'IESG_CLEARED_DRAFT_34_NO_RFC_YET';
export const FCC_WC24_146_NPRM_TAG = 'UNADOPTED_NPRM_ADVISORY_ONLY';
export const PQC_RPKI_EXPANSION_FACTOR = 4.74;
export const PQC_RPKI_BASE_GIB = 1.017;
export const PQC_RPKI_EXPANDED_GIB = 4.825;

/**
 * Evaluates IETF SIDROPS ASPA valley-free upstream/downstream path verification
 * (`draft-ietf-sidrops-aspa-verification-34` §6) over an AS_PATH received from a customer,
 * peer, or provider.
 *
 * Collapses consecutive AS_PATH prepends first (honestly reporting §7.4 prepend caveat:
 * ASPA cannot detect pure path-prepending manipulation without hop forgery).
 */
export function evaluateAspaValleyFreePath({
  asPath = [],
  receivedFromRole = 'customer', // 'customer' | 'lateral_peer' | 'provider'
  aspaProvidersByAsn = {},
  roaValidOrigin = true,
} = {}) {
  if (!Array.isArray(asPath) || asPath.length === 0) {
    return { valid: false, status: 'INVALID', reason: 'Empty or missing AS_PATH.', collapsedPath: [] };
  }
  const collapsed = [];
  let prependsDetected = false;
  for (const asn of asPath) {
    const n = Number(asn);
    if (!Number.isInteger(n) || n <= 0) {
      return { valid: false, status: 'INVALID', reason: `Invalid ASN in AS_PATH: ${String(asn)}`, collapsedPath: [] };
    }
    if (collapsed.length === 0 || collapsed[collapsed.length - 1] !== n) {
      collapsed.push(n);
    } else {
      prependsDetected = true;
    }
  }

  // AS_PATH is ordered [closest_hop, ..., origin_asn]; reverse to walk from origin -> collector (upstream)
  const originToLocal = [...collapsed].reverse();
  const hopRel = (customerAsn, candidateProviderAsn) => {
    const table = aspaProvidersByAsn[String(customerAsn)];
    if (!Array.isArray(table)) return 'NO_ATTESTATION';
    return table.map(Number).includes(candidateProviderAsn) ? 'PROVIDER_PLUS' : 'NOT_PROVIDER_PLUS';
  };

  // Up-ramp: starting at origin (idx 0), advance while hop (i -> i+1) is NOT NOT_PROVIDER_PLUS
  // For paths received from a customer or lateral peer, EVERY hop from origin toward receiver MUST be customer->provider!
  if (receivedFromRole === 'customer' || receivedFromRole === 'lateral_peer') {
    let hasUnknown = false;
    for (let i = 0; i < originToLocal.length - 1; i += 1) {
      const rel = hopRel(originToLocal[i], originToLocal[i + 1]);
      if (rel === 'NOT_PROVIDER_PLUS') {
        return {
          valid: false,
          status: 'INVALID',
          routeLeakDetected: true,
          roaValidOrigin,
          prependsDetected,
          section7_4PrependCaveat: true,
          collapsedPath: collapsed,
          reason: `ASPA INVALID valley-free route leak on ${receivedFromRole} path: AS${originToLocal[i]} does not authorize AS${originToLocal[i + 1]} as upstream provider.`,
        };
      }
      if (rel === 'NO_ATTESTATION') hasUnknown = true;
    }
    const status = !roaValidOrigin ? 'INVALID' : hasUnknown ? 'UNKNOWN' : 'VALID';
    return {
      valid: status === 'VALID',
      status,
      routeLeakDetected: false,
      roaValidOrigin,
      prependsDetected,
      section7_4PrependCaveat: true,
      collapsedPath: collapsed,
      reason:
        status === 'VALID'
          ? `ROV VALID & ASPA VALID valley-free ${receivedFromRole} path (${collapsed.join(' -> ')}).`
          : !roaValidOrigin
            ? 'RFC 6811 ROV INVALID origin hijack detected.'
            : 'ASPA UNKNOWN: one or more hops lack an ASPA customer-to-provider attestation.',
    };
  }

  // Provider-received path (up-ramp then optional apex then down-ramp):
  // K = max up-ramp index (first i where hop(i -> i+1) is NOT_PROVIDER_PLUS; if none, n-1)
  // L = min down-ramp index from right (walk right-to-left checking hop(j -> j-1))
  const n = originToLocal.length;
  let maxUp = n - 1;
  for (let i = 0; i < n - 1; i += 1) {
    if (hopRel(originToLocal[i], originToLocal[i + 1]) === 'NOT_PROVIDER_PLUS') {
      maxUp = i;
      break;
    }
  }
  let minDown = 0;
  for (let j = n - 1; j > 0; j -= 1) {
    if (hopRel(originToLocal[j], originToLocal[j - 1]) === 'NOT_PROVIDER_PLUS') {
      minDown = j;
      break;
    }
  }
  // Valley exists iff maxUp + 1 < minDown (strict gap between up-ramp apex and down-ramp start)
  if (maxUp + 1 < minDown) {
    return {
      valid: false,
      status: 'INVALID',
      routeLeakDetected: true,
      roaValidOrigin,
      prependsDetected,
      section7_4PrependCaveat: true,
      collapsedPath: collapsed,
      reason: `ASPA INVALID valley detected on provider path (${collapsed.join(' -> ')}): up-ramp ends at index ${maxUp}, down-ramp starts at ${minDown}.`,
    };
  }
  const status = roaValidOrigin ? 'VALID' : 'INVALID';
  return {
    valid: status === 'VALID',
    status,
    routeLeakDetected: false,
    roaValidOrigin,
    prependsDetected,
    section7_4PrependCaveat: true,
    collapsedPath: collapsed,
    reason:
      status === 'VALID'
        ? `ROV VALID & ASPA VALID valley-free provider path (${collapsed.join(' -> ')}).`
        : 'RFC 6811 ROV INVALID origin hijack detected.',
  };
}

/**
 * Evaluates PQC RPKI Relying Party (RP) validator sizing under `draft-ietf-sidrops-pqc-rpki-00`
 * (adopted 16 Dec 2026): 4.74x expansion (1.017 GiB -> 4.825 GiB) with RTR edge router offload.
 */
export function evaluatePqcRpkiSizing({
  rpAllocatedRamGib = 8,
  rpAllocatedDiskGib = 16,
  edgeRouterVerifiesRpkiSignatures = false,
  informationalExperimentalTagged = true,
} = {}) {
  const ramOk = Number(rpAllocatedRamGib) >= PQC_RPKI_EXPANDED_GIB * 1.25; // >= 6.03 GiB recommended headroom
  const diskOk = Number(rpAllocatedDiskGib) >= PQC_RPKI_EXPANDED_GIB * 2.0; // >= 9.65 GiB dual-slot headroom
  const rtrOffloadOk = edgeRouterVerifiesRpkiSignatures === false;
  return {
    baseRepoGib: PQC_RPKI_BASE_GIB,
    expandedPqcRepoGib: PQC_RPKI_EXPANDED_GIB,
    expansionFactor: PQC_RPKI_EXPANSION_FACTOR,
    ramOk,
    diskOk,
    rtrOffloadOk,
    informationalExperimentalTagged: informationalExperimentalTagged === true,
    compliant: ramOk && diskOk && rtrOffloadOk && informationalExperimentalTagged === true,
  };
}

/**
 * Evaluates a Telco-Core bundle against all 24 deterministic fail-closed rules (`TELCO-01..24`).
 */
export function verifyTelcoBundle(bundle, options = {}) {
  const profile = String(options.profile || 'all').toLowerCase();
  const strict = Boolean(options.strict);
  const selectedRules = listRulesByProfile(profile);

  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) {
    const findings = selectedRules.map((r) => ({
      ruleId: r.id,
      family: r.family,
      severity: r.severity,
      title: r.title,
      basis: r.basis,
      status: 'FAIL',
      evidence: 'Bundle payload must be a non-null JSON object.',
    }));
    return {
      ok: false,
      verdict: 'TELCO_CORE_VETOED',
      packageName: PACKAGE_NAME,
      packageVersion: PACKAGE_VERSION,
      profile,
      totalRules: selectedRules.length,
      passedCount: 0,
      warningCount: 0,
      failedCount: findings.length,
      scorePct: 0,
      digests: null,
      aspaEvaluation: null,
      pqcRpkiSizing: null,
      findings,
    };
  }

  const unsigned = stripAttestations(bundle);
  let computedDigests = null;
  try {
    computedDigests = computeDualDigest(unsigned);
  } catch {
    computedDigests = null;
  }

  const g5 = bundle.fiveGSa || {};
  const oran = bundle.oranWg11 || {};
  const bgp = bundle.bgpRpki || {};
  const li = bundle.defensiveLi || {};
  const att = bundle.pqcAttestation || {};

  const aspaEvaluation =
    bgp.sampleRouteCheck && typeof bgp.sampleRouteCheck === 'object'
      ? evaluateAspaValleyFreePath(bgp.sampleRouteCheck)
      : { valid: false, status: 'INVALID', reason: 'Missing bgpRpki.sampleRouteCheck path verification payload.' };
  const pqcRpkiSizing =
    bgp.pqcRpkiSizing && typeof bgp.pqcRpkiSizing === 'object'
      ? evaluatePqcRpkiSizing(bgp.pqcRpkiSizing)
      : { compliant: false, baseRepoGib: PQC_RPKI_BASE_GIB, expandedPqcRepoGib: PQC_RPKI_EXPANDED_GIB, expansionFactor: PQC_RPKI_EXPANSION_FACTOR };

  const evaluators = {
    'TELCO-01': () => {
      const ok =
        g5.suciHonestyTag === SUCI_HONESTY_TAG &&
        g5.ts33501ProfileAOrBBaseline === true &&
        g5.akaSymmetricGroverOnlyAcknowledged === true;
      return ok
        ? { status: 'PASS', evidence: `3GPP TS 33.501 V20.3.0 / TR 33.703 SUCI honesty (${SUCI_HONESTY_TAG}) & symmetric 5G-AKA verified.` }
        : { status: 'FAIL', evidence: `SUCI_HONESTY_VIOLATION: Must tag ML-KEM-1024 SUCI as ${SUCI_HONESTY_TAG} and recognize 5G-AKA as symmetric.` };
    },
    'TELCO-02': () => {
      const ok =
        g5.seppN32Rfc9954HybridPqTls13 === true &&
        /ML-KEM-1024/i.test(String(g5.seppN32KemSuite || '')) &&
        g5.gsmaPq05Aligned === true;
      return ok
        ? { status: 'PASS', evidence: `SEPP N32-c/N32-f protected by RFC 9954 hybrid PQ-TLS 1.3 (${g5.seppN32KemSuite}, GSMA PQ.05).` }
        : { status: 'FAIL', evidence: 'SEPP N32 roaming HNDL boundary lacks RFC 9954 ML-KEM-1024 hybrid PQ-TLS 1.3.' };
    },
    'TELCO-03': () => {
      const ok = g5.n2n3Rfc9370HybridIpsec === true && g5.n2n3AntiReplayEnabled === true;
      return ok
        ? { status: 'PASS', evidence: 'RFC 9370 hybrid PQ-IKEv2/IPsec with anti-replay active on N2/N3 backhaul.' }
        : { status: 'FAIL', evidence: 'Missing RFC 9370 hybrid PQ-IKEv2/IPsec on N2/N3 backhaul.' };
    },
    'TELCO-04': () => {
      const ok = g5.diameterSs7SilentDowngradeBlocked === true;
      return ok
        ? { status: 'PASS', evidence: 'Silent Diameter/SS7 roaming downgrade hard-blocked at SEPP border.' }
        : { status: 'FAIL', evidence: 'DOWNGRADE_EXPOSURE: Silent Diameter/SS7 fallback permitted on roaming gateway.' };
    },
    'TELCO-05': () => {
      const ok =
        computedDigests &&
        timingSafeHexMatch(att.digests?.sha512Hex, computedDigests.sha512Hex) &&
        timingSafeHexMatch(att.digests?.sha3_512Hex, computedDigests.sha3_512Hex) &&
        timingSafeHexMatch(att.digests?.dualCombinerHex, computedDigests.dualCombinerHex);
      return ok
        ? { status: 'PASS', evidence: `Dual-Family SHA-512||SHA3-512 digest verified (${computedDigests.dualCombinerHex.slice(0, 20)}...).` }
        : { status: 'FAIL', evidence: 'SHA-512||SHA3-512 payload digest missing or tampered.' };
    },
    'TELCO-06': () => {
      const v = verifyMlKem1024Capsule(att.mlKem1024);
      return { status: v.valid ? 'PASS' : 'FAIL', evidence: v.reason };
    },
    'TELCO-07': () => {
      const ms = Number(oran.nearRtRicLoopMs);
      const ok = Number.isFinite(ms) && ms >= 10 && ms <= 1000 && oran.distinguishesNearRtFromMacPhy === true;
      return ok
        ? { status: 'PASS', evidence: `O-RAN Near-RT RIC E2 loop ${ms} ms within exact 10 ms – 1,000 ms architectural window (O-DU/O-RU <10 ms distinguished).` }
        : { status: 'FAIL', evidence: `ORAN_TIMING_VIOLATION: Near-RT RIC loop=${String(oran.nearRtRicLoopMs)} ms must lie in [10, 1000] ms (never conflate with <10 ms O-DU PHY).` };
    },
    'TELCO-08': () => {
      const ok = oran.etsiTs104104E2Ipsec === true && oran.etsiTs104104A1O1O2Mtls === true;
      return ok
        ? { status: 'PASS', evidence: 'ETSI TS 104 104 V9.1.0 E2 IPsec/IKEv2 and A1/O1/O2 TLS 1.3 mTLS enforced.' }
        : { status: 'FAIL', evidence: 'ETSI TS 104 104 violation: missing E2 IPsec/IKEv2 or A1/O1/O2 mTLS.' };
    },
    'TELCO-09': () => {
      const ok = oran.xappArtifactSigned === true && oran.wg11Liaison2198Tag === WG11_LIAISON_2198_TAG;
      return ok
        ? { status: 'PASS', evidence: `Signed xApp provenance & O-RAN WG11 IETF Liaison #2198 (${WG11_LIAISON_2198_TAG}) verified.` }
        : { status: 'FAIL', evidence: `Unsigned xApp or missing WG11 Liaison #2198 honesty tag (${WG11_LIAISON_2198_TAG}).` };
    },
    'TELCO-10': () => {
      const ok = oran.e2smLeastPrivilegeScope === true && oran.wildcardControlSubscriptionBlocked === true;
      return ok
        ? { status: 'PASS', evidence: 'Least-privilege E2SM KPM/RC subscription scope enforced (wildcard RIC control blocked).' }
        : { status: 'FAIL', evidence: 'Wildcard or overly broad E2SM RIC control subscription detected.' };
    },
    'TELCO-11': () => {
      const days = Number(oran.mtlsCertMaxLifetimeDays);
      const ok = oran.zeroDefaultCredentials === true && Number.isFinite(days) && days > 0 && days <= 90;
      return ok
        ? { status: 'PASS', evidence: `Zero default credentials; SMO/RIC mTLS cert max lifetime ${days}d (<=90d).` }
        : { status: 'FAIL', evidence: `Default credentials present or mTLS cert lifetime ${String(oran.mtlsCertMaxLifetimeDays)}d exceeds 90d.` };
    },
    'TELCO-12': () => {
      if (!computedDigests) return { status: 'FAIL', evidence: 'Cannot verify ML-DSA-87 without canonical payload digest.' };
      const v = verifyMlDsa87Seal(computedDigests.dualCombinerHex, att.mlDsa87, 'ORAN-XAPP-HI1');
      return { status: v.valid ? 'PASS' : 'FAIL', evidence: v.reason };
    },
    'TELCO-13': () => {
      const ok = bgp.rfc6811RovInvalidDrop === true && bgp.rfc9234BgpRolesOtcEnabled === true;
      return ok
        ? { status: 'PASS', evidence: 'RFC 6811/9582 RPKI ROV invalid-drop & RFC 9234 BGP Roles (OTC) enforced.' }
        : { status: 'FAIL', evidence: 'RPKI ROV invalid-drop or RFC 9234 BGP Roles OTC disabled.' };
    },
    'TELCO-14': () => {
      const ok =
        bgp.aspaDraftStatusTag === ASPA_DRAFT_STATUS_TAG &&
        bgp.aspaSection7_4PrependCaveatDocumented === true &&
        bgp.rtrV2Draft8210bisSupported === true;
      return ok
        ? { status: 'PASS', evidence: `ASPA draft-34 honesty (${ASPA_DRAFT_STATUS_TAG}), §7.4 prepend caveat & RTR v2 (8210bis-32) verified.` }
        : { status: 'FAIL', evidence: `ASPA_HONESTY_VIOLATION: Must cite ${ASPA_DRAFT_STATUS_TAG} (no RFC yet) and document §7.4 AS_PATH prepend caveat.` };
    },
    'TELCO-15': () => {
      return pqcRpkiSizing.compliant
        ? { status: 'PASS', evidence: `draft-ietf-sidrops-pqc-rpki-00 (Informational) 4.74x RP sizing (${PQC_RPKI_BASE_GIB}->${PQC_RPKI_EXPANDED_GIB} GiB) verified with RTR edge offload.` }
        : { status: 'FAIL', evidence: 'PQC_RPKI_SIZING_VETO: RP validator under-provisioned for 4.74x (4.825 GiB) expansion or edge router misconfigured to verify signatures.' };
    },
    'TELCO-16': () => {
      const ok = bgp.manrsFiltering === true && bgp.manrsAntiSpoofingUrpf === true && bgp.manrsGlobalValidation === true;
      return ok
        ? { status: 'PASS', evidence: 'MANRS prefix filtering, uRPF anti-spoofing, and global validation verified.' }
        : { status: 'FAIL', evidence: 'Incomplete MANRS routing hygiene controls.' };
    },
    'TELCO-17': () => {
      if (bgp.fccWc24_146StatusTag !== FCC_WC24_146_NPRM_TAG) {
        return {
          status: 'FAIL',
          evidence: `FCC_NPRM_HONESTY_VIOLATION: fccWc24_146StatusTag must be "${FCC_WC24_146_NPRM_TAG}" (WC 24-146 is an unadopted NPRM).`,
        };
      }
      if (bgp.fccWc24_146ReadinessPlanPrepared !== true) {
        return {
          status: 'WARN',
          evidence: `Advisory (${FCC_WC24_146_NPRM_TAG}): BGP RPKI reporting readiness plan not yet documented.`,
        };
      }
      return { status: 'PASS', evidence: `FCC WC 24-146 BGP readiness tracked honestly (${FCC_WC24_146_NPRM_TAG}).` };
    },
    'TELCO-18': () => {
      return aspaEvaluation.valid
        ? { status: 'PASS', evidence: aspaEvaluation.reason }
        : { status: 'FAIL', evidence: aspaEvaluation.reason };
    },
    'TELCO-19': () => {
      const ok =
        li.defensiveIsolationOnly === true &&
        li.offensiveInterceptionCapabilitiesPresent === false &&
        li.fcc25_9RescindedByFcc25_81Acknowledged === true &&
        li.fcc26_74Section214Certified === true &&
        li.euNis2Art21Aligned === true;
      return ok
        ? { status: 'PASS', evidence: 'Strictly defensive LI boundary, FCC 25-81 rescission of FCC 25-9, CALEA, FCC 26-74 & NIS2 Art. 21(2) verified.' }
        : { status: 'FAIL', evidence: 'LI_BOUNDARY_OR_STATUTE_VETO: Must enforce defensive-only posture and acknowledge Nov 2025 FCC 25-81 rescission of FCC 25-9.' };
    },
    'TELCO-20': () => {
      const ok =
        li.admfLipfMdf2Mdf3LogicallySeparated === true &&
        li.oobManagementAclEnforced === true &&
        li.ts33128V18Compliant === true;
      return ok
        ? { status: 'PASS', evidence: '3GPP TS 33.126/127/128 V18.17.0 & ETSI TS 102 232 ADMF/LIPF/MDF2/MDF3 logical enclave separation & OOB ACLs verified.' }
        : { status: 'FAIL', evidence: 'LI enclave separation violation: ADMF/LIPF/MDF2/MDF3 co-mingled or OOB management exposed.' };
    },
    'TELCO-21': () => {
      const ok =
        Number.isInteger(li.unpatchedAa25_239aEdgeCveCount) &&
        li.unpatchedAa25_239aEdgeCveCount === 0 &&
        Number.isInteger(li.rogueGreOrAclDriftCount) &&
        li.rogueGreOrAclDriftCount === 0 &&
        li.goldenConfigDriftMonitoringActive === true;
      return ok
        ? { status: 'PASS', evidence: 'CISA AA25-239A post-Salt-Typhoon audit clean: 0 edge CVEs (CVE-2023-20198/2018-0171), 0 rogue GRE/ACL drift.' }
        : { status: 'FAIL', evidence: `SALT_TYPHOON_EXPOSURE: unpatchedEdgeCves=${String(li.unpatchedAa25_239aEdgeCveCount)}, rogueGreAclDrift=${String(li.rogueGreOrAclDriftCount)}.` };
    },
    'TELCO-22': () => {
      const maxDays = Number(li.maxActiveWarrantDurationDays);
      const ok =
        li.titleIIIAutoExpiryKillSwitchEnabled === true &&
        Number.isFinite(maxDays) &&
        maxDays >= 0 &&
        maxDays <= 30;
      return ok
        ? { status: 'PASS', evidence: `Title III (18 U.S.C. § 2518(5)) <=30-day auto-expiry kill-switch enforced (max active slot=${maxDays}d).` }
        : { status: 'FAIL', evidence: `TITLE_III_EXPIRY_VETO: Warrant duration ${String(li.maxActiveWarrantDurationDays)}d exceeds 30-day statutory ceiling or kill-switch disabled.` };
    },
    'TELCO-23': () => {
      const cust = Number(li.hi1DualControlCustodiansCount);
      const ok = Number.isInteger(cust) && cust >= 2 && li.hi1WarrantDigestCryptographicallyBound === true;
      return ok
        ? { status: 'PASS', evidence: `Dual-control judicial HI1 authorization verified (${cust} independent custodians + cryptographic digest binding).` }
        : { status: 'FAIL', evidence: `Single-admin HI1 compromise risk: custodians=${String(li.hi1DualControlCustodiansCount)} (<2 required) or unbound digest.` };
    },
    'TELCO-24': () => {
      if (!computedDigests) return { status: 'FAIL', evidence: 'Cannot verify SLH-DSA-256s without canonical payload digest.' };
      const v = verifySlhDsa256sSeal(computedDigests.dualCombinerHex, att.slhDsa256s, 'LI-RPKI-AUDIT');
      return { status: v.valid ? 'PASS' : 'FAIL', evidence: v.reason };
    },
  };

  const findings = selectedRules.map((rule) => {
    const res = evaluators[rule.id]();
    return {
      ruleId: rule.id,
      family: rule.family,
      severity: rule.severity,
      title: rule.title,
      basis: rule.basis,
      status: res.status,
      evidence: res.evidence,
    };
  });

  const passedCount = findings.filter((f) => f.status === 'PASS').length;
  const warningCount = findings.filter((f) => f.status === 'WARN').length;
  const failedCount = findings.filter((f) => f.status === 'FAIL').length;
  const ok = failedCount === 0 && (!strict || warningCount === 0);
  const verdict =
    failedCount > 0 ? 'TELCO_CORE_VETOED' : warningCount > 0 ? 'ADVISORY_WARNINGS' : 'TELCO_CORE_CERTIFIED';

  return {
    ok,
    verdict,
    packageName: PACKAGE_NAME,
    packageVersion: PACKAGE_VERSION,
    profile,
    totalRules: findings.length,
    passedCount,
    warningCount,
    failedCount,
    scorePct: findings.length > 0 ? Number(((passedCount / findings.length) * 100).toFixed(1)) : 0,
    digests: computedDigests,
    aspaEvaluation,
    pqcRpkiSizing,
    findings,
  };
}

let CACHED_GOLDEN = null;

export function createGoldenTelcoBundle() {
  if (CACHED_GOLDEN) return structuredClone(CACHED_GOLDEN);
  const unsigned = {
    bundleId: 'SYZ-TELCO-CORE-GOLDEN-2026-01',
    operator: 'Nordic-Benelux Sovereign 5G SA Carrier (AS64512)',
    fiveGSa: {
      suciHonestyTag: SUCI_HONESTY_TAG,
      ts33501ProfileAOrBBaseline: true,
      akaSymmetricGroverOnlyAcknowledged: true,
      seppN32Rfc9954HybridPqTls13: true,
      seppN32KemSuite: 'X25519+ML-KEM-1024 (RFC 9954)',
      gsmaPq05Aligned: true,
      n2n3Rfc9370HybridIpsec: true,
      n2n3AntiReplayEnabled: true,
      diameterSs7SilentDowngradeBlocked: true,
    },
    oranWg11: {
      nearRtRicLoopMs: 45,
      distinguishesNearRtFromMacPhy: true,
      etsiTs104104E2Ipsec: true,
      etsiTs104104A1O1O2Mtls: true,
      xappArtifactSigned: true,
      wg11Liaison2198Tag: WG11_LIAISON_2198_TAG,
      e2smLeastPrivilegeScope: true,
      wildcardControlSubscriptionBlocked: true,
      zeroDefaultCredentials: true,
      mtlsCertMaxLifetimeDays: 30,
    },
    bgpRpki: {
      rfc6811RovInvalidDrop: true,
      rfc9234BgpRolesOtcEnabled: true,
      aspaDraftStatusTag: ASPA_DRAFT_STATUS_TAG,
      aspaSection7_4PrependCaveatDocumented: true,
      rtrV2Draft8210bisSupported: true,
      manrsFiltering: true,
      manrsAntiSpoofingUrpf: true,
      manrsGlobalValidation: true,
      fccWc24_146StatusTag: FCC_WC24_146_NPRM_TAG,
      fccWc24_146ReadinessPlanPrepared: true,
      pqcRpkiSizing: {
        rpAllocatedRamGib: 16,
        rpAllocatedDiskGib: 32,
        edgeRouterVerifiesRpkiSignatures: false,
        informationalExperimentalTagged: true,
      },
      sampleRouteCheck: {
        asPath: [64512, 64520, 64530],
        receivedFromRole: 'customer',
        roaValidOrigin: true,
        aspaProvidersByAsn: {
          64530: [64520],
          64520: [64512],
        },
      },
    },
    defensiveLi: {
      defensiveIsolationOnly: true,
      offensiveInterceptionCapabilitiesPresent: false,
      fcc25_9RescindedByFcc25_81Acknowledged: true,
      fcc26_74Section214Certified: true,
      euNis2Art21Aligned: true,
      admfLipfMdf2Mdf3LogicallySeparated: true,
      oobManagementAclEnforced: true,
      ts33128V18Compliant: true,
      unpatchedAa25_239aEdgeCveCount: 0,
      rogueGreOrAclDriftCount: 0,
      goldenConfigDriftMonitoringActive: true,
      titleIIIAutoExpiryKillSwitchEnabled: true,
      maxActiveWarrantDurationDays: 21,
      hi1DualControlCustodiansCount: 2,
      hi1WarrantDigestCryptographicallyBound: true,
    },
  };

  const digest = computeDualDigest(unsigned);
  const preSlh = PRECOMPUTED_GOLDEN_SLH_SEAL[digest.dualCombinerHex] || null;
  CACHED_GOLDEN = signTelcoBundle(unsigned, {
    seedLabel: 'SYZYGY-TELCO-GOLDEN-KEYSET-V1',
    precomputedSlhDsa: preSlh,
  });
  return structuredClone(CACHED_GOLDEN);
}

export function formatTelcoTextReport(report) {
  const lines = [
    '================================================================================',
    `SYZYGY TELCO-CORE VERIFICATION REPORT (${PACKAGE_NAME} v${PACKAGE_VERSION})`,
    '================================================================================',
    `Verdict          : ${report.verdict} (${report.passedCount}/${report.totalRules} PASS, ${report.warningCount} WARN, ${report.failedCount} FAIL, ${report.scorePct}%)`,
    `Profile          : ${report.profile}`,
  ];
  if (report.aspaEvaluation) {
    lines.push(`BGP ASPA Check   : ${report.aspaEvaluation.status} — ${report.aspaEvaluation.reason}`);
  }
  if (report.pqcRpkiSizing) {
    lines.push(
      `PQC RPKI Sizing  : ${report.pqcRpkiSizing.baseRepoGib} -> ${report.pqcRpkiSizing.expandedPqcRepoGib} GiB (${report.pqcRpkiSizing.expansionFactor}x) | compliant=${report.pqcRpkiSizing.compliant}`,
    );
  }
  const nonPass = (report.findings || []).filter((f) => f.status !== 'PASS');
  lines.push('--------------------------------------------------------------------------------');
  if (nonPass.length === 0) {
    lines.push(`ALL ${report.totalRules} TELCO-CORE 5G SA / O-RAN / RPKI-ASPA / DEFENSIVE-LI RULES PASSED.`);
  } else {
    lines.push(`NON-PASSING FINDINGS (${nonPass.length}):`);
    for (const f of nonPass) {
      lines.push(`  [${f.status}/${f.severity}] ${f.ruleId} — ${f.title}`);
      lines.push(`    Basis   : ${f.basis}`);
      lines.push(`    Evidence: ${f.evidence}`);
    }
  }
  lines.push('================================================================================');
  lines.push(`Maintained under Apache-2.0 by ${PACKAGE_AUTHOR}`);
  return `${lines.join('\n')}\n`;
}
