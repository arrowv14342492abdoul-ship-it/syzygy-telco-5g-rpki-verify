/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * 24 Deterministic Fail-Closed Telecom Security & PQC Rules (`TELCO-01`..`TELCO-24`)
 * for `@syzygy-pqc/telco-5g-rpki-verify` v1.0.0.
 */

export const PACKAGE_NAME = '@syzygy-pqc/telco-5g-rpki-verify';
export const PACKAGE_VERSION = '1.0.0';
export const PACKAGE_AUTHOR = 'Syzygy Holdings B.V. (Netherlands · Standalone EU Entity)';
export const REPO_URL = 'https://github.com/arrowv14342492abdoul-ship-it/syzygy-telco-5g-rpki-verify';

export const TELCO_RULE_FAMILIES = Object.freeze([
  'FIVE_G_SA_PQC',
  'ORAN_WG11_ATTEST',
  'BGP_RPKI_ASPA',
  'DEFENSIVE_LI_ISOLATION',
]);

export const TELCO_VERIFY_RULES = Object.freeze([
  // Family 1: 5G SA PQC (3GPP TS 33.501 / TR 33.703 / RFC 9954 SEPP N32) — TELCO-01..06
  Object.freeze({ id: 'TELCO-01', family: 'FIVE_G_SA_PQC', profile: '5g', severity: 'CRITICAL', title: '3GPP TS 33.501 V20.3.0 / TR 33.703 SUCI Honesty & Symmetric 5G-AKA Recognition', basis: '3GPP TS 33.501 V20.3.0 (Sept 2026) & TR 33.703 Rel-20' }),
  Object.freeze({ id: 'TELCO-02', family: 'FIVE_G_SA_PQC', profile: '5g', severity: 'CRITICAL', title: 'SEPP N32-c/N32-f Hybrid PQ-TLS 1.3 (RFC 9954 ML-KEM-1024 + X25519)', basis: 'IETF RFC 9954 / GSMA PQ.05 Roaming HNDL Boundary' }),
  Object.freeze({ id: 'TELCO-03', family: 'FIVE_G_SA_PQC', profile: '5g', severity: 'HIGH', title: 'RFC 9370 Hybrid PQ-IKEv2/IPsec on N2/N3 Backhaul', basis: 'IETF RFC 9370 / 3GPP TS 33.501 N2/N3 Security' }),
  Object.freeze({ id: 'TELCO-04', family: 'FIVE_G_SA_PQC', profile: '5g', severity: 'CRITICAL', title: 'Hard Blocking of Silent Diameter / SS7 Roaming Downgrade', basis: 'GSMA FS.31 / FS.36 & 5G SA SEPP Anti-Downgrade' }),
  Object.freeze({ id: 'TELCO-05', family: 'FIVE_G_SA_PQC', profile: '5g', severity: 'CRITICAL', title: 'Dual-Family SHA-512 || SHA3-512 Telecom Bundle Integrity', basis: 'NIST FIPS 180-4 & FIPS 202' }),
  Object.freeze({ id: 'TELCO-06', family: 'FIVE_G_SA_PQC', profile: '5g', severity: 'CRITICAL', title: 'Real FIPS 203 ML-KEM-1024 SEPP/SUCI Live Encapsulation Verification', basis: 'NIST FIPS 203 ML-KEM-1024 (1,568 B / @noble/post-quantum)' }),

  // Family 2: O-RAN WG11 Attestation & ETSI TS 104 104 — TELCO-07..12
  Object.freeze({ id: 'TELCO-07', family: 'ORAN_WG11_ATTEST', profile: 'oran', severity: 'CRITICAL', title: 'O-RAN Near-RT RIC (E2 xApp) Exact 10 ms – 1,000 ms Control-Loop Timing Bound', basis: 'O-RAN WG1/WG3 Architecture & ETSI TS 104 104 V9.1.0' }),
  Object.freeze({ id: 'TELCO-08', family: 'ORAN_WG11_ATTEST', profile: 'oran', severity: 'CRITICAL', title: 'ETSI TS 104 104 V9.1.0 E2 IPsec/IKEv2 & A1/O1/O2 TLS 1.3 mTLS Enforcement', basis: 'ETSI TS 104 104 V9.1.0 (O-RAN WG11 Security)' }),
  Object.freeze({ id: 'TELCO-09', family: 'ORAN_WG11_ATTEST', profile: 'oran', severity: 'HIGH', title: 'Signed xApp Provenance & WG11 IETF Liaison #2198 PQC Migration Honesty', basis: 'O-RAN WG11 IETF Liaison #2198 (17 Jun 2026)' }),
  Object.freeze({ id: 'TELCO-10', family: 'ORAN_WG11_ATTEST', profile: 'oran', severity: 'HIGH', title: 'Least-Privilege E2SM KPM/RC Subscription Scope (No Wildcard Control)', basis: 'O-RAN WG11 Zero-Trust RIC Least-Privilege Policy' }),
  Object.freeze({ id: 'TELCO-11', family: 'ORAN_WG11_ATTEST', profile: 'oran', severity: 'HIGH', title: 'Zero Default Credentials & Short-Lived (<=90 d) SMO/RIC mTLS Certificates', basis: 'ETSI TS 104 104 & NIST SP 800-207' }),
  Object.freeze({ id: 'TELCO-12', family: 'ORAN_WG11_ATTEST', profile: 'oran', severity: 'CRITICAL', title: 'Real FIPS 204 ML-DSA-87 xApp / HI1 Attestation Signature Verification', basis: 'NIST FIPS 204 ML-DSA-87 (4,627 B / @noble/post-quantum)' }),

  // Family 3: IETF SIDROPS BGP RPKI, ASPA & PQC RPKI Sizing — TELCO-13..18
  Object.freeze({ id: 'TELCO-13', family: 'BGP_RPKI_ASPA', profile: 'bgp', severity: 'CRITICAL', title: 'RPKI ROV Invalid-Drop (RFC 6811/9582) & BGP Roles OTC (RFC 9234)', basis: 'IETF RFC 6480, RFC 6811, RFC 9582 & RFC 9234' }),
  Object.freeze({ id: 'TELCO-14', family: 'BGP_RPKI_ASPA', profile: 'bgp', severity: 'CRITICAL', title: 'IESG-Cleared ASPA I-D Status Honesty (draft-34) & §7.4 Prepend Caveat', basis: 'draft-ietf-sidrops-aspa-profile-34 / aspa-verification-34 / 8210bis-32' }),
  Object.freeze({ id: 'TELCO-15', family: 'BGP_RPKI_ASPA', profile: 'bgp', severity: 'HIGH', title: 'PQC RPKI RP Validator 4.74x Sizing (1.017 -> 4.825 GiB) & Router RTR Offload', basis: 'draft-ietf-sidrops-pqc-rpki-00 (Adopted 16 Dec 2026, Informational)' }),
  Object.freeze({ id: 'TELCO-16', family: 'BGP_RPKI_ASPA', profile: 'bgp', severity: 'HIGH', title: 'MANRS Routing Hygiene (Prefix Filtering, uRPF Anti-Spoofing & Coordination)', basis: 'MANRS Network Operator Actions' }),
  Object.freeze({ id: 'TELCO-17', family: 'BGP_RPKI_ASPA', profile: 'bgp', severity: 'MEDIUM', title: 'FCC BGP NPRM (WC 24-146) Honesty Lock (UNADOPTED_NPRM_ADVISORY_ONLY)', basis: 'FCC WC Docket 24-146 (Unadopted NPRM — Advisory Readiness Only)' }),
  Object.freeze({ id: 'TELCO-18', family: 'BGP_RPKI_ASPA', profile: 'bgp', severity: 'CRITICAL', title: 'Live ROV Origin & Valley-Free ASPA Route-Leak Detection Solver', basis: 'RFC 6811 + draft-ietf-sidrops-aspa-verification-34 Valley-Free Check' }),

  // Family 4: Strictly Defensive Post-Salt-Typhoon LI Enclave Isolation — TELCO-19..24
  Object.freeze({ id: 'TELCO-19', family: 'DEFENSIVE_LI_ISOLATION', profile: 'li', severity: 'CRITICAL', title: 'Defensive-Only LI Boundary & FCC 25-81 Rescission Legal Honesty', basis: 'CALEA 47 U.S.C. §§1002/1004, FCC 25-81 (Nov 2025 Rescission of 25-9), FCC 26-74 & NIS2 Art. 21(2)' }),
  Object.freeze({ id: 'TELCO-20', family: 'DEFENSIVE_LI_ISOLATION', profile: 'li', severity: 'CRITICAL', title: '3GPP TS 33.126/127/128 V18.17.0 & ETSI TS 102 232 ADMF/LIPF/MDF2/MDF3 Isolation', basis: '3GPP TS 33.126/127/128 V18.17.0 & ETSI TS 102 232-1 / 103 120' }),
  Object.freeze({ id: 'TELCO-21', family: 'DEFENSIVE_LI_ISOLATION', profile: 'li', severity: 'CRITICAL', title: 'CISA AA25-239A Post-Salt-Typhoon Edge CVE Zero-Backlog & Golden-Config Drift Guard', basis: 'CISA Joint Advisory AA25-239A (CVE-2023-20198, CVE-2018-0171, Rogue GRE/ACL)' }),
  Object.freeze({ id: 'TELCO-22', family: 'DEFENSIVE_LI_ISOLATION', profile: 'li', severity: 'CRITICAL', title: 'Title III (18 U.S.C. § 2518(5)) Hard <=30-Day Warrant Auto-Expiry Kill-Switch', basis: '18 U.S.C. § 2518(5) 30-Day Statutory Interception Ceiling' }),
  Object.freeze({ id: 'TELCO-23', family: 'DEFENSIVE_LI_ISOLATION', profile: 'li', severity: 'CRITICAL', title: 'Dual-Control Judicial HI1 Approval (>=2 Custodians + Warrant Digest Lock)', basis: 'CALEA 47 CFR § 1.20003 & Zero-Single-Admin Compromise Control' }),
  Object.freeze({ id: 'TELCO-24', family: 'DEFENSIVE_LI_ISOLATION', profile: 'li', severity: 'CRITICAL', title: 'Real FIPS 205 SLH-DSA-SHAKE-256s Immutable LI/RPKI Audit Log Seal', basis: 'NIST FIPS 205 SLH-DSA-SHAKE-256s (29,792 B / @noble/post-quantum)' }),
]);

export function getRuleById(id) {
  return TELCO_VERIFY_RULES.find((r) => r.id === id) || null;
}

export function listRulesByProfile(profile = 'all') {
  const norm = String(profile || 'all').toLowerCase();
  if (norm === 'all') return TELCO_VERIFY_RULES;
  return TELCO_VERIFY_RULES.filter((r) => r.profile === norm);
}
