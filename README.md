# `@syzygy-pqc/telco-5g-rpki-verify`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Ftelco-5g-rpki-verify?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/telco-5g-rpki-verify)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Runtime Deps: 1 (@noble/post-quantum)](https://img.shields.io/badge/deps-1%20(%40noble%2Fpost--quantum)-0ea5e9.svg)](./package.json)
[![OASIS SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-purple.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![CycloneDX 1.6 CBOM](https://img.shields.io/badge/CycloneDX-1.6%20CBOM-06b6d4.svg)](https://cyclonedx.org/)
<!-- SYZYGY_W87_BADGES_END -->

**Apache-2.0 (`€0 Forever`) Offline 24-Rule Telecom Carrier Security Verifier — 5G SA PQC (`RFC 9954` / `3GPP TS 33.501`), O-RAN WG11 (`ETSI TS 104 104`), BGP RPKI/ASPA (`draft-34` & `4.74×` PQC-RPKI RP Sizing), and Post-Salt-Typhoon Defensive LI Enclave Isolation.**

Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity) as Package `#33` (`Division #29 SYZ-TELCO-CORE`).

> **Strictly Defensive Telecom Boundary:** `@syzygy-pqc/telco-5g-rpki-verify` is an offline defensive compliance & routing verifier. It enforces `CALEA` (`47 U.S.C. §§ 1002, 1004`), `Title III` (`18 U.S.C. § 2518(5)` `30-day` warrant expiry), `3GPP TS 33.126/127/128` enclave separation, and `CISA AA25-239A` drift checks — with ZERO offensive interception or exploit functionality.

## 24 Deterministic Fail-Closed Rules (`TELCO-01`..`TELCO-24`)
- **Family 1 — `FIVE_G_SA_PQC` (`TELCO-01..06`):** `3GPP TS 33.501 V20.3.0` & `TR 33.703` (`ML-KEM-1024` SUCI honestly tagged `PRE_NORMATIVE_TR33703_PROPRIETARY_ID_12_15_HYBRID`; symmetric `5G-AKA` recognized), **`RFC 9954` hybrid PQ-TLS 1.3** on `SEPP N32-c`/`N32-f` (`GSMA PQ.05`), `RFC 9370` `N2`/`N3` IPsec, Diameter/SS7 silent-downgrade block, `SHA-512||SHA3-512`, and live **`FIPS 203 ML-KEM-1024` (`1,568 B`)** verification via `@noble/post-quantum`.
- **Family 2 — `ORAN_WG11_ATTEST` (`TELCO-07..12`):** Exact O-RAN Near-RT RIC **`10 ms – 1,000 ms`** loop bound (distinguished from `< 10 ms` O-DU/O-RU PHY), **`ETSI TS 104 104 V9.1.0`** `E2` IPsec + `A1`/`O1`/`O2` mTLS, signed `xApp` + WG11 IETF Liaison `#2198` (`17 Jun 2026`) honesty tag, least-privilege `E2SM`, `<= 90 d` mTLS certs, and real **`FIPS 204 ML-DSA-87` (`4,627 B`)** signature verification.
- **Family 3 — `BGP_RPKI_ASPA` (`TELCO-13..18`):** `RFC 6811/9582` ROV invalid-drop & `RFC 9234` OTC roles, IESG-cleared **`ASPA` (`draft-ietf-sidrops-aspa-*-34`, no RFC yet)** + §7.4 prepend caveat + `RTR v2` (`8210bis-32`), **`draft-ietf-sidrops-pqc-rpki-00`** (`4.74×` RP sizing `1.017 → 4.825 GiB` + RTR edge offload), MANRS hygiene, **FCC `WC 24-146` NPRM** honestly tagged `UNADOPTED_NPRM_ADVISORY_ONLY`, and live valley-free ASPA route-leak detection!
- **Family 4 — `DEFENSIVE_LI_ISOLATION` (`TELCO-19..24`):** Defensive-only LI posture + **`FCC 25-81` rescission of `FCC 25-9`** honesty (`FCC 26-74` & `EU NIS2 Art. 21(2)`), **`3GPP TS 33.126/127/128 V18.17.0`** `ADMF`/`LIPF`/`MDF2`/`MDF3` enclave isolation + OOB ACLs, **`CISA AA25-239A`** zero edge CVE backlog & golden-config drift guard (rogue GRE/ACL), **`Title III` `<= 30 d` auto-expiry kill-switch**, dual-control `HI1` custodians, and real **`FIPS 205 SLH-DSA-SHAKE-256s` (`29,792 B`)** audit seal verification!

## Quickstart (`yarn` / `npm exec`)
Requires **Node.js >= 22.0.0** (`1` audited runtime dependency: `@noble/post-quantum`).

```bash
yarn add @syzygy-pqc/telco-5g-rpki-verify
yarn syzygy-telco-verify --self-test
yarn syzygy-telco-verify sample --out telco-bundle.json
yarn syzygy-telco-verify verify telco-bundle.json --strict --sarif-out telco.sarif --cbom-out telco.cdx.json
```

## GitHub Actions (Pre-Bundled Offline Node 24)
```yaml
- uses: arrowv14342492abdoul-ship-it/syzygy-telco-5g-rpki-verify@v1
  with:
    bundle: ./carrier/telco-bundle.json
    strict: 'true'
    sarif-out: telco-5g-rpki.sarif
    cbom-out: telco-5g-rpki.cdx.json
```

- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu/?telco=demo](https://syzygy-pqc.eu/?telco=demo) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
