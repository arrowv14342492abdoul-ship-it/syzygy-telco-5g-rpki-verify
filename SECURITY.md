# Security Policy — `@syzygy-pqc/telco-5g-rpki-verify`

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.0.x` | Yes |

## Cryptographic, Dependency & Defensive-Only Posture
- **Runtime Dependencies (`1`):** Strictly `@noble/post-quantum` (`^0.8.0`) alongside Node.js (`>= 22.0.0`) built-ins (`node:crypto`, `node:fs`, `node:path`) for portable real verification of **FIPS 203 ML-KEM-1024**, **FIPS 204 ML-DSA-87**, and **FIPS 205 SLH-DSA-SHAKE-256s**.
- **Strictly Defensive Carrier Architecture:** Audits 5G SA roaming encryption (`RFC 9954`), O-RAN WG11 isolation (`ETSI TS 104 104`), BGP RPKI/ASPA route-leak prevention, and post-Salt-Typhoon `ADMF`/`LIPF`/`MDF2`/`MDF3` enclave isolation + `Title III` 30-day warrant expiry. Never implements offensive interception or exploit tooling.
- **Zero Telemetry / Air-Gapped Ready:** Performs zero outbound network calls (`0 B` uploaded).

## Reporting a Vulnerability
Report vulnerabilities via GitHub Security Advisories (`arrowv14342492abdoul-ship-it/syzygy-telco-5g-rpki-verify`) or `security@syzygy-pqc.eu`.

Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
