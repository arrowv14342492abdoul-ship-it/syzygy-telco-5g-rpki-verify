# Contributing to `@syzygy-pqc/telco-5g-rpki-verify`

Maintained under the Apache License 2.0 by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).

## Engineering & Statutory Honesty Standards
1. **Strict 1-Dependency Floor:** Only `@noble/post-quantum` is permitted in `dependencies`.
2. **Real FIPS 203/204/205 Verification:** Never stub `ml_kem1024`, `ml_dsa87`, or `slh_dsa_shake_256s` cryptographic checks.
3. **Standards Honesty Locks:** Preserve accurate draft/rescission distinctions (`TR 33.703` pre-normative SUCI IDs `12–15`, `draft-ietf-sidrops-aspa-*-34` IESG-cleared I-D without RFC number, `draft-ietf-sidrops-pqc-rpki-00` Informational `4.74×` RP sizing, `FCC 25-81` rescission of `FCC 25-9`, and `WC 24-146` unadopted NPRM).
4. **Defensive-Only Boundary:** Reject any contribution adding offensive wiretap, SS7/Diameter exploitation, or unauthorized BGP injection code.

## Local Verification
```bash
node --test test/telco-5g-rpki-verify.test.mjs
node bin/telco-verify.mjs --self-test
node dist/action.mjs
npm pack --dry-run
```
