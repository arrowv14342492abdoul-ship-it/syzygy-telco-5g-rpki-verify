/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unified public ESM entry point for @syzygy-pqc/telco-5g-rpki-verify v1.0.0.
 * Runtime dependencies: 1 audited library (`@noble/post-quantum`).
 * Strictly defensive carrier security, BGP RPKI/ASPA verification & LI enclave hardening.
 */

export {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PACKAGE_AUTHOR,
  REPO_URL,
  TELCO_RULE_FAMILIES,
  TELCO_VERIFY_RULES,
  getRuleById,
  listRulesByProfile,
} from './rules.mjs';

export {
  ML_KEM_1024_PK_BYTES,
  ML_KEM_1024_CT_BYTES,
  ML_DSA_87_PK_BYTES,
  ML_DSA_87_SIG_BYTES,
  SLH_DSA_256S_PK_BYTES,
  SLH_DSA_256S_SIG_BYTES,
  canonicalizeJson,
  computeDualDigest,
  generateTelcoPqcKeySet,
  signTelcoBundle,
  verifyMlDsa87Seal,
  verifySlhDsa256sSeal,
  verifyMlKem1024Capsule,
} from './pqc.mjs';

export {
  SUCI_HONESTY_TAG,
  WG11_LIAISON_2198_TAG,
  FCC_WC24_146_NPRM_TAG,
  ASPA_DRAFT_STATUS_TAG,
  PQC_RPKI_EXPANSION_FACTOR,
  PQC_RPKI_BASE_GIB,
  PQC_RPKI_EXPANDED_GIB,
  evaluateAspaValleyFreePath,
  evaluatePqcRpkiSizing,
  createGoldenTelcoBundle,
  verifyTelcoBundle,
  formatTelcoTextReport,
} from './engines.mjs';

export { formatTelcoSarif } from './sarif.mjs';
export { formatTelcoCycloneDxCbom } from './cbom.mjs';
