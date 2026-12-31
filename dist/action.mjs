// PQC-Migration-Pipeline-Sovereign/packages/syzygy-telco-5g-rpki-verify/src/actionEntry.mjs
import fs2 from "node:fs";
import path from "node:path";

// PQC-Migration-Pipeline-Sovereign/packages/syzygy-telco-5g-rpki-verify/bin/_syzygyLicenseClient.mjs
import crypto from "node:crypto";
import fs from "node:fs";
var CANON_ORIGIN = "https://syzygy-pqc.eu";
var LICENSE_ARTIFACT_CLASS = "SYZYGY-CUSTOMER-LICENSE-V1";
var CRL_ARTIFACT_CLASS = "SYZYGY-LICENSE-CRL-V1";
var ML_DSA_87_PUBLIC_KEY_BYTES = 2592;
var ML_DSA_87_SIGNATURE_BYTES = 4627;
var ML_DSA_87_SPKI_DER_PREFIX_HEX = "30820a32300b060960864801650304031303820a2100";
var DEFAULT_SYZYGY_PINNED_SPKI_PEM = [
  "-----BEGIN PUBLIC KEY-----",
  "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",
  "krEvs0pTS/AAbrZsXlPsyQvMgD9tiQ==",
  "-----END PUBLIC KEY-----",
  ""
].join("\n");
function pemToDerBuffer(spkiPem) {
  const clean2 = String(spkiPem || "").replace(/-----BEGIN PUBLIC KEY-----/g, "").replace(/-----END PUBLIC KEY-----/g, "").replace(/\s+/g, "");
  if (!clean2 || !/^[A-Za-z0-9+/=]+$/.test(clean2)) return null;
  const der = Buffer.from(clean2, "base64");
  return der.length > 0 ? der : null;
}
function spkiPemToRawMlDsa87Bytes(spkiPem) {
  const der = pemToDerBuffer(spkiPem);
  if (!der || der.length !== 22 + ML_DSA_87_PUBLIC_KEY_BYTES) return null;
  const prefixHex = der.subarray(0, 22).toString("hex");
  if (prefixHex !== ML_DSA_87_SPKI_DER_PREFIX_HEX) return null;
  return new Uint8Array(der.subarray(22));
}
function spkiPemToRawMlDsa87Hex(spkiPem) {
  const raw = spkiPemToRawMlDsa87Bytes(spkiPem);
  return raw ? Buffer.from(raw).toString("hex") : null;
}
var DEFAULT_SYZYGY_PINNED_RAW_HEX = spkiPemToRawMlDsa87Hex(DEFAULT_SYZYGY_PINNED_SPKI_PEM);
function canonicalizeValue(v) {
  if (Array.isArray(v)) return v.map(canonicalizeValue);
  if (v && typeof v === "object") {
    const out = {};
    for (const k of Object.keys(v).sort()) {
      if (v[k] !== void 0) out[k] = canonicalizeValue(v[k]);
    }
    return out;
  }
  return v;
}
function stableCanonicalize(v) {
  return JSON.stringify(canonicalizeValue(v));
}
function timingSafeBufferEqual(a, b) {
  if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b) || a.length !== b.length || a.length === 0) return false;
  return crypto.timingSafeEqual(a, b);
}
function timingSafeStringEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ba = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ba.length !== bb.length) return false;
  return ba.length === 0 ? true : crypto.timingSafeEqual(ba, bb);
}
function timingSafeHexEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const na = a.trim().toLowerCase();
  const nb = b.trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(na) || na.length !== nb.length || na.length % 2 !== 0) return false;
  return crypto.timingSafeEqual(Buffer.from(na, "hex"), Buffer.from(nb, "hex"));
}
function buildDualSigV2Transcript(payloadStr, { kid, artifactClass, tier = "LATTICE-ONLY" }) {
  const payloadBuf = Buffer.isBuffer(payloadStr) ? payloadStr : Buffer.from(String(payloadStr), "utf8");
  const domain = `DUAL-SIG-V2:${artifactClass}`;
  const sha512Hex = crypto.createHash("sha512").update(`SYZYGY-V2-SHA2:${domain}:`, "utf8").update(payloadBuf).digest("hex");
  const sha3_512Hex = crypto.createHash("sha3-512").update(`SYZYGY-V2-SHA3:${domain}:`, "utf8").update(payloadBuf).digest("hex");
  const combinedHex = `${sha512Hex}${sha3_512Hex}`;
  const transcript = Buffer.concat([
    Buffer.from(`SYZYGY-DUAL-PQC-V2|${tier}|${kid}|${artifactClass}|${combinedHex}|`, "utf8"),
    payloadBuf
  ]);
  return { domain, sha512Hex, sha3_512Hex, combinedHex, transcript };
}
function resolveEffectivePin(opts = {}) {
  const defaultDer = pemToDerBuffer(DEFAULT_SYZYGY_PINNED_SPKI_PEM);
  if (!opts.pinnedSpkiPem) {
    return { ok: true, pem: DEFAULT_SYZYGY_PINNED_SPKI_PEM, der: defaultDer, raw: spkiPemToRawMlDsa87Bytes(DEFAULT_SYZYGY_PINNED_SPKI_PEM) };
  }
  const customDer = pemToDerBuffer(opts.pinnedSpkiPem);
  if (!customDer) return { ok: false, reason: "INVALID_PINNED_SPKI_PEM" };
  const matchesDefault = timingSafeBufferEqual(customDer, defaultDer);
  if (!matchesDefault && opts.allowCustomPin !== true) {
    return { ok: false, reason: "CUSTOM_PIN_REQUIRES_ALLOW_CUSTOM_PIN" };
  }
  const raw = spkiPemToRawMlDsa87Bytes(opts.pinnedSpkiPem);
  if (!raw) return { ok: false, reason: "INVALID_ML_DSA_87_SPKI_HEADER" };
  return { ok: true, pem: opts.pinnedSpkiPem, der: customDer, raw };
}
function verifyMlDsa87Signature(transcriptBuf, sigBytes, pin, opts = {}) {
  if (!Buffer.isBuffer(sigBytes) || sigBytes.length !== ML_DSA_87_SIGNATURE_BYTES) {
    return { verified: false, mode: "REJECTED", reason: "INVALID_ML_DSA_87_SIGNATURE_LENGTH" };
  }
  if (typeof opts.verifyMlDsa87 === "function") {
    try {
      const ok = Boolean(opts.verifyMlDsa87(new Uint8Array(transcriptBuf), new Uint8Array(sigBytes), new Uint8Array(pin.raw)));
      return ok ? { verified: true, mode: "CALLBACK_ML_DSA_87", reason: null } : { verified: false, mode: "CALLBACK_ML_DSA_87", reason: "ML_DSA_87_SIGNATURE_INVALID" };
    } catch {
      return { verified: false, mode: "CALLBACK_ML_DSA_87", reason: "ML_DSA_87_CALLBACK_ERROR" };
    }
  }
  try {
    const keyObj = crypto.createPublicKey(pin.pem);
    const ok = crypto.verify(null, transcriptBuf, keyObj, sigBytes);
    return ok ? { verified: true, mode: "NATIVE_OPENSSL_ML_DSA_87", reason: null } : { verified: false, mode: "NATIVE_OPENSSL_ML_DSA_87", reason: "ML_DSA_87_SIGNATURE_INVALID" };
  } catch (err) {
    const code = err && typeof err === "object" ? String(err.code || "") : "";
    const msg = err instanceof Error ? err.message : String(err);
    if (code === "ERR_INVALID_ARG_VALUE" || /unsupported|unknown|unrecognized|not supported|error:0308010c/i.test(msg)) {
      return { verified: false, mode: "FAIL_CLOSED_UNSUPPORTED_RUNTIME", reason: "ML_DSA_87_NATIVE_UNSUPPORTED_PROVIDE_VERIFY_CALLBACK" };
    }
    return { verified: false, mode: "FAIL_CLOSED_RUNTIME_ERROR", reason: "ML_DSA_87_VERIFY_RUNTIME_ERROR" };
  }
}
function matchesAllowedOrgBoundary(ciOrgRaw, allowedOrgDomains) {
  const ciOrg = String(ciOrgRaw || "").trim().toLowerCase();
  if (!ciOrg || !Array.isArray(allowedOrgDomains) || allowedOrgDomains.length === 0) return true;
  for (const rawEntry of allowedOrgDomains) {
    const entry = String(rawEntry || "").trim().toLowerCase().replace(/^@/, "");
    if (!entry) continue;
    const label = entry.includes(".") ? entry.split(".")[0] : entry;
    if (ciOrg === entry || ciOrg === label || ciOrg.endsWith(`.${entry}`)) {
      return true;
    }
  }
  return false;
}
function parseJsonOrBase64(raw) {
  const s = String(raw || "").trim();
  if (!s) return null;
  if (s.startsWith("{")) return JSON.parse(s);
  if (fs.existsSync(s)) return JSON.parse(fs.readFileSync(s, "utf8"));
  const decoded = Buffer.from(s, "base64").toString("utf8").trim();
  return decoded.startsWith("{") ? JSON.parse(decoded) : null;
}
function resolveSyzygyLicense(argv = process.argv.slice(2), env = process.env) {
  const readFlag = (name) => {
    const idx = argv.indexOf(name);
    if (idx !== -1 && argv[idx + 1]) return argv[idx + 1];
    const eq = argv.find((a) => a.startsWith(`${name}=`));
    return eq ? eq.slice(name.length + 1) : null;
  };
  const licSource = readFlag("--license") || env.SYZYGY_LICENSE || null;
  const crlSource = readFlag("--crl") || env.SYZYGY_CRL || null;
  try {
    const certificate = licSource ? parseJsonOrBase64(licSource) : null;
    if (licSource && !certificate) {
      return { present: true, certificate: null, crl: null, parseError: "UNREADABLE_OR_INVALID_LICENSE_SOURCE" };
    }
    const crl = crlSource ? parseJsonOrBase64(crlSource) : null;
    if (crlSource && !crl) {
      return { present: Boolean(licSource), certificate, crl: null, parseError: "UNREADABLE_OR_INVALID_CRL_SOURCE" };
    }
    return {
      present: Boolean(licSource),
      certificate,
      crl,
      parseError: null
    };
  } catch (err) {
    return { present: Boolean(licSource), certificate: null, crl: null, parseError: err instanceof Error ? err.message : String(err) };
  }
}
function verifySyzygyCrlOffline(crlObj, opts = {}) {
  const reasons = [];
  const nowMs = opts.nowMs ?? Date.now();
  if (!crlObj || typeof crlObj !== "object") {
    return { valid: false, reasons: ["MISSING_CRL"], revokedIds: /* @__PURE__ */ new Set() };
  }
  if (crlObj.format !== "syzygy-crl-v1") reasons.push(`UNSUPPORTED_CRL_FORMAT:${String(crlObj.format || "")}`);
  const nextUpdateMs = Date.parse(crlObj.nextUpdateIso);
  if (!Number.isFinite(nextUpdateMs) || nextUpdateMs <= nowMs) reasons.push(`CRL_EXPIRED:${String(crlObj.nextUpdateIso || "")}`);
  if (!Array.isArray(crlObj.revoked)) reasons.push("MALFORMED_CRL_REVOKED_LIST");
  if (typeof crlObj.kid !== "string" || !crlObj.kid.trim()) reasons.push("MISSING_CRL_KID");
  if (typeof crlObj.sigB64 !== "string" || !crlObj.sigB64.trim()) reasons.push("MISSING_CRL_SIGNATURE");
  const pin = resolveEffectivePin(opts);
  if (!pin.ok) reasons.push(pin.reason);
  let cryptoMode = "REJECTED";
  if (reasons.length === 0) {
    const canonicalCrlBody = JSON.stringify({
      format: crlObj.format,
      issuedAtIso: crlObj.issuedAtIso,
      nextUpdateIso: crlObj.nextUpdateIso,
      count: crlObj.count,
      revoked: crlObj.revoked
    });
    const { transcript } = buildDualSigV2Transcript(canonicalCrlBody, {
      kid: crlObj.kid,
      artifactClass: CRL_ARTIFACT_CLASS,
      tier: "LATTICE-ONLY"
    });
    const sigBytes = Buffer.from(crlObj.sigB64, "base64");
    const sigRes = verifyMlDsa87Signature(transcript, sigBytes, pin, opts);
    cryptoMode = sigRes.mode;
    if (!sigRes.verified) reasons.push(`CRL_${sigRes.reason || "SIGNATURE_INVALID"}`);
  }
  const revokedIds = new Set(
    reasons.length === 0 && Array.isArray(crlObj.revoked) ? crlObj.revoked.filter((r) => r && typeof r.id === "string").map((r) => r.id) : []
  );
  return { valid: reasons.length === 0, cryptoMode, reasons, revokedIds };
}
function verifySyzygyLicenseOffline(certObj, opts = {}) {
  const reasons = [];
  const warnings = [];
  const nowMs = opts.nowMs ?? Date.now();
  if (!certObj || typeof certObj !== "object") {
    return { valid: false, tier: "FREE", cryptoMode: "REJECTED", reasons: ["MISSING_LICENSE"], warnings };
  }
  const fmt = certObj.format;
  if (fmt !== "syzygy-lic-v1" && fmt !== "syzygy-lic-v2") {
    reasons.push(`UNSUPPORTED_FORMAT:${String(fmt || "")}`);
  }
  const claims = certObj.claims;
  if (!claims || typeof claims !== "object" || !claims.licenseId || !claims.expiresAtIso) {
    return { valid: false, tier: "FREE", cryptoMode: "REJECTED", reasons: [...reasons, "MISSING_CLAIMS"], warnings };
  }
  const expMs = Date.parse(claims.expiresAtIso);
  if (!Number.isFinite(expMs) || expMs <= nowMs) {
    reasons.push(`LICENSE_EXPIRED:${String(claims.expiresAtIso)}`);
  }
  const expectedCanonical = stableCanonicalize(claims);
  if (typeof certObj.canonicalPayload === "string" && !timingSafeStringEqual(certObj.canonicalPayload, expectedCanonical)) {
    reasons.push("CANONICAL_PAYLOAD_CLAIMS_MISMATCH");
  }
  const pin = resolveEffectivePin(opts);
  if (!pin.ok) reasons.push(pin.reason);
  const sigObj = certObj.signature;
  const sigHex = typeof sigObj?.mlDsa87?.signatureHex === "string" ? sigObj.mlDsa87.signatureHex.trim() : "";
  if (!sigObj || typeof sigObj !== "object" || !sigHex) {
    reasons.push("MISSING_ML_DSA_87_SIGNATURE");
  }
  if (pin.ok) {
    for (const embeddedPem of [certObj.verification?.publicKeyPem, sigObj?.mlDsa87?.publicKeyPem]) {
      if (typeof embeddedPem === "string" && embeddedPem.trim()) {
        const embDer = pemToDerBuffer(embeddedPem);
        if (!embDer || !timingSafeBufferEqual(embDer, pin.der)) {
          reasons.push("EMBEDDED_PUBKEY_PIN_MISMATCH");
        }
      }
    }
  }
  const kid = String(sigObj?.kid || certObj.verification?.kid || "").trim();
  const artifactClass = String(sigObj?.artifactClass || LICENSE_ARTIFACT_CLASS);
  const sigTier = String(sigObj?.tier || "LATTICE-ONLY");
  if (!kid) reasons.push("MISSING_SIGNATURE_KID");
  const { sha512Hex, sha3_512Hex, combinedHex, transcript } = buildDualSigV2Transcript(expectedCanonical, {
    kid,
    artifactClass,
    tier: sigTier
  });
  const dualDigest = sigObj?.dualDigest;
  if (!dualDigest || typeof dualDigest !== "object" || !dualDigest.sha512Hex || !dualDigest.sha3_512Hex) {
    reasons.push("MISSING_DUAL_DIGEST");
  } else {
    if (!timingSafeHexEqual(dualDigest.sha512Hex, sha512Hex)) reasons.push("SHA512_PAYLOAD_DIGEST_MISMATCH");
    if (!timingSafeHexEqual(dualDigest.sha3_512Hex, sha3_512Hex)) reasons.push("SHA3_512_PAYLOAD_DIGEST_MISMATCH");
    if (dualDigest.combinedHex && !timingSafeHexEqual(dualDigest.combinedHex, combinedHex)) {
      reasons.push("COMBINED_DIGEST_MISMATCH");
    }
  }
  let cryptoMode = "REJECTED";
  if (pin.ok && sigHex && kid) {
    if (!/^[0-9a-f]+$/i.test(sigHex) || sigHex.length !== ML_DSA_87_SIGNATURE_BYTES * 2) {
      reasons.push("INVALID_ML_DSA_87_SIGNATURE_HEX");
    } else {
      const sigRes = verifyMlDsa87Signature(transcript, Buffer.from(sigHex, "hex"), pin, opts);
      cryptoMode = sigRes.mode;
      if (!sigRes.verified) reasons.push(sigRes.reason || "ML_DSA_87_SIGNATURE_INVALID");
    }
  }
  if (opts.crlObj !== void 0 && opts.crlObj !== null) {
    const crlVerdict = verifySyzygyCrlOffline(opts.crlObj, opts);
    if (!crlVerdict.valid) {
      reasons.push(...crlVerdict.reasons);
    } else if (crlVerdict.revokedIds.has(claims.licenseId)) {
      const entry = opts.crlObj.revoked.find((r) => r && r.id === claims.licenseId);
      reasons.push(`LICENSE_REVOKED:${entry?.code || "REVOKED"}`);
    }
  }
  const ciOrg = String(opts.env?.GITHUB_REPOSITORY_OWNER || opts.env?.CI_PROJECT_NAMESPACE || "").trim().toLowerCase();
  let orgMatched = true;
  if (ciOrg && Array.isArray(claims.allowedOrgDomains) && claims.allowedOrgDomains.length > 0) {
    orgMatched = matchesAllowedOrgBoundary(ciOrg, claims.allowedOrgDomains);
    if (!orgMatched) {
      const strictOrg = opts.enforceOrgMatch === true || claims.seatPolicy?.mode === "STRICT_CI_ENV";
      if (strictOrg) {
        reasons.push(`CI_ORG_DOMAIN_MISMATCH:${ciOrg}`);
      } else {
        warnings.push(`SOFT_SEAT_ORG_NOTICE:CI org '${ciOrg}' outside licensed org boundary`);
      }
    }
  }
  const valid = reasons.length === 0;
  const tier = valid ? claims.tier || "PRO" : "FREE";
  return {
    valid,
    format: fmt,
    cryptoMode,
    tier,
    licenseId: claims.licenseId,
    orgName: claims.customerName || claims.customerEmail || "Licensed Organization",
    expiresAtIso: claims.expiresAtIso,
    features: valid && Array.isArray(claims.features) ? claims.features : [],
    divisionScope: claims.divisionScope || null,
    orgMatched,
    reasons,
    warnings
  };
}
function formatCiAttestationBadge(verdict) {
  if (!verdict || !verdict.valid) return null;
  const until = String(verdict.expiresAtIso || "").slice(0, 10);
  return `SYZYGY ML-DSA-87 Attested [${verdict.tier}] for ${verdict.orgName} \xB7 Valid thru ${until} \xB7 Verify: ${CANON_ORIGIN}/api/pay/verify-license`;
}

// PQC-Migration-Pipeline-Sovereign/packages/syzygy-telco-5g-rpki-verify/src/rules.mjs
var PACKAGE_NAME = "@syzygy-pqc/telco-5g-rpki-verify";
var PACKAGE_VERSION = "1.0.0";
var PACKAGE_AUTHOR = "Syzygy Holdings B.V. (Netherlands \xB7 Standalone EU Entity)";
var REPO_URL = "https://github.com/arrowv14342492abdoul-ship-it/syzygy-telco-5g-rpki-verify";
var TELCO_RULE_FAMILIES = Object.freeze([
  "FIVE_G_SA_PQC",
  "ORAN_WG11_ATTEST",
  "BGP_RPKI_ASPA",
  "DEFENSIVE_LI_ISOLATION"
]);
var TELCO_VERIFY_RULES = Object.freeze([
  // Family 1: 5G SA PQC (3GPP TS 33.501 / TR 33.703 / RFC 9954 SEPP N32) — TELCO-01..06
  Object.freeze({ id: "TELCO-01", family: "FIVE_G_SA_PQC", profile: "5g", severity: "CRITICAL", title: "3GPP TS 33.501 V20.3.0 / TR 33.703 SUCI Honesty & Symmetric 5G-AKA Recognition", basis: "3GPP TS 33.501 V20.3.0 (Sept 2026) & TR 33.703 Rel-20" }),
  Object.freeze({ id: "TELCO-02", family: "FIVE_G_SA_PQC", profile: "5g", severity: "CRITICAL", title: "SEPP N32-c/N32-f Hybrid PQ-TLS 1.3 (RFC 9954 ML-KEM-1024 + X25519)", basis: "IETF RFC 9954 / GSMA PQ.05 Roaming HNDL Boundary" }),
  Object.freeze({ id: "TELCO-03", family: "FIVE_G_SA_PQC", profile: "5g", severity: "HIGH", title: "RFC 9370 Hybrid PQ-IKEv2/IPsec on N2/N3 Backhaul", basis: "IETF RFC 9370 / 3GPP TS 33.501 N2/N3 Security" }),
  Object.freeze({ id: "TELCO-04", family: "FIVE_G_SA_PQC", profile: "5g", severity: "CRITICAL", title: "Hard Blocking of Silent Diameter / SS7 Roaming Downgrade", basis: "GSMA FS.31 / FS.36 & 5G SA SEPP Anti-Downgrade" }),
  Object.freeze({ id: "TELCO-05", family: "FIVE_G_SA_PQC", profile: "5g", severity: "CRITICAL", title: "Dual-Family SHA-512 || SHA3-512 Telecom Bundle Integrity", basis: "NIST FIPS 180-4 & FIPS 202" }),
  Object.freeze({ id: "TELCO-06", family: "FIVE_G_SA_PQC", profile: "5g", severity: "CRITICAL", title: "Real FIPS 203 ML-KEM-1024 SEPP/SUCI Live Encapsulation Verification", basis: "NIST FIPS 203 ML-KEM-1024 (1,568 B / @noble/post-quantum)" }),
  // Family 2: O-RAN WG11 Attestation & ETSI TS 104 104 — TELCO-07..12
  Object.freeze({ id: "TELCO-07", family: "ORAN_WG11_ATTEST", profile: "oran", severity: "CRITICAL", title: "O-RAN Near-RT RIC (E2 xApp) Exact 10 ms \u2013 1,000 ms Control-Loop Timing Bound", basis: "O-RAN WG1/WG3 Architecture & ETSI TS 104 104 V9.1.0" }),
  Object.freeze({ id: "TELCO-08", family: "ORAN_WG11_ATTEST", profile: "oran", severity: "CRITICAL", title: "ETSI TS 104 104 V9.1.0 E2 IPsec/IKEv2 & A1/O1/O2 TLS 1.3 mTLS Enforcement", basis: "ETSI TS 104 104 V9.1.0 (O-RAN WG11 Security)" }),
  Object.freeze({ id: "TELCO-09", family: "ORAN_WG11_ATTEST", profile: "oran", severity: "HIGH", title: "Signed xApp Provenance & WG11 IETF Liaison #2198 PQC Migration Honesty", basis: "O-RAN WG11 IETF Liaison #2198 (17 Jun 2026)" }),
  Object.freeze({ id: "TELCO-10", family: "ORAN_WG11_ATTEST", profile: "oran", severity: "HIGH", title: "Least-Privilege E2SM KPM/RC Subscription Scope (No Wildcard Control)", basis: "O-RAN WG11 Zero-Trust RIC Least-Privilege Policy" }),
  Object.freeze({ id: "TELCO-11", family: "ORAN_WG11_ATTEST", profile: "oran", severity: "HIGH", title: "Zero Default Credentials & Short-Lived (<=90 d) SMO/RIC mTLS Certificates", basis: "ETSI TS 104 104 & NIST SP 800-207" }),
  Object.freeze({ id: "TELCO-12", family: "ORAN_WG11_ATTEST", profile: "oran", severity: "CRITICAL", title: "Real FIPS 204 ML-DSA-87 xApp / HI1 Attestation Signature Verification", basis: "NIST FIPS 204 ML-DSA-87 (4,627 B / @noble/post-quantum)" }),
  // Family 3: IETF SIDROPS BGP RPKI, ASPA & PQC RPKI Sizing — TELCO-13..18
  Object.freeze({ id: "TELCO-13", family: "BGP_RPKI_ASPA", profile: "bgp", severity: "CRITICAL", title: "RPKI ROV Invalid-Drop (RFC 6811/9582) & BGP Roles OTC (RFC 9234)", basis: "IETF RFC 6480, RFC 6811, RFC 9582 & RFC 9234" }),
  Object.freeze({ id: "TELCO-14", family: "BGP_RPKI_ASPA", profile: "bgp", severity: "CRITICAL", title: "IESG-Cleared ASPA I-D Status Honesty (draft-34) & \xA77.4 Prepend Caveat", basis: "draft-ietf-sidrops-aspa-profile-34 / aspa-verification-34 / 8210bis-32" }),
  Object.freeze({ id: "TELCO-15", family: "BGP_RPKI_ASPA", profile: "bgp", severity: "HIGH", title: "PQC RPKI RP Validator 4.74x Sizing (1.017 -> 4.825 GiB) & Router RTR Offload", basis: "draft-ietf-sidrops-pqc-rpki-00 (Adopted 16 Dec 2026, Informational)" }),
  Object.freeze({ id: "TELCO-16", family: "BGP_RPKI_ASPA", profile: "bgp", severity: "HIGH", title: "MANRS Routing Hygiene (Prefix Filtering, uRPF Anti-Spoofing & Coordination)", basis: "MANRS Network Operator Actions" }),
  Object.freeze({ id: "TELCO-17", family: "BGP_RPKI_ASPA", profile: "bgp", severity: "MEDIUM", title: "FCC BGP NPRM (WC 24-146) Honesty Lock (UNADOPTED_NPRM_ADVISORY_ONLY)", basis: "FCC WC Docket 24-146 (Unadopted NPRM \u2014 Advisory Readiness Only)" }),
  Object.freeze({ id: "TELCO-18", family: "BGP_RPKI_ASPA", profile: "bgp", severity: "CRITICAL", title: "Live ROV Origin & Valley-Free ASPA Route-Leak Detection Solver", basis: "RFC 6811 + draft-ietf-sidrops-aspa-verification-34 Valley-Free Check" }),
  // Family 4: Strictly Defensive Post-Salt-Typhoon LI Enclave Isolation — TELCO-19..24
  Object.freeze({ id: "TELCO-19", family: "DEFENSIVE_LI_ISOLATION", profile: "li", severity: "CRITICAL", title: "Defensive-Only LI Boundary & FCC 25-81 Rescission Legal Honesty", basis: "CALEA 47 U.S.C. \xA7\xA71002/1004, FCC 25-81 (Nov 2025 Rescission of 25-9), FCC 26-74 & NIS2 Art. 21(2)" }),
  Object.freeze({ id: "TELCO-20", family: "DEFENSIVE_LI_ISOLATION", profile: "li", severity: "CRITICAL", title: "3GPP TS 33.126/127/128 V18.17.0 & ETSI TS 102 232 ADMF/LIPF/MDF2/MDF3 Isolation", basis: "3GPP TS 33.126/127/128 V18.17.0 & ETSI TS 102 232-1 / 103 120" }),
  Object.freeze({ id: "TELCO-21", family: "DEFENSIVE_LI_ISOLATION", profile: "li", severity: "CRITICAL", title: "CISA AA25-239A Post-Salt-Typhoon Edge CVE Zero-Backlog & Golden-Config Drift Guard", basis: "CISA Joint Advisory AA25-239A (CVE-2023-20198, CVE-2018-0171, Rogue GRE/ACL)" }),
  Object.freeze({ id: "TELCO-22", family: "DEFENSIVE_LI_ISOLATION", profile: "li", severity: "CRITICAL", title: "Title III (18 U.S.C. \xA7 2518(5)) Hard <=30-Day Warrant Auto-Expiry Kill-Switch", basis: "18 U.S.C. \xA7 2518(5) 30-Day Statutory Interception Ceiling" }),
  Object.freeze({ id: "TELCO-23", family: "DEFENSIVE_LI_ISOLATION", profile: "li", severity: "CRITICAL", title: "Dual-Control Judicial HI1 Approval (>=2 Custodians + Warrant Digest Lock)", basis: "CALEA 47 CFR \xA7 1.20003 & Zero-Single-Admin Compromise Control" }),
  Object.freeze({ id: "TELCO-24", family: "DEFENSIVE_LI_ISOLATION", profile: "li", severity: "CRITICAL", title: "Real FIPS 205 SLH-DSA-SHAKE-256s Immutable LI/RPKI Audit Log Seal", basis: "NIST FIPS 205 SLH-DSA-SHAKE-256s (29,792 B / @noble/post-quantum)" })
]);
function listRulesByProfile(profile = "all") {
  const norm = String(profile || "all").toLowerCase();
  if (norm === "all") return TELCO_VERIFY_RULES;
  return TELCO_VERIFY_RULES.filter((r) => r.profile === norm);
}

// PQC-Migration-Pipeline-Sovereign/packages/syzygy-telco-5g-rpki-verify/src/pqc.mjs
import crypto2 from "node:crypto";

// PQC-Migration-Pipeline-Sovereign/node_modules/@noble/hashes/utils.js
function isBytes(a) {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
}
var atitle = (title) => title ? `"${title}" ` : "";
var hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
function anumber(n, title = "") {
  if (typeof n !== "number")
    throw new TypeError(atitle(title) + "expected number, got " + typeof n);
  if (!Number.isSafeInteger(n) || n < 0)
    throw new RangeError(atitle(title) + "expected integer >= 0, got " + n);
  return n;
}
function _checkOutputLength(length, title = "outputLen") {
  anumber(length, title);
  if (length >= 2 ** 29)
    throw new RangeError(atitle(title) + "expected fewer than 2^29 bytes");
  return length;
}
function abool(value, title = "") {
  if (typeof value !== "boolean")
    throw new TypeError(atitle(title) + "expected boolean, got type=" + typeof value);
  return value;
}
function abytes(value, length, title = "") {
  if (isBytes(value) && (length === void 0 || value.length === length))
    return value;
  if (length !== void 0)
    anumber(length, "length");
  const bytes = isBytes(value);
  const ofLen = length !== void 0 ? ` of length ${length}` : "";
  const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
  const message = atitle(title) + "expected Uint8Array" + ofLen + ", got " + got;
  if (!bytes)
    throw new TypeError(message);
  throw new RangeError(message);
}
function ahash(h) {
  if (typeof h !== "function" || typeof h.create !== "function")
    throw new TypeError("expected hash wrapped by utils.createHasher");
  if (Object.prototype.hasOwnProperty.call(h, "tupleMode") && h.tupleMode)
    throw new TypeError("expected a byte-stream hash");
  anumber(h.outputLen);
  anumber(h.blockLen);
  if (h.outputLen < 1 || h.blockLen < 1)
    throw new Error("hash blockLen / outputLen must be >= 1");
}
var aobject = (value, label) => {
  if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
    throw new TypeError(atitle(label === "object" ? "" : label) + "expected object, got type=" + typeof value);
};
var aopts = (value, label) => {
  aobject(value, label);
  if (ArrayBuffer.isView(value))
    throw new TypeError(`"${label}" expected object, got ArrayBuffer view`);
  if (hasOwn(value, "__proto__"))
    throw new TypeError(`"${label}.__proto__" is not allowed`);
};
function aexists(instance, checkFinished = true) {
  if (checkFinished !== true && checkFinished !== false)
    throw new TypeError('"checkFinished" expected boolean, got type=' + typeof checkFinished);
  if (instance.destroyed)
    throw new Error("hash was destroyed");
  if (checkFinished && instance.finished)
    throw new Error("digest() was already called");
}
function aoutput(out, instance) {
  abytes(out, void 0, "output");
  const min = instance.outputLen;
  if (!(out.length >= min)) {
    throw new RangeError('"output" expected length >= ' + min);
  }
}
function _i32(arr) {
  return new Int32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
}
function clean(...arrays) {
  for (let i = 0; i < arrays.length; i++) {
    arrays[i].fill(0);
  }
}
var isLE = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
function byteSwap(word) {
  return word << 24 & 4278190080 | word << 8 & 16711680 | word >>> 8 & 65280 | word >>> 24 & 255;
}
function byteSwap32(arr) {
  for (let i = 0; i < arr.length; i++) {
    arr[i] = byteSwap(arr[i]);
  }
  return arr;
}
var swap32IfBE = isLE ? (u) => u : byteSwap32;
var hasHexBuiltin = /* @__PURE__ */ (() => (
  // @ts-ignore
  typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function"
))();
var hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
function bytesToHex(bytes) {
  abytes(bytes);
  if (hasHexBuiltin)
    return bytes.toHex();
  const batch = [];
  let hex = "";
  for (const byte of bytes) {
    batch.push(hexes[byte]);
    if (batch.length === 4096) {
      hex += batch.join("");
      batch.length = 0;
    }
  }
  return hex + batch.join("");
}
function concatBytes(...arrays) {
  let sum = 0;
  for (let i = 0; i < arrays.length; i++) {
    const a = arrays[i];
    abytes(a);
    sum += a.length;
  }
  const res = new Uint8Array(sum);
  for (let i = 0, pad = 0; i < arrays.length; i++) {
    const a = arrays[i];
    res.set(a, pad);
    pad += a.length;
  }
  return res;
}
function checkOpts(defaults, opts, title = "opts", keys = []) {
  aopts(defaults, "defaults");
  if (opts !== void 0)
    aopts(opts, title);
  const merged = Object.assign(/* @__PURE__ */ Object.create(null), defaults, opts);
  if (opts === void 0)
    return merged;
  const proto = Object.getPrototypeOf(opts);
  if ((proto === Object.prototype || proto === null) && Object.getOwnPropertyNames(opts).length === Object.keys(opts).length)
    return merged;
  for (const k of keys.concat(Object.keys(defaults))) {
    if (hasOwn(opts, k)) {
      if (!Object.prototype.propertyIsEnumerable.call(opts, k))
        merged[k] = opts[k];
    } else if (k in opts) {
      for (let p = proto; p !== null; p = Object.getPrototypeOf(p)) {
        if (!hasOwn(p, k))
          continue;
        if (p === Object.prototype)
          break;
        throw new TypeError(`"${k}" option must be an own property`);
      }
    }
  }
  return merged;
}
function _hashOnce(hash, message) {
  try {
    _checkOutputLength(hash.outputLen);
    return hash.update(message).digest();
  } catch (error) {
    hash.destroy();
    throw error;
  }
}
function _digestOutput(hash) {
  let out;
  try {
    out = new Uint8Array(_checkOutputLength(hash.outputLen));
    hash.digestInto(out);
    return out;
  } catch (error) {
    if (out)
      clean(out);
    hash.destroy();
    throw error;
  }
}
function _wrapShortHash(stateful, maxLen, direct, onlyDefaultOpts = false) {
  const U8_PROTOTYPE = Uint8Array.prototype;
  const GET_PROTOTYPE = Object.getPrototypeOf;
  const IS_VIEW = ArrayBuffer.isView;
  const HAS_OWN = Object.prototype.hasOwnProperty;
  const GET_TAG = Object.getOwnPropertyDescriptor(GET_PROTOTYPE(U8_PROTOTYPE), Symbol.toStringTag).get;
  const oneShot = (msg, opts) => (
    // These intrinsic checks cannot invoke input-controlled code: Proxies fail isView before
    // getPrototypeOf, while subclasses, Buffer, cross-realm views, and forged metadata stay on the
    // stateful path. Passing all checks guarantees a plain Uint8Array, so abytes(msg) is skipped.
    onlyDefaultOpts && opts !== void 0 || !IS_VIEW(msg) || GET_PROTOTYPE(msg) !== U8_PROTOTYPE || GET_TAG.call(msg) !== "Uint8Array" || HAS_OWN.call(msg, "length") || HAS_OWN.call(msg, "buffer") || HAS_OWN.call(msg, "byteOffset") || HAS_OWN.call(msg, "byteLength") || msg.length > maxLen ? stateful(msg, opts) : direct(msg, msg.length)
  );
  return Object.freeze(Object.assign(oneShot, stateful));
}
function _initHasher(hashC, hashCons, info) {
  const tmp = hashCons(void 0);
  hashC.outputLen = tmp.outputLen;
  hashC.blockLen = tmp.blockLen;
  hashC.canXOF = tmp.canXOF;
  hashC.create = (opts) => hashCons(opts);
  if (info)
    Object.assign(hashC, info);
  return Object.freeze(hashC);
}
function _createHasher(hashCons, info) {
  const hashC = (msg, opts) => {
    const h = hashCons(opts);
    try {
      return h.update(msg).digest();
    } catch (error) {
      h.destroy();
      throw error;
    }
  };
  return _initHasher(hashC, hashCons, info);
}
function _createXOFHasher(hashCons, info) {
  const hashC = (msg, opts) => _hashOnce(hashCons(opts), msg);
  return _initHasher(hashC, hashCons, info);
}
function randomBytes(bytesLength = 32) {
  anumber(bytesLength, "bytesLength");
  const cr = typeof globalThis === "object" ? globalThis.crypto : null;
  if (typeof cr?.getRandomValues !== "function")
    throw new Error("crypto.getRandomValues must be defined");
  if (bytesLength > 65536)
    throw new RangeError(`"bytesLength" expected <= 65536, got ${bytesLength}`);
  return cr.getRandomValues(new Uint8Array(bytesLength));
}
var oidNist = (suffix) => ({
  // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
  // Larger suffix values would need base-128 OID encoding and a different length byte.
  oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, suffix])
});

// PQC-Migration-Pipeline-Sovereign/node_modules/@noble/hashes/sha3.js
var SHA3_IOTA = /* @__PURE__ */ (() => {
  const t = new Int32Array(48);
  for (let round = 0, R = 1; round < 24; round++) {
    for (let j = 0; j < 7; j++) {
      R = (R << 1 ^ (R >> 7) * 113) & 255;
      if (R & 2) {
        if (j === 0)
          t[round] ^= 1;
        else
          t[round + 24] ^= 1 << (1 << j - 1) - 1;
      }
    }
  }
  return t;
})();
var SHA3_SCRATCH = /* @__PURE__ */ new Int32Array(50);
var rotl = (x, s) => x << s | x >>> 32 - s;
function keccakP1600BI(s, rounds) {
  const t = SHA3_SCRATCH;
  let v;
  let c0, c1, c2, c3, c4;
  let c5, c6, c7, c8, c9;
  let d0, d1, d2, d3, d4;
  let d5, d6, d7, d8, d9;
  let e0, e1, e2, e3, e4;
  c0 = s[0] ^ s[10] ^ s[20] ^ s[30] ^ s[40];
  c1 = s[1] ^ s[11] ^ s[21] ^ s[31] ^ s[41];
  c2 = s[2] ^ s[12] ^ s[22] ^ s[32] ^ s[42];
  c3 = s[3] ^ s[13] ^ s[23] ^ s[33] ^ s[43];
  c4 = s[4] ^ s[14] ^ s[24] ^ s[34] ^ s[44];
  c5 = s[5] ^ s[15] ^ s[25] ^ s[35] ^ s[45];
  c6 = s[6] ^ s[16] ^ s[26] ^ s[36] ^ s[46];
  c7 = s[7] ^ s[17] ^ s[27] ^ s[37] ^ s[47];
  c8 = s[8] ^ s[18] ^ s[28] ^ s[38] ^ s[48];
  c9 = s[9] ^ s[19] ^ s[29] ^ s[39] ^ s[49];
  const start = 24 - rounds;
  for (let round = start & ~1; round < 24; round++) {
    if (round < start)
      t.set(s);
    else {
      const a = s, b = t;
      d0 = rotl(c3, 1) ^ c8;
      d1 = c2 ^ c9;
      d2 = rotl(c5, 1) ^ c0;
      d3 = c4 ^ c1;
      d4 = rotl(c7, 1) ^ c2;
      d5 = c6 ^ c3;
      d6 = rotl(c9, 1) ^ c4;
      d7 = c8 ^ c5;
      d8 = rotl(c1, 1) ^ c6;
      d9 = c0 ^ c7;
      e0 = a[0] ^ d0;
      e1 = rotl(a[12] ^ d2, 22);
      e2 = rotl(a[25] ^ d5, 22);
      e3 = rotl(a[37] ^ d7, 11);
      e4 = rotl(a[48] ^ d8, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
      b[0] = v;
      c0 = v;
      v = e1 ^ ~e2 & e3;
      b[2] = v;
      c2 = v;
      v = ~e2 ^ (e3 | e4);
      b[4] = v;
      c4 = v;
      v = e3 ^ e4 & e0;
      b[6] = v;
      c6 = v;
      v = e4 ^ (e0 | e1);
      b[8] = v;
      c8 = v;
      e0 = rotl(a[6] ^ d6, 14);
      e1 = rotl(a[18] ^ d8, 10);
      e2 = rotl(a[21] ^ d1, 2);
      e3 = rotl(a[33] ^ d3, 23);
      e4 = rotl(a[45] ^ d5, 31);
      v = e0 ^ e1 & e2;
      b[10] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[12] = v;
      c2 ^= v;
      v = e2 ^ (~e3 | e4);
      b[14] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[16] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[18] = v;
      c8 ^= v;
      e0 = rotl(a[3] ^ d3, 1);
      e1 = rotl(a[14] ^ d4, 3);
      e2 = rotl(a[27] ^ d7, 13);
      e3 = rotl(a[38] ^ d8, 4);
      e4 = rotl(a[40] ^ d0, 9);
      v = e0 ^ e1 & e2;
      b[20] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[22] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[24] = v;
      c4 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[26] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[28] = v;
      c8 ^= v;
      e0 = rotl(a[9] ^ d9, 14);
      e1 = rotl(a[10] ^ d0, 18);
      e2 = rotl(a[22] ^ d2, 5);
      e3 = rotl(a[35] ^ d5, 8);
      e4 = rotl(a[46] ^ d6, 28);
      v = e0 ^ (e1 | e2);
      b[30] = v;
      c0 ^= v;
      v = e1 ^ e2 & ~e3;
      b[32] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[34] = v;
      c4 ^= v;
      v = e3 ^ (e4 | e0);
      b[36] = v;
      c6 ^= v;
      v = e4 ^ e0 & e1;
      b[38] = v;
      c8 ^= v;
      e0 = rotl(a[4] ^ d4, 31);
      e1 = rotl(a[17] ^ d7, 28);
      e2 = rotl(a[29] ^ d9, 20);
      e3 = rotl(a[31] ^ d1, 21);
      e4 = rotl(a[42] ^ d2, 1);
      v = e0 ^ e1 & e2;
      b[40] = v;
      c0 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[42] = v;
      c2 ^= v;
      v = e2 ^ (e3 | e4);
      b[44] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[46] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[48] = v;
      c8 ^= v;
      e0 = a[1] ^ d1;
      e1 = rotl(a[13] ^ d3, 22);
      e2 = rotl(a[24] ^ d4, 21);
      e3 = rotl(a[36] ^ d6, 10);
      e4 = rotl(a[49] ^ d9, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
      b[1] = v;
      c1 = v;
      v = e1 ^ ~e2 & e3;
      b[3] = v;
      c3 = v;
      v = ~e2 ^ (e3 | e4);
      b[5] = v;
      c5 = v;
      v = e3 ^ e4 & e0;
      b[7] = v;
      c7 = v;
      v = e4 ^ (e0 | e1);
      b[9] = v;
      c9 = v;
      e0 = rotl(a[7] ^ d7, 14);
      e1 = rotl(a[19] ^ d9, 10);
      e2 = rotl(a[20] ^ d0, 1);
      e3 = rotl(a[32] ^ d2, 22);
      e4 = rotl(a[44] ^ d4, 30);
      v = e0 ^ e1 & e2;
      b[11] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[13] = v;
      c3 ^= v;
      v = e2 ^ (~e3 | e4);
      b[15] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[17] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[19] = v;
      c9 ^= v;
      e0 = a[2] ^ d2;
      e1 = rotl(a[15] ^ d5, 3);
      e2 = rotl(a[26] ^ d6, 12);
      e3 = rotl(a[39] ^ d9, 4);
      e4 = rotl(a[41] ^ d1, 9);
      v = e0 ^ e1 & e2;
      b[21] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[23] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[25] = v;
      c5 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[27] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[29] = v;
      c9 ^= v;
      e0 = rotl(a[8] ^ d8, 13);
      e1 = rotl(a[11] ^ d1, 18);
      e2 = rotl(a[23] ^ d3, 5);
      e3 = rotl(a[34] ^ d4, 7);
      e4 = rotl(a[47] ^ d7, 28);
      v = e0 ^ (e1 | e2);
      b[31] = v;
      c1 ^= v;
      v = e1 ^ e2 & ~e3;
      b[33] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[35] = v;
      c5 ^= v;
      v = e3 ^ (e4 | e0);
      b[37] = v;
      c7 ^= v;
      v = e4 ^ e0 & e1;
      b[39] = v;
      c9 ^= v;
      e0 = rotl(a[5] ^ d5, 31);
      e1 = rotl(a[16] ^ d6, 27);
      e2 = rotl(a[28] ^ d8, 19);
      e3 = rotl(a[30] ^ d0, 20);
      e4 = rotl(a[43] ^ d3, 1);
      v = e0 ^ e1 & e2;
      b[41] = v;
      c1 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[43] = v;
      c3 ^= v;
      v = e2 ^ (e3 | e4);
      b[45] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[47] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[49] = v;
      c9 ^= v;
    }
    round++;
    {
      const a = t, b = s;
      d0 = rotl(c3, 1) ^ c8;
      d1 = c2 ^ c9;
      d2 = rotl(c5, 1) ^ c0;
      d3 = c4 ^ c1;
      d4 = rotl(c7, 1) ^ c2;
      d5 = c6 ^ c3;
      d6 = rotl(c9, 1) ^ c4;
      d7 = c8 ^ c5;
      d8 = rotl(c1, 1) ^ c6;
      d9 = c0 ^ c7;
      e0 = a[0] ^ d0;
      e1 = rotl(a[12] ^ d2, 22);
      e2 = rotl(a[25] ^ d5, 22);
      e3 = rotl(a[37] ^ d7, 11);
      e4 = rotl(a[48] ^ d8, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
      b[0] = v;
      c0 = v;
      v = e1 ^ ~e2 & e3;
      b[2] = v;
      c2 = v;
      v = ~e2 ^ (e3 | e4);
      b[4] = v;
      c4 = v;
      v = e3 ^ e4 & e0;
      b[6] = v;
      c6 = v;
      v = e4 ^ (e0 | e1);
      b[8] = v;
      c8 = v;
      e0 = rotl(a[6] ^ d6, 14);
      e1 = rotl(a[18] ^ d8, 10);
      e2 = rotl(a[21] ^ d1, 2);
      e3 = rotl(a[33] ^ d3, 23);
      e4 = rotl(a[45] ^ d5, 31);
      v = e0 ^ e1 & e2;
      b[10] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[12] = v;
      c2 ^= v;
      v = e2 ^ (~e3 | e4);
      b[14] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[16] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[18] = v;
      c8 ^= v;
      e0 = rotl(a[3] ^ d3, 1);
      e1 = rotl(a[14] ^ d4, 3);
      e2 = rotl(a[27] ^ d7, 13);
      e3 = rotl(a[38] ^ d8, 4);
      e4 = rotl(a[40] ^ d0, 9);
      v = e0 ^ e1 & e2;
      b[20] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[22] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[24] = v;
      c4 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[26] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[28] = v;
      c8 ^= v;
      e0 = rotl(a[9] ^ d9, 14);
      e1 = rotl(a[10] ^ d0, 18);
      e2 = rotl(a[22] ^ d2, 5);
      e3 = rotl(a[35] ^ d5, 8);
      e4 = rotl(a[46] ^ d6, 28);
      v = e0 ^ (e1 | e2);
      b[30] = v;
      c0 ^= v;
      v = e1 ^ e2 & ~e3;
      b[32] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[34] = v;
      c4 ^= v;
      v = e3 ^ (e4 | e0);
      b[36] = v;
      c6 ^= v;
      v = e4 ^ e0 & e1;
      b[38] = v;
      c8 ^= v;
      e0 = rotl(a[4] ^ d4, 31);
      e1 = rotl(a[17] ^ d7, 28);
      e2 = rotl(a[29] ^ d9, 20);
      e3 = rotl(a[31] ^ d1, 21);
      e4 = rotl(a[42] ^ d2, 1);
      v = e0 ^ e1 & e2;
      b[40] = v;
      c0 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[42] = v;
      c2 ^= v;
      v = e2 ^ (e3 | e4);
      b[44] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[46] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[48] = v;
      c8 ^= v;
      e0 = a[1] ^ d1;
      e1 = rotl(a[13] ^ d3, 22);
      e2 = rotl(a[24] ^ d4, 21);
      e3 = rotl(a[36] ^ d6, 10);
      e4 = rotl(a[49] ^ d9, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
      b[1] = v;
      c1 = v;
      v = e1 ^ ~e2 & e3;
      b[3] = v;
      c3 = v;
      v = ~e2 ^ (e3 | e4);
      b[5] = v;
      c5 = v;
      v = e3 ^ e4 & e0;
      b[7] = v;
      c7 = v;
      v = e4 ^ (e0 | e1);
      b[9] = v;
      c9 = v;
      e0 = rotl(a[7] ^ d7, 14);
      e1 = rotl(a[19] ^ d9, 10);
      e2 = rotl(a[20] ^ d0, 1);
      e3 = rotl(a[32] ^ d2, 22);
      e4 = rotl(a[44] ^ d4, 30);
      v = e0 ^ e1 & e2;
      b[11] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[13] = v;
      c3 ^= v;
      v = e2 ^ (~e3 | e4);
      b[15] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[17] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[19] = v;
      c9 ^= v;
      e0 = a[2] ^ d2;
      e1 = rotl(a[15] ^ d5, 3);
      e2 = rotl(a[26] ^ d6, 12);
      e3 = rotl(a[39] ^ d9, 4);
      e4 = rotl(a[41] ^ d1, 9);
      v = e0 ^ e1 & e2;
      b[21] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[23] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[25] = v;
      c5 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[27] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[29] = v;
      c9 ^= v;
      e0 = rotl(a[8] ^ d8, 13);
      e1 = rotl(a[11] ^ d1, 18);
      e2 = rotl(a[23] ^ d3, 5);
      e3 = rotl(a[34] ^ d4, 7);
      e4 = rotl(a[47] ^ d7, 28);
      v = e0 ^ (e1 | e2);
      b[31] = v;
      c1 ^= v;
      v = e1 ^ e2 & ~e3;
      b[33] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[35] = v;
      c5 ^= v;
      v = e3 ^ (e4 | e0);
      b[37] = v;
      c7 ^= v;
      v = e4 ^ e0 & e1;
      b[39] = v;
      c9 ^= v;
      e0 = rotl(a[5] ^ d5, 31);
      e1 = rotl(a[16] ^ d6, 27);
      e2 = rotl(a[28] ^ d8, 19);
      e3 = rotl(a[30] ^ d0, 20);
      e4 = rotl(a[43] ^ d3, 1);
      v = e0 ^ e1 & e2;
      b[41] = v;
      c1 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[43] = v;
      c3 ^= v;
      v = e2 ^ (e3 | e4);
      b[45] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[47] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[49] = v;
      c9 ^= v;
    }
  }
}
function unshuffle32(x) {
  let t = (x ^ x >>> 1) & 572662306;
  x ^= t ^ t << 1;
  t = (x ^ x >>> 2) & 202116108;
  x ^= t ^ t << 2;
  t = (x ^ x >>> 4) & 15728880;
  x ^= t ^ t << 4;
  t = (x ^ x >>> 8) & 65280;
  return x ^ t ^ t << 8;
}
function shuffle32(x) {
  let t = (x ^ x >>> 8) & 65280;
  x ^= t ^ t << 8;
  t = (x ^ x >>> 4) & 15728880;
  x ^= t ^ t << 4;
  t = (x ^ x >>> 2) & 202116108;
  x ^= t ^ t << 2;
  t = (x ^ x >>> 1) & 572662306;
  return x ^ t ^ t << 1;
}
function toBI(s, words) {
  for (let i = 0; i < words; i += 2) {
    const lo = unshuffle32(s[i]);
    const hi = unshuffle32(s[i + 1]);
    s[i] = lo & 65535 | hi << 16;
    s[i + 1] = lo >>> 16 | hi & 4294901760;
  }
}
function fromBI(s, words) {
  for (let i = 0; i < words; i += 2) {
    const ev = s[i];
    const od = s[i + 1];
    s[i] = shuffle32(ev & 65535 | od << 16);
    s[i + 1] = shuffle32(ev >>> 16 | od & 4294901760);
  }
}
function flipLC(s) {
  s[2] = ~s[2];
  s[3] = ~s[3];
  s[14] = ~s[14];
  s[15] = ~s[15];
  s[16] = ~s[16];
  s[17] = ~s[17];
  s[28] = ~s[28];
  s[29] = ~s[29];
  s[34] = ~s[34];
  s[35] = ~s[35];
  s[44] = ~s[44];
  s[45] = ~s[45];
}
function wipeScratch() {
  for (let i = 0; i < 50; i++)
    SHA3_SCRATCH[i] = 0;
}
function keccakP1600(s, rounds) {
  toBI(s, 50);
  flipLC(s);
  keccakP1600BI(s, rounds);
  flipLC(s);
  fromBI(s, 50);
  wipeScratch();
}
function absorbBlocksBI(s, data, offset, blocks, rateWords, rounds) {
  toBI(s, 50);
  flipLC(s);
  for (let b = 0; b < blocks; b++, offset += rateWords) {
    for (let i = 0; i < rateWords; i += 2) {
      const lo = unshuffle32(data[offset + i]);
      const hi = unshuffle32(data[offset + i + 1]);
      s[i] ^= lo & 65535 | hi << 16;
      s[i + 1] ^= lo >>> 16 | hi & 4294901760;
    }
    keccakP1600BI(s, rounds);
  }
  flipLC(s);
  fromBI(s, 50);
  wipeScratch();
}
var setBytes = Uint8Array.prototype.set;
var checkRounds = (rounds) => {
  anumber(rounds, "rounds");
  if (rounds < 1 || rounds > 24)
    throw new Error('"rounds" expected integer 1..24');
};
function keccakP(s, rounds = 24) {
  if (!(s instanceof Uint32Array))
    throw new TypeError('"s" expected Uint32Array(50), got type=' + typeof s);
  if (s.length !== 50)
    throw new RangeError('"s" expected Uint32Array(50), got length=' + s.length);
  checkRounds(rounds);
  keccakP1600(_i32(s), rounds);
}
var Keccak = class _Keccak {
  state;
  pos = 0;
  posOut = 0;
  finished = false;
  state32;
  // Int32Array view of `stateI32Src` (normally `state32`) that the permutation runs on.
  stateI32;
  stateI32Src;
  destroyed = false;
  blockLen;
  suffix;
  outputLen;
  canXOF;
  enableXOF = false;
  rounds;
  // NOTE: we accept arguments in bytes instead of bits here.
  constructor(blockLen, suffix, outputLen, enableXOF = false, rounds = 24) {
    anumber(blockLen, "blockLen");
    anumber(suffix, "suffix");
    anumber(rounds, "rounds");
    abool(enableXOF, "enableXOF");
    this.blockLen = blockLen;
    this.suffix = suffix;
    this.outputLen = outputLen;
    this.enableXOF = enableXOF;
    this.canXOF = enableXOF;
    this.rounds = rounds;
    anumber(outputLen, "outputLen");
    if (!(0 < blockLen && blockLen < 200))
      throw new Error('"blockLen" must be 1..199');
    const buffer = new ArrayBuffer(200);
    this.state = new Uint8Array(buffer);
    this.state32 = this.stateI32Src = new Uint32Array(buffer);
    this.stateI32 = new Int32Array(buffer);
  }
  clone() {
    return this._cloneInto();
  }
  keccak() {
    const { state32, rounds } = this;
    if (this.stateI32Src !== state32) {
      this.stateI32 = _i32(state32);
      this.stateI32Src = state32;
    }
    checkRounds(rounds);
    swap32IfBE(state32);
    keccakP1600(this.stateI32, rounds);
    swap32IfBE(state32);
    this.posOut = 0;
    this.pos = 0;
  }
  update(data) {
    aexists(this);
    abytes(data);
    const { blockLen, state, state32 } = this;
    const len = data.length;
    const canUseI32 = blockLen % 4 === 0 && data.byteOffset % 4 === 0;
    const blockLen32 = blockLen >>> 2;
    const dataI32 = canUseI32 && len >= blockLen ? _i32(data) : void 0;
    const canBatchBI = isLE && blockLen % 8 === 0 && this.keccak === _Keccak.prototype.keccak;
    for (let pos = 0; pos < len; ) {
      if (dataI32 !== void 0 && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
        if (this.stateI32Src !== state32) {
          this.stateI32 = _i32(state32);
          this.stateI32Src = state32;
        }
        const stateI32 = this.stateI32;
        const blocks = Math.floor((len - pos) / blockLen);
        if (canBatchBI && blocks >= 2) {
          checkRounds(this.rounds);
          absorbBlocksBI(stateI32, dataI32, pos / 4, blocks, blockLen32, this.rounds);
          pos += blocks * blockLen;
          this.posOut = 0;
          continue;
        }
        for (let i = 0, o = pos / 4; i < blockLen32; i++)
          stateI32[i] ^= dataI32[o + i];
        pos += blockLen;
        this.pos = blockLen;
        this.keccak();
        continue;
      }
      const take = Math.min(blockLen - this.pos, len - pos);
      for (let i = 0; i < take; i++)
        state[this.pos++] ^= data[pos++];
      if (this.pos === blockLen)
        this.keccak();
    }
    return this;
  }
  finish() {
    if (this.finished)
      return;
    this.finished = true;
    const { state, suffix, pos, blockLen } = this;
    state[pos] ^= suffix;
    if ((suffix & 128) !== 0 && pos === blockLen - 1)
      this.keccak();
    state[blockLen - 1] ^= 128;
    this.keccak();
  }
  writeInto(out, length) {
    aexists(this, false);
    abytes(out);
    this.finish();
    const bufferOut = this.state;
    const { blockLen } = this;
    for (let pos = 0, len = length ?? out.length; pos < len; ) {
      if (this.posOut >= blockLen)
        this.keccak();
      const take = Math.min(blockLen - this.posOut, len - pos);
      setBytes.call(out, bufferOut.subarray(this.posOut, this.posOut + take), pos);
      this.posOut += take;
      pos += take;
    }
    return out;
  }
  xofInto(out) {
    if (!this.enableXOF)
      throw new Error("XOF is not enabled");
    return this.writeInto(out);
  }
  xof(bytes) {
    return this.xofInto(new Uint8Array(_checkOutputLength(bytes, "bytes")));
  }
  digestInto(out) {
    aoutput(out, this);
    if (this.finished)
      throw new Error("digest() was already called");
    this.writeInto(out, this.outputLen);
    this.destroy();
  }
  digest() {
    aexists(this);
    return _digestOutput(this);
  }
  destroy() {
    this.destroyed = true;
    this.state.fill(0);
  }
  _cloneInto(to) {
    const { blockLen, suffix, outputLen, rounds, enableXOF } = this;
    to ||= new _Keccak(blockLen, suffix, outputLen, enableXOF, rounds);
    to.blockLen = blockLen;
    to.state32.set(this.state32);
    to.pos = this.pos;
    to.posOut = this.posOut;
    to.finished = this.finished;
    to.rounds = rounds;
    to.suffix = suffix;
    to.outputLen = outputLen;
    to.enableXOF = enableXOF;
    to.canXOF = this.canXOF;
    to.destroyed = this.destroyed;
    return to;
  }
};
function keccakOneShotCore(input, len, suffix, blockLen, outputLen, state, state32, stateI32) {
  for (let i = 0; i < len; i++)
    state[i] = input[i];
  state[len] ^= suffix;
  const inWords = (len >>> 3) + 1 << 1;
  const lastInTail = len >= blockLen - 8;
  if (lastInTail)
    state[blockLen - 1] ^= 128;
  swap32IfBE(state32);
  toBI(stateI32, inWords);
  if (!lastInTail)
    stateI32[(blockLen >>> 2) - 1] = -2147483648;
  flipLC(stateI32);
  keccakP1600BI(stateI32, 24);
  flipLC(stateI32);
  fromBI(stateI32, outputLen + 7 >>> 3 << 1);
  swap32IfBE(state32);
  wipeScratch();
  const out = new Uint8Array(outputLen);
  for (let i = 0; i < outputLen; i++)
    out[i] = state[i];
  return out;
}
var KeccakFixed = class _KeccakFixed {
  state;
  pos = 0;
  posOut = 0;
  finished = false;
  state32;
  stateI32;
  destroyed = false;
  blockLen;
  suffix;
  outputLen;
  canXOF = false;
  constructor(blockLen, suffix, outputLen) {
    this.blockLen = blockLen;
    this.suffix = suffix;
    this.outputLen = outputLen;
    const buffer = new ArrayBuffer(200);
    this.state = new Uint8Array(buffer);
    this.state32 = new Uint32Array(buffer);
    this.stateI32 = new Int32Array(buffer);
  }
  clone() {
    return this._cloneInto();
  }
  keccak() {
    const { state32 } = this;
    swap32IfBE(state32);
    keccakP1600(this.stateI32, 24);
    swap32IfBE(state32);
    this.posOut = 0;
    this.pos = 0;
  }
  update(data) {
    aexists(this);
    abytes(data);
    const { blockLen, state, stateI32 } = this;
    const len = data.length;
    const blockLen32 = blockLen >>> 2;
    const dataI32 = data.byteOffset % 4 === 0 && len >= blockLen ? _i32(data) : void 0;
    for (let pos = 0; pos < len; ) {
      if (dataI32 !== void 0 && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
        const blocks = Math.floor((len - pos) / blockLen);
        if (isLE && blocks >= 2) {
          absorbBlocksBI(stateI32, dataI32, pos / 4, blocks, blockLen32, 24);
          pos += blocks * blockLen;
          this.posOut = 0;
          continue;
        }
        for (let i = 0, o = pos / 4; i < blockLen32; i++)
          stateI32[i] ^= dataI32[o + i];
        pos += blockLen;
        this.keccak();
        continue;
      }
      const take = Math.min(blockLen - this.pos, len - pos);
      for (let i = 0; i < take; i++)
        state[this.pos++] ^= data[pos++];
      if (this.pos === blockLen)
        this.keccak();
    }
    return this;
  }
  digestInto(out) {
    aexists(this);
    aoutput(out, this);
    this.finished = true;
    const { state, suffix, pos, blockLen, outputLen } = this;
    state[pos] ^= suffix;
    state[blockLen - 1] ^= 128;
    this.keccak();
    for (let i = 0; i < outputLen; i++)
      out[i] = state[i];
    this.destroy();
  }
  digest() {
    aexists(this);
    const out = new Uint8Array(this.outputLen);
    this.digestInto(out);
    return out;
  }
  destroy() {
    this.destroyed = true;
    this.state.fill(0);
  }
  _cloneInto(to) {
    const { blockLen, suffix, outputLen } = this;
    to ||= new _KeccakFixed(blockLen, suffix, outputLen);
    to.blockLen = blockLen;
    to.state32.set(this.state32);
    to.pos = this.pos;
    to.posOut = this.posOut;
    to.finished = this.finished;
    to.suffix = suffix;
    to.outputLen = outputLen;
    to.destroyed = this.destroyed;
    return to;
  }
};
var genKeccak = (suffix, blockLen, outputLen, info) => {
  const stateful = _createHasher(() => new KeccakFixed(blockLen, suffix, outputLen), info);
  const buf = new ArrayBuffer(200);
  const sharedState = new Uint8Array(buf);
  const sharedState32 = new Uint32Array(buf);
  const sharedStateI32 = new Int32Array(buf);
  let busy = false;
  const hashOneShot = (input, len) => {
    const shared = !busy;
    const b = shared ? buf : new ArrayBuffer(200);
    const state = shared ? sharedState : new Uint8Array(b);
    const state32 = shared ? sharedState32 : new Uint32Array(b);
    const stateI32 = shared ? sharedStateI32 : new Int32Array(b);
    if (shared)
      busy = true;
    try {
      return keccakOneShotCore(input, len, suffix, blockLen, outputLen, state, state32, stateI32);
    } finally {
      for (let i = 0; i < 50; i++)
        stateI32[i] = 0;
      if (shared)
        busy = false;
    }
  };
  return _wrapShortHash(stateful, blockLen - 1, hashOneShot);
};
var sha3_256 = /* @__PURE__ */ genKeccak(
  6,
  136,
  32,
  /* @__PURE__ */ oidNist(8)
);
var genShake = (suffix, blockLen, outputLen, info = {}) => _createXOFHasher((opts = {}) => {
  opts = checkOpts({}, opts, "opts", ["dkLen"]);
  return new Keccak(blockLen, suffix, opts.dkLen === void 0 ? outputLen : opts.dkLen, true);
}, info);
var shake256 = /* @__PURE__ */ genShake(31, 136, 32, /* @__PURE__ */ oidNist(12));

// PQC-Migration-Pipeline-Sovereign/node_modules/@noble/post-quantum/utils.js
var abytesDoc = abytes;
var randomBytes2 = randomBytes;
function aobject2(value, title = "object") {
  if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
    throw new TypeError(title === "object" ? "expected valid options object" : `"${title}" expected object, got type=${typeof value}`);
  return value;
}
function equalBytes(a, b) {
  a = abytes(a);
  b = abytes(b);
  if (a.length !== b.length)
    return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++)
    diff |= a[i] ^ b[i];
  return diff === 0;
}
function copyBytes(bytes) {
  return new Uint8Array(abytes(bytes));
}
function validateOpts(opts) {
  if (isBytes(opts))
    throw new TypeError('"opts" expected object, got Uint8Array');
  if (ArrayBuffer.isView(opts))
    throw new TypeError('"opts" expected object, got ArrayBuffer view');
  aobject2(opts, "opts");
}
var hasOwn2 = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
function getOwnOption(opts, key) {
  if (hasOwn2(opts, key))
    return opts[key];
  if (!(key in opts))
    return void 0;
  for (let p = Object.getPrototypeOf(opts); p !== null; p = Object.getPrototypeOf(p)) {
    if (!hasOwn2(p, key))
      continue;
    if (p === Object.prototype)
      return void 0;
    throw new TypeError(`"${key}" option must be an own property`);
  }
  return void 0;
}
var VER_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "context"
]);
var SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "context",
  "extraEntropy"
]);
function checkOptKeys(opts, allowed) {
  validateOpts(opts);
  for (const k of Object.keys(opts)) {
    if (allowed.includes(k))
      continue;
    if (opts[k] === void 0)
      continue;
    throw new TypeError('unexpected option "' + String(k) + '"; expected one of: ' + allowed.join(", "));
  }
  const normalized = /* @__PURE__ */ Object.create(null);
  for (const k of allowed) {
    const v = getOwnOption(opts, k);
    if (v !== void 0)
      normalized[k] = v;
  }
  return Object.freeze(normalized);
}
function validateVerOpts(opts, allowed = VER_OPT_KEYS) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.context !== void 0)
    abytes(normalized.context, void 0, "opts.context");
  return normalized;
}
function validateSigOpts(opts, allowed = SIG_OPT_KEYS) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.context !== void 0)
    abytes(normalized.context, void 0, "opts.context");
  if (normalized.extraEntropy !== false && normalized.extraEntropy !== void 0)
    abytes(normalized.extraEntropy, void 0, "opts.extraEntropy");
  return normalized;
}
function cleanBytes(...list) {
  for (const t of list) {
    if (Array.isArray(t))
      for (const b of t)
        b.fill(0);
    else
      t.fill(0);
  }
}
function getMask(bits) {
  anumber(bits, "bits");
  if (bits > 32)
    throw new RangeError('"bits" expected <= 32, got ' + bits);
  return bits === 32 ? 4294967295 : ~(-1 << bits) >>> 0;
}
var EMPTY = /* @__PURE__ */ Uint8Array.of();
function getMessage(msg, ctx = EMPTY) {
  abytes(msg, void 0, "msg");
  abytes(ctx, void 0, "ctx");
  if (ctx.length > 255)
    throw new RangeError("context should be 255 bytes or less");
  return concatBytes(new Uint8Array([0, ctx.length]), ctx, msg);
}
var oidNistP = /* @__PURE__ */ Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2]);
var XOF_OID_OUTPUT_LEN = /* @__PURE__ */ (() => ({
  "060960864801650304020b": 32,
  // id-shake128, SHAKE128(M, 256)
  "060960864801650304020c": 64
  // id-shake256, SHAKE256(M, 512)
}))();
function checkHash(hash, requiredStrength = 0) {
  if (typeof hash !== "function" || typeof hash.create !== "function")
    throw new TypeError('"hash" expected hash function, got type=' + typeof hash);
  ahash(hash);
  anumber(requiredStrength, "requiredStrength");
  const oid = hash.oid;
  abytes(oid, void 0, "hash.oid");
  if (!equalBytes(oid.subarray(0, 10), oidNistP))
    throw new Error('"hash.oid" is invalid: expected NIST hash');
  const xofLen = XOF_OID_OUTPUT_LEN[bytesToHex(oid)];
  if (xofLen !== void 0 && hash.outputLen !== xofLen) {
    throw new Error("Pre-hash XOF output length must be " + xofLen + " bytes for this OID, got: " + hash.outputLen);
  }
  const collisionResistance = hash.outputLen * 8 / 2;
  if (requiredStrength > collisionResistance) {
    throw new Error("Pre-hash security strength too low: " + collisionResistance + ", required: " + requiredStrength);
  }
}
function getMessagePrehash(hash, msg, ctx = EMPTY) {
  checkHash(hash);
  abytes(msg, void 0, "msg");
  abytes(ctx, void 0, "ctx");
  if (ctx.length > 255)
    throw new RangeError("context should be 255 bytes or less");
  const { outputLen, oid } = hash;
  const hashed = abytes(hash(msg), outputLen, "hash(msg)");
  return concatBytes(new Uint8Array([1, ctx.length]), ctx, oid, hashed);
}

// PQC-Migration-Pipeline-Sovereign/node_modules/@noble/post-quantum/ml-kem.js
var N = 256;
var Q = 3329;
var Q_HALF = 1664;
var F = 3303;
var ROOT_OF_UNITY = 17;
var QINV = -3327;
var F_MONT = 512;
var PARAMS = /* @__PURE__ */ (() => Object.freeze({
  512: Object.freeze({ N, Q, K: 2, ETA1: 3, ETA2: 2, du: 10, dv: 4, RBGstrength: 128 }),
  768: Object.freeze({ N, Q, K: 3, ETA1: 2, ETA2: 2, du: 10, dv: 4, RBGstrength: 192 }),
  1024: Object.freeze({ N, Q, K: 4, ETA1: 2, ETA2: 2, du: 11, dv: 5, RBGstrength: 256 })
}))();
var NTT_TABLES = /* @__PURE__ */ (() => {
  const cmodQ = (x) => {
    const r = (x % Q + Q) % Q;
    return r > Q_HALF ? r - Q : r;
  };
  const pows = new Uint16Array(128);
  let p = 1;
  for (let i = 0; i < 128; i++) {
    pows[i] = p;
    p = p * ROOT_OF_UNITY % Q;
  }
  const zetasMont = new Int16Array(128);
  let z1 = 0;
  for (let i = 0; i < 128; i++) {
    let brv = 0;
    for (let b = 0, x = i; b < 7; b++, x >>= 1)
      brv = brv << 1 | x & 1;
    const z = pows[brv];
    if (i === 1)
      z1 = z;
    zetasMont[i] = cmodQ(z * 65536);
  }
  const gammasMont = new Int16Array(128);
  for (let i = 0; i < 128; i++) {
    const zm = zetasMont[64 + (i >> 1)];
    gammasMont[i] = i & 1 ? -zm : zm;
  }
  const z1fMont = cmodQ(z1 * F * 65536);
  return { zetasMont, gammasMont, z1fMont };
})();
function nttForward(a, off) {
  const { zetasMont } = NTT_TABLES;
  let k = 0;
  for (let len = 128; len >= 8; len >>= 2) {
    const half = len >> 1, step = len << 1;
    for (let start = 0; start < N; start += step) {
      const z0 = zetasMont[++k], k1 = k << 1;
      const z1 = zetasMont[k1], z2 = zetasMont[k1 + 1];
      for (let j = off + start, end = off + start + half; j < end; j++) {
        const j1 = j + half, j2 = j + len, j3 = j2 + half;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const p2 = Math.imul(x2, z0);
        const t2 = p2 - Math.imul(Math.imul(p2, QINV) << 16 >> 16, Q) >> 16;
        const p3 = Math.imul(x3, z0);
        const t3 = p3 - Math.imul(Math.imul(p3, QINV) << 16 >> 16, Q) >> 16;
        const y0 = x0 + t2 | 0, y2 = x0 - t2 | 0, y1 = x1 + t3 | 0, y3 = x1 - t3 | 0;
        const q1 = Math.imul(y1, z1);
        const u1 = q1 - Math.imul(Math.imul(q1, QINV) << 16 >> 16, Q) >> 16;
        const q3 = Math.imul(y3, z2);
        const u3 = q3 - Math.imul(Math.imul(q3, QINV) << 16 >> 16, Q) >> 16;
        a[j] = y0 + u1 | 0;
        a[j1] = y0 - u1 | 0;
        a[j2] = y2 + u3 | 0;
        a[j3] = y2 - u3 | 0;
      }
    }
    k += N / len;
  }
  for (let start = 0; start < N; start += 4) {
    const z = zetasMont[++k], j = off + start;
    const x0 = a[j], x2 = a[j + 2], p0 = Math.imul(x2, z);
    const t0 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
    a[j] = x0 + t0 | 0;
    a[j + 2] = x0 - t0 | 0;
    const x1 = a[j + 1], x3 = a[j + 3], p1 = Math.imul(x3, z);
    const t1 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
    a[j + 1] = x1 + t1 | 0;
    a[j + 3] = x1 - t1 | 0;
  }
}
function nttInverse(a, off) {
  const { zetasMont, z1fMont } = NTT_TABLES;
  let k = 127;
  for (let start = 0; start < N; start += 4) {
    const z = zetasMont[k--], j = off + start;
    const x0 = a[j], x2 = a[j + 2], d0 = x2 - x0 | 0, p0 = Math.imul(d0, z);
    a[j] = x0 + x2 | 0;
    a[j + 2] = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
    const x1 = a[j + 1], x3 = a[j + 3], d1 = x3 - x1 | 0, p1 = Math.imul(d1, z);
    a[j + 1] = x1 + x3 | 0;
    a[j + 3] = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
  }
  for (let len = 4; len <= 16; len <<= 2) {
    const dbl = len << 1, step = len << 2;
    for (let start = 0, kp = 128 / len - 1; start < N; start += step, kp--) {
      const kR = kp << 1, kL = kR + 1;
      const zL2 = zetasMont[kL], zR2 = zetasMont[kR], zP = zetasMont[kp];
      for (let j = off + start, end = off + start + len; j < end; j++) {
        const j1 = j + len, j2 = j + dbl, j3 = j2 + len;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0, p0 = Math.imul(d0, zL2);
        const y1 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
        const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0, p1 = Math.imul(d1, zR2);
        const y3 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
        a[j] = y0 + y2 | 0;
        const d2 = y2 - y0 | 0, p2 = Math.imul(d2, zP);
        a[j2] = p2 - Math.imul(Math.imul(p2, QINV) << 16 >> 16, Q) >> 16;
        a[j1] = y1 + y3 | 0;
        const d3 = y3 - y1 | 0, p3 = Math.imul(d3, zP);
        a[j3] = p3 - Math.imul(Math.imul(p3, QINV) << 16 >> 16, Q) >> 16;
      }
    }
  }
  const zL = zetasMont[3], zR = zetasMont[2];
  for (let j = off, end = off + 64; j < end; j++) {
    const j1 = j + 64, j2 = j + 128, j3 = j + 192;
    const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
    const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0, p0 = Math.imul(d0, zL);
    const y1 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
    const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0, p1 = Math.imul(d1, zR);
    const y3 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
    const s0 = y0 + y2 | 0, pS0 = Math.imul(s0, F_MONT);
    a[j] = pS0 - Math.imul(Math.imul(pS0, QINV) << 16 >> 16, Q) >> 16;
    const d2 = y2 - y0 | 0, pD2 = Math.imul(d2, z1fMont);
    a[j2] = pD2 - Math.imul(Math.imul(pD2, QINV) << 16 >> 16, Q) >> 16;
    const s1 = y1 + y3 | 0, pS1 = Math.imul(s1, F_MONT);
    a[j1] = pS1 - Math.imul(Math.imul(pS1, QINV) << 16 >> 16, Q) >> 16;
    const d3 = y3 - y1 | 0, pD3 = Math.imul(d3, z1fMont);
    a[j3] = pD3 - Math.imul(Math.imul(pD3, QINV) << 16 >> 16, Q) >> 16;
  }
}
function pack12(out, outOff, p, pOff) {
  for (let i = 0; i < 128; i++) {
    const j = pOff + (i << 1), o = outOff + i * 3;
    const t0 = p[j], t1 = p[j + 1];
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 4;
    out[o + 2] = t1 >> 4;
  }
}
function unpack12(out, outOff, src, srcOff) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i * 3;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
    const d0 = (b0 | (b1 & 15) << 8) - Q, d1 = (b1 >> 4 | b2 << 4) - Q;
    out[j] = d0 + (d0 >> 31 & Q);
    out[j + 1] = d1 + (d1 >> 31 & Q);
  }
}
function unpack12Checked(out, outOff, src, srcOff, fn) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i * 3;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
    const t0 = b0 | (b1 & 15) << 8, t1 = b1 >> 4 | b2 << 4;
    if (t0 >= Q || t1 >= Q)
      throw new Error(`ML-KEM.${fn}: wrong publicKey modulus`);
    out[j] = t0;
    out[j + 1] = t1;
  }
}
function compressPack1(out, outOff, p) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = outOff + i;
    const t0 = (p[j] - 833 ^ p[j] - 2497) >>> 31, t1 = (p[j + 1] - 833 ^ p[j + 1] - 2497) >>> 31, t2 = (p[j + 2] - 833 ^ p[j + 2] - 2497) >>> 31, t3 = (p[j + 3] - 833 ^ p[j + 3] - 2497) >>> 31, t4 = (p[j + 4] - 833 ^ p[j + 4] - 2497) >>> 31, t5 = (p[j + 5] - 833 ^ p[j + 5] - 2497) >>> 31, t6 = (p[j + 6] - 833 ^ p[j + 6] - 2497) >>> 31, t7 = (p[j + 7] - 833 ^ p[j + 7] - 2497) >>> 31;
    out[o] = t0 | t1 << 1 | t2 << 2 | t3 << 3 | t4 << 4 | t5 << 5 | t6 << 6 | t7 << 7;
  }
}
function unpackDecompress1(out, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = srcOff + i;
    const b0 = src[o];
    out[j] = -(b0 & 1) & 1665;
    out[j + 1] = -(b0 >> 1 & 1) & 1665;
    out[j + 2] = -(b0 >> 2 & 1) & 1665;
    out[j + 3] = -(b0 >> 3 & 1) & 1665;
    out[j + 4] = -(b0 >> 4 & 1) & 1665;
    out[j + 5] = -(b0 >> 5 & 1) & 1665;
    out[j + 6] = -(b0 >> 6 & 1) & 1665;
    out[j + 7] = -(b0 >> 7) & 1665;
  }
}
function compressPack5(out, outOff, p) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = outOff + i * 5;
    const t0 = Math.imul(p[j], 2520) + 131068 >>> 18 & 31, t1 = Math.imul(p[j + 1], 2520) + 131068 >>> 18 & 31, t2 = Math.imul(p[j + 2], 2520) + 131068 >>> 18 & 31, t3 = Math.imul(p[j + 3], 2520) + 131068 >>> 18 & 31, t4 = Math.imul(p[j + 4], 2520) + 131068 >>> 18 & 31, t5 = Math.imul(p[j + 5], 2520) + 131068 >>> 18 & 31, t6 = Math.imul(p[j + 6], 2520) + 131068 >>> 18 & 31, t7 = Math.imul(p[j + 7], 2520) + 131068 >>> 18 & 31;
    out[o] = t0 | t1 << 5;
    out[o + 1] = t1 >> 3 | t2 << 2 | t3 << 7;
    out[o + 2] = t3 >> 1 | t4 << 4;
    out[o + 3] = t4 >> 4 | t5 << 1 | t6 << 6;
    out[o + 4] = t6 >> 2 | t7 << 3;
  }
}
function unpackDecompress5(out, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = Math.imul(b0 & 31, Q) + 16 >>> 5;
    out[j + 1] = Math.imul(b0 >> 5 | (b1 & 3) << 3, Q) + 16 >>> 5;
    out[j + 2] = Math.imul(b1 >> 2 & 31, Q) + 16 >>> 5;
    out[j + 3] = Math.imul(b1 >> 7 | (b2 & 15) << 1, Q) + 16 >>> 5;
    out[j + 4] = Math.imul(b2 >> 4 | (b3 & 1) << 4, Q) + 16 >>> 5;
    out[j + 5] = Math.imul(b3 >> 1 & 31, Q) + 16 >>> 5;
    out[j + 6] = Math.imul(b3 >> 6 | (b4 & 7) << 2, Q) + 16 >>> 5;
    out[j + 7] = Math.imul(b4 >> 3, Q) + 16 >>> 5;
  }
}
function compress11(x) {
  const u = (x << 11) + 1664, q = Math.imul(u >> 8, 20158) >> 18;
  return q + (3328 - (u - Math.imul(q, Q)) >>> 31) & 2047;
}
function compressPack11(out, outOff, p) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = outOff + i * 11;
    const t0 = compress11(p[j]), t1 = compress11(p[j + 1]), t2 = compress11(p[j + 2]), t3 = compress11(p[j + 3]), t4 = compress11(p[j + 4]), t5 = compress11(p[j + 5]), t6 = compress11(p[j + 6]), t7 = compress11(p[j + 7]);
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 3;
    out[o + 2] = t1 >> 5 | t2 << 6;
    out[o + 3] = t2 >> 2;
    out[o + 4] = t2 >> 10 | t3 << 1;
    out[o + 5] = t3 >> 7 | t4 << 4;
    out[o + 6] = t4 >> 4 | t5 << 7;
    out[o + 7] = t5 >> 1;
    out[o + 8] = t5 >> 9 | t6 << 2;
    out[o + 9] = t6 >> 6 | t7 << 5;
    out[o + 10] = t7 >> 3;
  }
}
function unpackDecompress11(out, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = srcOff + i * 11;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8], b9 = src[o + 9], b10 = src[o + 10];
    out[j] = Math.imul(b0 | (b1 & 7) << 8, Q) + 1024 >>> 11;
    out[j + 1] = Math.imul(b1 >> 3 | (b2 & 63) << 5, Q) + 1024 >>> 11;
    out[j + 2] = Math.imul(b2 >> 6 | b3 << 2 | (b4 & 1) << 10, Q) + 1024 >>> 11;
    out[j + 3] = Math.imul(b4 >> 1 | (b5 & 15) << 7, Q) + 1024 >>> 11;
    out[j + 4] = Math.imul(b5 >> 4 | (b6 & 127) << 4, Q) + 1024 >>> 11;
    out[j + 5] = Math.imul(b6 >> 7 | b7 << 1 | (b8 & 3) << 9, Q) + 1024 >>> 11;
    out[j + 6] = Math.imul(b8 >> 2 | (b9 & 31) << 6, Q) + 1024 >>> 11;
    out[j + 7] = Math.imul(b9 >> 5 | b10 << 3, Q) + 1024 >>> 11;
  }
}
function barrettCanon(v) {
  const q = Math.imul(v, 20159) + 33554432 >> 26;
  const r = v - Math.imul(q, Q) | 0;
  return r + (r >> 31 & Q) | 0;
}
function barrettLarge(v) {
  const q1 = Math.imul(v >> 14, 20159) + 2048 >> 12;
  const r1 = v - Math.imul(q1, Q) | 0;
  const q2 = Math.imul(r1, 20159) + 33554432 >> 26;
  return r1 - Math.imul(q2, Q) | 0;
}
function canonModQ(v) {
  const r = barrettLarge(v);
  return r + (r >> 31 & Q) | 0;
}
function baseMulAccum(acc, a, aOff, b, bOff) {
  const { gammasMont } = NTT_TABLES;
  for (let i = 0; i < 128; i++) {
    const i2 = i << 1;
    const a0 = a[aOff + i2];
    const a1 = a[aOff + i2 + 1];
    const b0 = b[bOff + i2];
    const b1 = b[bOff + i2 + 1];
    const p1 = Math.imul(a1, b1);
    const t1 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
    acc[i2] = acc[i2] + Math.imul(a0, b0) + Math.imul(t1, gammasMont[i]) | 0;
    acc[i2 + 1] = acc[i2 + 1] + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
  }
}
function precomputeBaseMulG(vec, outG, K) {
  const { gammasMont } = NTT_TABLES;
  for (let j = 0; j < K; j++) {
    const vOff = j * N;
    const gOff = j * 128;
    for (let i = 0; i < 128; i++) {
      const p = Math.imul(vec[vOff + (i << 1) + 1], gammasMont[i]);
      outG[gOff + i] = p - Math.imul(Math.imul(p, QINV) << 16 >> 16, Q) >> 16;
    }
  }
}
function baseMulAccumG(acc, a, b, bOff, bG, bGOff) {
  for (let i = 0; i < 128; i++) {
    const i2 = i << 1;
    const a0 = a[i2];
    const a1 = a[i2 + 1];
    const b0 = b[bOff + i2];
    const b1 = b[bOff + i2 + 1];
    acc[i2] = acc[i2] + Math.imul(a0, b0) + Math.imul(a1, bG[bGOff + i]) | 0;
    acc[i2 + 1] = acc[i2 + 1] + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
  }
}
function baseMulDotG(out, a, aBase, b, bG, K) {
  for (let i = 0; i < 128; i++) {
    const i2 = i << 1;
    let c0 = 0;
    let c1 = 0;
    for (let j = 0; j < K; j++) {
      const aj = aBase + j * N + i2;
      const bj = j * N + i2;
      const a0 = a[aj];
      const a1 = a[aj + 1];
      const b0 = b[bj];
      const b1 = b[bj + 1];
      c0 = c0 + Math.imul(a0, b0) + Math.imul(a1, bG[j * 128 + i]) | 0;
      c1 = c1 + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
    }
    out[i2] = barrettLarge(c0);
    out[i2 + 1] = barrettLarge(c1);
  }
}
function reducePolyForINTT(acc) {
  for (let i = 0; i < N; i++)
    acc[i] = barrettLarge(acc[i]);
}
function newSponge() {
  const b = new Uint8Array(200);
  return { b, w: new Uint32Array(b.buffer) };
}
function permute(s) {
  swap32IfBE(s.w);
  keccakP(s.w);
  swap32IfBE(s.w);
}
function hashG33(s, seed, k, out) {
  const { b } = s;
  b.fill(0);
  b.set(seed, 0);
  b[32] = k;
  b[33] = 6;
  b[71] = 128;
  permute(s);
  out.set(b.subarray(0, 64));
}
function hashG64(s, m, h, out) {
  const { b } = s;
  b.fill(0);
  b.set(m, 0);
  b.set(h, 32);
  b[64] = 6;
  b[71] = 128;
  permute(s);
  out.set(b.subarray(0, 64));
}
function sampleNTT(s, out, off, rho, x, y) {
  const { b } = s;
  b.fill(0);
  b.set(rho, 0);
  b[32] = x;
  b[33] = y;
  b[34] = 31;
  b[167] = 128;
  let j = 0;
  while (j < N) {
    permute(s);
    let i = 0;
    for (; i < 168 && j < N - 1; i += 3) {
      const b0 = b[i];
      const b1 = b[i + 1];
      const b2 = b[i + 2];
      const d1 = b0 | (b1 & 15) << 8;
      const d2 = b1 >> 4 | b2 << 4;
      out[off + j] = d1;
      j += d1 - Q >>> 31;
      out[off + j] = d2;
      j += d2 - Q >>> 31;
    }
    for (; i < 168 && j < N; i += 3) {
      const b0 = b[i];
      const b1 = b[i + 1];
      const b2 = b[i + 2];
      const d1 = b0 | (b1 & 15) << 8;
      if (d1 < Q) {
        out[off + j++] = d1;
        break;
      }
      const d2 = b1 >> 4 | b2 << 4;
      if (d2 < Q)
        out[off + j++] = d2;
    }
  }
}
function cbd2(out, off, buf) {
  for (let i = 0; i < 32; i++) {
    const o = i << 2, j = off + (i << 3);
    const t = buf[o] | buf[o + 1] << 8 | buf[o + 2] << 16 | buf[o + 3] << 24;
    const d = (t & 1431655765) + (t >>> 1 & 1431655765);
    out[j] = (d & 3) - (d >>> 2 & 3);
    out[j + 1] = (d >>> 4 & 3) - (d >>> 6 & 3);
    out[j + 2] = (d >>> 8 & 3) - (d >>> 10 & 3);
    out[j + 3] = (d >>> 12 & 3) - (d >>> 14 & 3);
    out[j + 4] = (d >>> 16 & 3) - (d >>> 18 & 3);
    out[j + 5] = (d >>> 20 & 3) - (d >>> 22 & 3);
    out[j + 6] = (d >>> 24 & 3) - (d >>> 26 & 3);
    out[j + 7] = (d >>> 28 & 3) - (d >>> 30 & 3);
  }
}
function sampleCBD2(s, out, off, seed, nonce) {
  const { b } = s;
  b.fill(0);
  b.set(seed, 0);
  b[32] = nonce;
  b[33] = 31;
  b[135] = 128;
  permute(s);
  cbd2(out, off, b);
}
function selectKey(cipherText, cipherText2, Khat, Kbar) {
  let diff = 0;
  for (let i = 0; i < cipherText.length; i++)
    diff |= cipherText[i] ^ cipherText2[i];
  const mask = diff - 1 >> 31 & 255;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++)
    out[i] = Kbar[i] ^ mask & (Khat[i] ^ Kbar[i]);
  return out;
}
function createKyber(params, coders) {
  const { K, ETA1, du, dv } = params;
  const { cPackU, uDecompU, cPackV, uDecompV, cbd1 } = coders;
  const dkPkeLen = 384 * K;
  const pkLen = dkPkeLen + 32;
  const skLen = 2 * dkPkeLen + 96;
  const duBytes = 32 * du;
  const dvBytes = 32 * dv;
  const ctLen = K * duBytes + dvBytes;
  const msgLen = 32;
  const seedLen = 64;
  const encryptCore = (tHat, A, rho, msg, seed, sponge) => {
    const rHat = new Int32Array(K * N);
    const rHatG = new Int32Array(K * 128);
    const tmp = new Int32Array(N);
    const polyE = new Int32Array(N);
    const polyA = A === null ? new Int32Array(N) : null;
    const buf192 = ETA1 === 3 ? new Uint8Array(192) : void 0;
    try {
      for (let i = 0; i < K; i++) {
        cbd1(sponge, rHat, i * N, seed, i, buf192);
        nttForward(rHat, i * N);
      }
      precomputeBaseMulG(rHat, rHatG, K);
      const cipherText = new Uint8Array(ctLen);
      for (let i = 0; i < K; i++) {
        if (A !== null) {
          baseMulDotG(tmp, A, i * K * N, rHat, rHatG, K);
        } else {
          tmp.fill(0);
          for (let j = 0; j < K; j++) {
            sampleNTT(sponge, polyA, 0, rho, i, j);
            baseMulAccumG(tmp, polyA, rHat, j * N, rHatG, j * 128);
          }
          reducePolyForINTT(tmp);
        }
        nttInverse(tmp, 0);
        sampleCBD2(sponge, polyE, 0, seed, K + i);
        for (let m = 0; m < N; m++)
          tmp[m] = barrettCanon(tmp[m] + polyE[m] | 0);
        cPackU(cipherText, i * duBytes, tmp);
      }
      baseMulDotG(tmp, tHat, 0, rHat, rHatG, K);
      nttInverse(tmp, 0);
      sampleCBD2(sponge, polyE, 0, seed, 2 * K);
      for (let m = 0; m < N; m++)
        tmp[m] = tmp[m] + polyE[m] | 0;
      unpackDecompress1(polyE, msg, 0);
      for (let m = 0; m < N; m++)
        tmp[m] = barrettCanon(tmp[m] + polyE[m] | 0);
      cPackV(cipherText, K * duBytes, tmp);
      return cipherText;
    } finally {
      rHat.fill(0);
      rHatG.fill(0);
      tmp.fill(0);
      polyE.fill(0);
      if (polyA !== null)
        polyA.fill(0);
      if (buf192 !== void 0)
        buf192.fill(0);
    }
  };
  const decryptCore = (cipherText, privateKey) => {
    const tmp = new Int32Array(N);
    const polyU = new Int32Array(N);
    const polyS = new Int32Array(N);
    try {
      for (let i = 0; i < K; i++) {
        uDecompU(polyU, cipherText, i * duBytes);
        nttForward(polyU, 0);
        unpack12(polyS, 0, privateKey, i * 384);
        baseMulAccum(tmp, polyS, 0, polyU, 0);
      }
      reducePolyForINTT(tmp);
      nttInverse(tmp, 0);
      uDecompV(polyU, cipherText, K * duBytes);
      for (let m = 0; m < N; m++)
        polyU[m] = barrettCanon(polyU[m] - tmp[m] | 0);
      const msg = new Uint8Array(msgLen);
      compressPack1(msg, 0, polyU);
      return msg;
    } finally {
      tmp.fill(0);
      polyU.fill(0);
      polyS.fill(0);
    }
  };
  const kemLengths = Object.freeze({
    secretKey: skLen,
    publicKey: pkLen,
    cipherText: ctLen,
    seed: seedLen,
    msg: msgLen,
    msgRand: msgLen
  });
  return Object.freeze({
    info: Object.freeze({ type: "ml-kem" }),
    lengths: kemLengths,
    keygen: (seed) => {
      const ownSeed = seed === void 0;
      const s = ownSeed ? randomBytes2(seedLen) : seed;
      const sponge = newSponge();
      const seedHash = new Uint8Array(64);
      const sHat = new Int32Array(K * N);
      const sHatG = new Int32Array(K * 128);
      const polyE = new Int32Array(N);
      const polyA = new Int32Array(N);
      const acc = new Int32Array(N);
      const buf192 = ETA1 === 3 ? new Uint8Array(192) : void 0;
      let publicKeyHash;
      try {
        abytesDoc(s, seedLen, "seed");
        hashG33(sponge, s.subarray(0, 32), K, seedHash);
        const rho = seedHash.subarray(0, 32);
        const sigma = seedHash.subarray(32, 64);
        const publicKey = new Uint8Array(pkLen);
        const secretKey = new Uint8Array(skLen);
        for (let i = 0; i < K; i++) {
          cbd1(sponge, sHat, i * N, sigma, i, buf192);
          nttForward(sHat, i * N);
          const base = i * N;
          for (let m = 0; m < N; m++)
            sHat[base + m] = barrettCanon(sHat[base + m]);
          pack12(secretKey, i * 384, sHat, base);
        }
        precomputeBaseMulG(sHat, sHatG, K);
        for (let i = 0; i < K; i++) {
          cbd1(sponge, polyE, 0, sigma, K + i, buf192);
          nttForward(polyE, 0);
          acc.fill(0);
          for (let j = 0; j < K; j++) {
            sampleNTT(sponge, polyA, 0, rho, j, i);
            baseMulAccumG(acc, polyA, sHat, j * N, sHatG, j * 128);
          }
          for (let m = 0; m < N; m++)
            acc[m] = canonModQ(acc[m] + polyE[m] | 0);
          pack12(publicKey, i * 384, acc, 0);
        }
        publicKey.set(rho, dkPkeLen);
        publicKeyHash = sha3_256(publicKey);
        secretKey.set(publicKey, dkPkeLen);
        secretKey.set(publicKeyHash, dkPkeLen + pkLen);
        secretKey.set(s.subarray(32, 64), skLen - 32);
        return { publicKey, secretKey };
      } finally {
        sponge.b.fill(0);
        seedHash.fill(0);
        sHat.fill(0);
        sHatG.fill(0);
        polyE.fill(0);
        polyA.fill(0);
        acc.fill(0);
        if (buf192 !== void 0)
          buf192.fill(0);
        if (publicKeyHash !== void 0)
          publicKeyHash.fill(0);
        if (ownSeed)
          s.fill(0);
      }
    },
    getPublicKey: (secretKey) => {
      abytesDoc(secretKey, skLen, "secretKey");
      return Uint8Array.from(secretKey.subarray(dkPkeLen, dkPkeLen + pkLen));
    },
    encapsulate: (publicKey, msg) => {
      const ownMsg = msg === void 0;
      const m = ownMsg ? randomBytes2(msgLen) : msg;
      const sponge = newSponge();
      const kr = new Uint8Array(64);
      const tHat = new Int32Array(K * N);
      try {
        publicKey = copyBytes(abytesDoc(publicKey, pkLen, "publicKey"));
        abytesDoc(m, msgLen, "message");
        for (let i = 0; i < K; i++)
          unpack12Checked(tHat, i * N, publicKey, i * 384, "encapsulate");
        hashG64(sponge, m, sha3_256(publicKey), kr);
        const cipherText = encryptCore(tHat, null, publicKey.subarray(dkPkeLen), m, kr.subarray(32, 64), sponge);
        return {
          cipherText,
          sharedSecret: copyBytes(kr.subarray(0, 32))
        };
      } finally {
        sponge.b.fill(0);
        kr.fill(0);
        tHat.fill(0);
        if (ownMsg)
          m.fill(0);
      }
    },
    decapsulate: (cipherText, secretKey) => {
      abytesDoc(secretKey, skLen, "secretKey");
      cipherText = copyBytes(abytesDoc(cipherText, ctLen, "cipherText"));
      const ek = secretKey.subarray(dkPkeLen, dkPkeLen + pkLen);
      const storedHash = secretKey.subarray(dkPkeLen + pkLen, skLen - 32);
      if (!equalBytes(sha3_256(ek), storedHash))
        throw new Error("invalid secretKey: hash check failed");
      const z = secretKey.subarray(skLen - 32, skLen);
      const sponge = newSponge();
      const kr = new Uint8Array(64);
      const tHat = new Int32Array(K * N);
      let msg;
      let cipherText2;
      let Kbar;
      try {
        msg = decryptCore(cipherText, secretKey);
        hashG64(sponge, msg, storedHash, kr);
        for (let i = 0; i < K; i++)
          unpack12(tHat, i * N, ek, i * 384);
        cipherText2 = encryptCore(tHat, null, ek.subarray(dkPkeLen), msg, kr.subarray(32, 64), sponge);
        Kbar = shake256.create({ dkLen: 32 }).update(z).update(cipherText).digest();
        return selectKey(cipherText, cipherText2, kr.subarray(0, 32), Kbar);
      } finally {
        sponge.b.fill(0);
        kr.fill(0);
        tHat.fill(0);
        if (msg !== void 0)
          msg.fill(0);
        if (cipherText2 !== void 0)
          cipherText2.fill(0);
        if (Kbar !== void 0)
          Kbar.fill(0);
      }
    },
    /**
     * Experimental prototype: pre-expand a public key so repeated encapsulate/decapsulate
     * against the same key skip re-validation, H(ek), t̂ decoding and the K² SampleNTT
     * XOF expansions of Â. Only public data is cached; see {@link KEMPrepared}.
     */
    prepare: (publicKey) => {
      abytesDoc(publicKey, pkLen, "publicKey");
      const ek = copyBytes(publicKey);
      const tHat = new Int32Array(K * N);
      for (let i = 0; i < K; i++)
        unpack12Checked(tHat, i * N, ek, i * 384, "prepare");
      const publicKeyHash = sha3_256(ek);
      const A = new Int32Array(K * K * N);
      const rho = ek.subarray(dkPkeLen);
      const prepSponge = newSponge();
      try {
        for (let i = 0; i < K; i++)
          for (let j = 0; j < K; j++)
            sampleNTT(prepSponge, A, (i * K + j) * N, rho, i, j);
      } finally {
        prepSponge.b.fill(0);
      }
      let cleaned = false;
      return Object.freeze({
        publicKey: ek,
        encapsulate: (msg) => {
          if (cleaned)
            throw new Error("ML-KEM.encapsulate: prepared key used after clean()");
          const ownMsg = msg === void 0;
          const m = ownMsg ? randomBytes2(msgLen) : msg;
          const sponge = newSponge();
          const kr = new Uint8Array(64);
          try {
            abytesDoc(m, msgLen, "message");
            hashG64(sponge, m, publicKeyHash, kr);
            const cipherText = encryptCore(tHat, A, null, m, kr.subarray(32, 64), sponge);
            return {
              cipherText,
              sharedSecret: copyBytes(kr.subarray(0, 32))
            };
          } finally {
            sponge.b.fill(0);
            kr.fill(0);
            if (ownMsg)
              m.fill(0);
          }
        },
        decapsulate: (cipherText, secretKey) => {
          if (cleaned)
            throw new Error("ML-KEM.decapsulate: prepared key used after clean()");
          abytesDoc(secretKey, skLen, "secretKey");
          cipherText = copyBytes(abytesDoc(cipherText, ctLen, "cipherText"));
          const ekEmbedded = secretKey.subarray(dkPkeLen, dkPkeLen + pkLen);
          const storedHash = secretKey.subarray(dkPkeLen + pkLen, skLen - 32);
          if (!equalBytes(ekEmbedded, ek) || !equalBytes(storedHash, publicKeyHash))
            throw new Error("ML-KEM.decapsulate: secretKey does not match prepared publicKey");
          const z = secretKey.subarray(skLen - 32, skLen);
          const sponge = newSponge();
          const kr = new Uint8Array(64);
          let msg;
          let cipherText2;
          let Kbar;
          try {
            msg = decryptCore(cipherText, secretKey);
            hashG64(sponge, msg, publicKeyHash, kr);
            cipherText2 = encryptCore(tHat, A, null, msg, kr.subarray(32, 64), sponge);
            Kbar = shake256.create({ dkLen: 32 }).update(z).update(cipherText).digest();
            return selectKey(cipherText, cipherText2, kr.subarray(0, 32), Kbar);
          } finally {
            sponge.b.fill(0);
            kr.fill(0);
            if (msg !== void 0)
              msg.fill(0);
            if (cipherText2 !== void 0)
              cipherText2.fill(0);
            if (Kbar !== void 0)
              Kbar.fill(0);
          }
        },
        clean: () => {
          if (!cleaned) {
            tHat.fill(0);
            A.fill(0);
            cleaned = true;
          }
        }
      });
    }
  });
}
var ml_kem1024 = /* @__PURE__ */ (() => createKyber(PARAMS[1024], {
  cPackU: compressPack11,
  uDecompU: unpackDecompress11,
  cPackV: compressPack5,
  uDecompV: unpackDecompress5,
  cbd1: sampleCBD2
}))();

// PQC-Migration-Pipeline-Sovereign/node_modules/@noble/post-quantum/ml-dsa.js
var INTERNAL_SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "extraEntropy",
  "externalMu"
]);
var INTERNAL_VER_OPT_KEYS = /* @__PURE__ */ Object.freeze(["externalMu"]);
function validateInternalOpts(opts, allowed) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.externalMu !== void 0)
    abool(normalized.externalMu, "opts.externalMu");
  return normalized;
}
var N2 = 256;
var Q2 = 8380417;
var Q_HALF2 = 4190208;
var ROOT_OF_UNITY2 = 1753;
var F2 = 8347681;
var F_S = -32736;
var D = 13;
var T0_BIAS = 4096;
var GAMMA1_17 = 131072;
var GAMMA1_19 = 524288;
var GAMMA2_1 = Math.floor((Q2 - 1) / 88) | 0;
var GAMMA2_2 = Math.floor((Q2 - 1) / 32) | 0;
var PARAMS2 = /* @__PURE__ */ (() => Object.freeze({
  2: Object.freeze({
    K: 4,
    L: 4,
    D,
    GAMMA1: 2 ** 17,
    GAMMA2: GAMMA2_1,
    TAU: 39,
    ETA: 2,
    OMEGA: 80
  }),
  3: Object.freeze({
    K: 6,
    L: 5,
    D,
    GAMMA1: 2 ** 19,
    GAMMA2: GAMMA2_2,
    TAU: 49,
    ETA: 4,
    OMEGA: 55
  }),
  5: Object.freeze({
    K: 8,
    L: 7,
    D,
    GAMMA1: 2 ** 19,
    GAMMA2: GAMMA2_2,
    TAU: 60,
    ETA: 2,
    OMEGA: 75
  })
}))();
var NTT_TABLES2 = /* @__PURE__ */ (() => {
  const pows = new Int32Array(N2);
  pows[0] = 1;
  for (let i = 1; i < N2; i++)
    pows[i] = pows[i - 1] * ROOT_OF_UNITY2 % Q2;
  const zetasS = new Int32Array(N2);
  const zetasF = new Float64Array(N2);
  for (let i = 0; i < N2; i++) {
    let brv = 0;
    for (let b = 0, x = i; b < 8; b++, x >>= 1)
      brv = brv << 1 | x & 1;
    const z = pows[brv];
    const zs = z > Q_HALF2 ? z - Q2 : z;
    zetasS[i] = zs;
    zetasF[i] = zs / Q2;
  }
  const z1Raw = pows[128];
  const z1fRaw = z1Raw * F2 % Q2;
  const z1fS = z1fRaw > Q_HALF2 ? z1fRaw - Q2 : z1fRaw;
  return { zetasS, zetasF, z1fS, z1fF: z1fS / Q2, invQ: 1 / Q2, fF: F_S / Q2 };
})();
function nttForward2(a, off) {
  const { zetasS, zetasF } = NTT_TABLES2;
  let k = 0;
  for (let len = 128; len >= 2; len >>= 2) {
    const half = len >> 1, step = len << 1;
    for (let start = 0; start < N2; start += step) {
      const z0 = zetasS[++k], z0F = zetasF[k], k1 = k << 1;
      const z1 = zetasS[k1], z1F = zetasF[k1], z2 = zetasS[k1 + 1], z2F = zetasF[k1 + 1];
      for (let j = off + start, end = off + start + half; j < end; j++) {
        const j1 = j + half, j2 = j + len, j3 = j2 + half;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const t2 = Math.imul(x2, z0) - Math.imul(x2 * z0F | 0, Q2) | 0;
        const t3 = Math.imul(x3, z0) - Math.imul(x3 * z0F | 0, Q2) | 0;
        const y0 = x0 + t2 | 0, y2 = x0 - t2 | 0, y1 = x1 + t3 | 0, y3 = x1 - t3 | 0;
        const u1 = Math.imul(y1, z1) - Math.imul(y1 * z1F | 0, Q2) | 0;
        const u3 = Math.imul(y3, z2) - Math.imul(y3 * z2F | 0, Q2) | 0;
        a[j] = y0 + u1 | 0;
        a[j1] = y0 - u1 | 0;
        a[j2] = y2 + u3 | 0;
        a[j3] = y2 - u3 | 0;
      }
    }
    k += N2 / len;
  }
}
function nttInverse2(a, off) {
  const { zetasS, zetasF, z1fS, z1fF, fF } = NTT_TABLES2;
  for (let len = 1; len < 64; len <<= 2) {
    const dbl = len << 1, step = len << 2;
    for (let start = 0, kp = 128 / len - 1; start < N2; start += step, kp--) {
      const kR = kp << 1, kL = kR + 1;
      const zL2 = zetasS[kL], zLF2 = zetasF[kL], zR2 = zetasS[kR], zRF2 = zetasF[kR];
      const zP = zetasS[kp], zPF = zetasF[kp];
      for (let j = off + start, end = off + start + len; j < end; j++) {
        const j1 = j + len, j2 = j + dbl, j3 = j2 + len;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0;
        const y1 = Math.imul(d0, zL2) - Math.imul(d0 * zLF2 | 0, Q2) | 0;
        const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0;
        const y3 = Math.imul(d1, zR2) - Math.imul(d1 * zRF2 | 0, Q2) | 0;
        a[j] = y0 + y2 | 0;
        const d2 = y2 - y0 | 0;
        a[j2] = Math.imul(d2, zP) - Math.imul(d2 * zPF | 0, Q2) | 0;
        a[j1] = y1 + y3 | 0;
        const d3 = y3 - y1 | 0;
        a[j3] = Math.imul(d3, zP) - Math.imul(d3 * zPF | 0, Q2) | 0;
      }
    }
  }
  const zL = zetasS[3], zLF = zetasF[3], zR = zetasS[2], zRF = zetasF[2];
  for (let j = off, end = off + 64; j < end; j++) {
    const j1 = j + 64, j2 = j + 128, j3 = j + 192;
    const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
    const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0;
    const y1 = Math.imul(d0, zL) - Math.imul(d0 * zLF | 0, Q2) | 0;
    const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0;
    const y3 = Math.imul(d1, zR) - Math.imul(d1 * zRF | 0, Q2) | 0;
    const s0 = y0 + y2 | 0, d2 = y2 - y0 | 0;
    a[j] = Math.imul(s0, F_S) - Math.imul(s0 * fF | 0, Q2) | 0;
    a[j2] = Math.imul(d2, z1fS) - Math.imul(d2 * z1fF | 0, Q2) | 0;
    const s1 = y1 + y3 | 0, d3 = y3 - y1 | 0;
    a[j1] = Math.imul(s1, F_S) - Math.imul(s1 * fF | 0, Q2) | 0;
    a[j3] = Math.imul(d3, z1fS) - Math.imul(d3 * z1fF | 0, Q2) | 0;
  }
}
function mulNTTInto(dst, a, aOff, b) {
  const { invQ } = NTT_TABLES2;
  for (let i = 0; i < N2; i++) {
    const ai = a[aOff + i];
    const bi = b[i];
    const q = ai * bi * invQ | 0;
    dst[i] = Math.imul(ai, bi) - Math.imul(q, Q2) | 0;
  }
}
function polyChknormCentered(p, off, B) {
  let bad = 0;
  for (let i = off; i < off + N2; i++) {
    const v = p[i];
    const m = v >> 31;
    const abs = (v ^ m) - m;
    bad |= B - 1 - abs >> 31;
  }
  return bad !== 0;
}
function polyCenter(p) {
  for (let c = 0; c < N2; c++) {
    let t = p[c];
    t = t + (t >> 31 & Q2) | 0;
    p[c] = t - (Q_HALF2 - t >> 31 & Q2) | 0;
  }
}
function power2RoundInto(t1, t0, t, s2, s2Off) {
  for (let c = 0; c < N2; c++) {
    let v = t[c] + s2[s2Off + c] | 0;
    v = v + (v >> 31 & Q2) | 0;
    v = v + (v >> 31 & Q2) | 0;
    v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
    const r1 = v + 4095 >> D;
    t1[c] = r1;
    t0[c] = v - (r1 << D);
  }
}
function packT1(out, outOff, p) {
  for (let i = 0; i < 64; i++) {
    const j = i << 2, o = outOff + i * 5;
    const t0 = p[j], t1 = p[j + 1], t2 = p[j + 2], t3 = p[j + 3];
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 2;
    out[o + 2] = t1 >> 6 | t2 << 4;
    out[o + 3] = t2 >> 4 | t3 << 6;
    out[o + 4] = t3 >> 2;
  }
}
function unpackT1(out, src, srcOff) {
  for (let i = 0; i < 64; i++) {
    const j = i << 2, o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = b0 | (b1 & 3) << 8;
    out[j + 1] = b1 >> 2 | (b2 & 15) << 6;
    out[j + 2] = b2 >> 4 | (b3 & 63) << 4;
    out[j + 3] = b3 >> 6 | b4 << 2;
  }
}
function packT0(out, outOff, p) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = outOff + i * 13;
    const t0 = T0_BIAS - p[j], t1 = T0_BIAS - p[j + 1], t2 = T0_BIAS - p[j + 2], t3 = T0_BIAS - p[j + 3], t4 = T0_BIAS - p[j + 4], t5 = T0_BIAS - p[j + 5], t6 = T0_BIAS - p[j + 6], t7 = T0_BIAS - p[j + 7];
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 5;
    out[o + 2] = t1 >> 3;
    out[o + 3] = t1 >> 11 | t2 << 2;
    out[o + 4] = t2 >> 6 | t3 << 7;
    out[o + 5] = t3 >> 1;
    out[o + 6] = t3 >> 9 | t4 << 4;
    out[o + 7] = t4 >> 4;
    out[o + 8] = t4 >> 12 | t5 << 1;
    out[o + 9] = t5 >> 7 | t6 << 6;
    out[o + 10] = t6 >> 2;
    out[o + 11] = t6 >> 10 | t7 << 3;
    out[o + 12] = t7 >> 5;
  }
}
function unpackT0(out, outOff, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = outOff + (i << 3), o = srcOff + i * 13;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8], b9 = src[o + 9], b10 = src[o + 10], b11 = src[o + 11], b12 = src[o + 12];
    out[j] = T0_BIAS - (b0 | (b1 & 31) << 8);
    out[j + 1] = T0_BIAS - (b1 >> 5 | b2 << 3 | (b3 & 3) << 11);
    out[j + 2] = T0_BIAS - (b3 >> 2 | (b4 & 127) << 6);
    out[j + 3] = T0_BIAS - (b4 >> 7 | b5 << 1 | (b6 & 15) << 9);
    out[j + 4] = T0_BIAS - (b6 >> 4 | b7 << 4 | (b8 & 1) << 12);
    out[j + 5] = T0_BIAS - (b8 >> 1 | (b9 & 63) << 7);
    out[j + 6] = T0_BIAS - (b9 >> 6 | b10 << 2 | (b11 & 7) << 10);
    out[j + 7] = T0_BIAS - (b11 >> 3 | b12 << 5);
  }
}
function packEta2(out, outOff, p, pOff) {
  for (let i = 0; i < 32; i++) {
    const j = pOff + (i << 3), o = outOff + i * 3;
    const t0 = 2 - p[j], t1 = 2 - p[j + 1], t2 = 2 - p[j + 2], t3 = 2 - p[j + 3], t4 = 2 - p[j + 4], t5 = 2 - p[j + 5], t6 = 2 - p[j + 6], t7 = 2 - p[j + 7];
    out[o] = t0 | t1 << 3 | t2 << 6;
    out[o + 1] = t2 >> 2 | t3 << 1 | t4 << 4 | t5 << 7;
    out[o + 2] = t5 >> 1 | t6 << 2 | t7 << 5;
  }
}
function unpackEta2(out, outOff, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = outOff + (i << 3), o = srcOff + i * 3;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
    const t0 = b0 & 7, t1 = b0 >> 3 & 7, t2 = b0 >> 6 | (b1 & 1) << 2, t3 = b1 >> 1 & 7, t4 = b1 >> 4 & 7, t5 = b1 >> 7 | (b2 & 3) << 1, t6 = b2 >> 2 & 7, t7 = b2 >> 5;
    if ((t0 | t1 | t2 | t3 | t4 | t5 | t6 | t7) > 4 && (t0 > 4 || t1 > 4 || t2 > 4 || t3 > 4 || t4 > 4 || t5 > 4 || t6 > 4 || t7 > 4))
      throw new Error("malformed key s1/s2 outside of ETA range [-2, 2]");
    out[j] = 2 - t0;
    out[j + 1] = 2 - t1;
    out[j + 2] = 2 - t2;
    out[j + 3] = 2 - t3;
    out[j + 4] = 2 - t4;
    out[j + 5] = 2 - t5;
    out[j + 6] = 2 - t6;
    out[j + 7] = 2 - t7;
  }
}
function packEta4(out, outOff, p, pOff) {
  for (let i = 0; i < 128; i++) {
    const j = pOff + (i << 1), o = outOff + i;
    const t0 = 4 - p[j], t1 = 4 - p[j + 1];
    out[o] = t0 | t1 << 4;
  }
}
function unpackEta4(out, outOff, src, srcOff) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i;
    const b0 = src[o];
    const t0 = b0 & 15, t1 = b0 >> 4;
    if (t0 > 8 || t1 > 8)
      throw new Error("malformed key s1/s2 outside of ETA range [-4, 4]");
    out[j] = 4 - t0;
    out[j + 1] = 4 - t1;
  }
}
function packZ18(out, outOff, p, pOff) {
  for (let i = 0; i < 64; i++) {
    const j = pOff + (i << 2), o = outOff + i * 9;
    const t0 = GAMMA1_17 - p[j], t1 = GAMMA1_17 - p[j + 1], t2 = GAMMA1_17 - p[j + 2], t3 = GAMMA1_17 - p[j + 3];
    out[o] = t0;
    out[o + 1] = t0 >> 8;
    out[o + 2] = t0 >> 16 | t1 << 2;
    out[o + 3] = t1 >> 6;
    out[o + 4] = t1 >> 14 | t2 << 4;
    out[o + 5] = t2 >> 4;
    out[o + 6] = t2 >> 12 | t3 << 6;
    out[o + 7] = t3 >> 2;
    out[o + 8] = t3 >> 10;
  }
}
function unpackZ18(out, outOff, src, srcOff) {
  for (let i = 0; i < 64; i++) {
    const j = outOff + (i << 2), o = srcOff + i * 9;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8];
    out[j] = GAMMA1_17 - (b0 | b1 << 8 | (b2 & 3) << 16);
    out[j + 1] = GAMMA1_17 - (b2 >> 2 | b3 << 6 | (b4 & 15) << 14);
    out[j + 2] = GAMMA1_17 - (b4 >> 4 | b5 << 4 | (b6 & 63) << 12);
    out[j + 3] = GAMMA1_17 - (b6 >> 6 | b7 << 2 | b8 << 10);
  }
}
function packZ20(out, outOff, p, pOff) {
  for (let i = 0; i < 128; i++) {
    const j = pOff + (i << 1), o = outOff + i * 5;
    const t0 = GAMMA1_19 - p[j], t1 = GAMMA1_19 - p[j + 1];
    out[o] = t0;
    out[o + 1] = t0 >> 8;
    out[o + 2] = t0 >> 16 | t1 << 4;
    out[o + 3] = t1 >> 4;
    out[o + 4] = t1 >> 12;
  }
}
function unpackZ20(out, outOff, src, srcOff) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = GAMMA1_19 - (b0 | b1 << 8 | (b2 & 15) << 16);
    out[j + 1] = GAMMA1_19 - (b2 >> 4 | b3 << 4 | b4 << 12);
  }
}
function newSponge2() {
  const buf = new ArrayBuffer(200);
  return { st: new Uint8Array(buf), st32: new Uint32Array(buf) };
}
function permute2(st32) {
  swap32IfBE(st32);
  keccakP(st32);
  swap32IfBE(st32);
}
function shake256Absorb(sp, in1, in2, in3) {
  const { st, st32 } = sp;
  st32.fill(0);
  let pos = 0;
  const absorb = (buf) => {
    const len = buf.length;
    let i = 0;
    if (pos === 0 && (buf.byteOffset & 3) === 0 && len >= 136) {
      const b32 = new Uint32Array(buf.buffer, buf.byteOffset, len >> 2);
      let w = 0;
      while (len - i >= 136) {
        for (let k = 0; k < 34; k++)
          st32[k] ^= b32[w + k];
        permute2(st32);
        w += 34;
        i += 136;
      }
    }
    while (i < len) {
      st[pos++] ^= buf[i++];
      if (pos === 136) {
        permute2(st32);
        pos = 0;
      }
    }
  };
  absorb(in1);
  if (in2)
    absorb(in2);
  if (in3)
    absorb(in3);
  st[pos] ^= 31;
  st[135] ^= 128;
  permute2(st32);
}
function shake256Fixed(sp, in1, in2, in3, out) {
  shake256Absorb(sp, in1, in2, in3);
  const { st, st32 } = sp;
  let pos = 0;
  const len = out.length;
  while (pos < len) {
    if (pos > 0)
      permute2(st32);
    const take = Math.min(136, len - pos);
    out.set(st.subarray(0, take), pos);
    pos += take;
  }
}
function expandPolyA(sp, rho, j, i, out, outOff) {
  const { st, st32 } = sp;
  st32.fill(0);
  st.set(rho, 0);
  st[32] = j;
  st[33] = i;
  st[34] = 31;
  st[167] = 128;
  let cnt = 0;
  while (cnt < N2) {
    permute2(st32);
    for (let p = 0; p < 168 && cnt < N2; p += 3) {
      const t = (st[p] | st[p + 1] << 8 | st[p + 2] << 16) & 8388607;
      if (t < Q2)
        out[outOff + cnt++] = t;
    }
  }
}
function expandPolyAMAC(sp, rho, j, i, acc, sHat, sOff) {
  const { st, st32 } = sp;
  st32.fill(0);
  st.set(rho, 0);
  st[32] = j;
  st[33] = i;
  st[34] = 31;
  st[167] = 128;
  let cnt = 0;
  while (cnt < N2) {
    permute2(st32);
    for (let p = 0; p < 168 && cnt < N2; p += 3) {
      const t = (st[p] | st[p + 1] << 8 | st[p + 2] << 16) & 8388607;
      if (t < Q2) {
        acc[cnt] += t * sHat[sOff + cnt];
        cnt++;
      }
    }
  }
}
function expandEta(sp, rhoPrime, nonce, eta, out, outOff) {
  const { st, st32 } = sp;
  st32.fill(0);
  st.set(rhoPrime, 0);
  st[64] = nonce & 255;
  st[65] = nonce >> 8 & 255;
  st[66] = 31;
  st[135] = 128;
  let cnt = 0;
  if (eta === 2) {
    while (cnt < N2) {
      permute2(st32);
      for (let p = 0; p < 136 && cnt < N2; p++) {
        const b = st[p];
        const t0 = b & 15;
        const t1 = b >> 4;
        if (t0 < 15)
          out[outOff + cnt++] = 2 - (t0 - (205 * t0 >> 10) * 5);
        if (t1 < 15 && cnt < N2)
          out[outOff + cnt++] = 2 - (t1 - (205 * t1 >> 10) * 5);
      }
    }
  } else {
    while (cnt < N2) {
      permute2(st32);
      for (let p = 0; p < 136 && cnt < N2; p++) {
        const b = st[p];
        const t0 = b & 15;
        const t1 = b >> 4;
        if (t0 < 9)
          out[outOff + cnt++] = 4 - t0;
        if (t1 < 9 && cnt < N2)
          out[outOff + cnt++] = 4 - t1;
      }
    }
  }
}
function sampleInBall(sp, seed, tau, out) {
  out.fill(0);
  shake256Absorb(sp, seed, null, null);
  const { st, st32 } = sp;
  let signsLo = (st[0] | st[1] << 8 | st[2] << 16 | st[3] << 24) >>> 0;
  let signsHi = (st[4] | st[5] << 8 | st[6] << 16 | st[7] << 24) >>> 0;
  let pos = 8;
  const start = N2 - tau;
  for (let i = start; i < N2; i++) {
    let b;
    do {
      if (pos >= 136) {
        permute2(st32);
        pos = 0;
      }
      b = st[pos++];
    } while (b > i);
    out[i] = out[b];
    const bit = i - start < 32 ? signsLo & 1 : signsHi & 1;
    if (i - start < 32)
      signsLo >>>= 1;
    else
      signsHi >>>= 1;
    out[b] = 1 - (bit << 1);
  }
}
function getRounding(GAMMA2) {
  const isGamma2_2 = GAMMA2 === GAMMA2_2;
  const ALPHA = 2 * GAMMA2;
  const highBitsAndPackW1 = (w, wOff, w1, w1Out, w1PackOff) => {
    if (isGamma2_2) {
      for (let c = 0; c < N2; c += 2) {
        let v0 = w[wOff + c];
        v0 = v0 + (v0 >> 31 & Q2) | 0;
        v0 = v0 - (Q2 - 1 - v0 >> 31 & Q2) | 0;
        w[wOff + c] = v0;
        const h0 = Math.imul(v0 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        w1[wOff + c] = h0;
        let v1 = w[wOff + c + 1];
        v1 = v1 + (v1 >> 31 & Q2) | 0;
        v1 = v1 - (Q2 - 1 - v1 >> 31 & Q2) | 0;
        w[wOff + c + 1] = v1;
        const h1 = Math.imul(v1 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        w1[wOff + c + 1] = h1;
        w1Out[w1PackOff++] = h0 | h1 << 4;
      }
    } else {
      for (let c = 0; c < N2; c += 4) {
        let v0 = w[wOff + c];
        v0 = v0 + (v0 >> 31 & Q2) | 0;
        v0 = v0 - (Q2 - 1 - v0 >> 31 & Q2) | 0;
        w[wOff + c] = v0;
        let h0 = Math.imul(v0 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h0 ^= 43 - h0 >> 31 & h0;
        w1[wOff + c] = h0;
        let v1 = w[wOff + c + 1];
        v1 = v1 + (v1 >> 31 & Q2) | 0;
        v1 = v1 - (Q2 - 1 - v1 >> 31 & Q2) | 0;
        w[wOff + c + 1] = v1;
        let h1 = Math.imul(v1 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h1 ^= 43 - h1 >> 31 & h1;
        w1[wOff + c + 1] = h1;
        let v2 = w[wOff + c + 2];
        v2 = v2 + (v2 >> 31 & Q2) | 0;
        v2 = v2 - (Q2 - 1 - v2 >> 31 & Q2) | 0;
        w[wOff + c + 2] = v2;
        let h2 = Math.imul(v2 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h2 ^= 43 - h2 >> 31 & h2;
        w1[wOff + c + 2] = h2;
        let v3 = w[wOff + c + 3];
        v3 = v3 + (v3 >> 31 & Q2) | 0;
        v3 = v3 - (Q2 - 1 - v3 >> 31 & Q2) | 0;
        w[wOff + c + 3] = v3;
        let h3 = Math.imul(v3 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h3 ^= 43 - h3 >> 31 & h3;
        w1[wOff + c + 3] = h3;
        w1Out[w1PackOff++] = h0 | h1 << 6;
        w1Out[w1PackOff++] = h1 >> 2 | h2 << 4;
        w1Out[w1PackOff++] = h2 >> 4 | h3 << 2;
      }
    }
  };
  const lowBitsSub = (r0All, rOff, w, cs2) => {
    if (isGamma2_2) {
      for (let c = 0; c < N2; c++) {
        let t = cs2[c];
        t = t + (t >> 31 & Q2) | 0;
        t = t - (Q_HALF2 - t >> 31 & Q2) | 0;
        let v = w[rOff + c] - t | 0;
        v = v + (v >> 31 & Q2) | 0;
        v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
        const a1 = Math.imul(v + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        let a0 = v - Math.imul(a1, ALPHA) | 0;
        a0 = a0 - (Q_HALF2 - a0 >> 31 & Q2) | 0;
        r0All[rOff + c] = a0;
      }
    } else {
      for (let c = 0; c < N2; c++) {
        let t = cs2[c];
        t = t + (t >> 31 & Q2) | 0;
        t = t - (Q_HALF2 - t >> 31 & Q2) | 0;
        let v = w[rOff + c] - t | 0;
        v = v + (v >> 31 & Q2) | 0;
        v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
        let a1 = Math.imul(v + 127 >> 7, 11275) + (1 << 23) >> 24;
        a1 ^= 43 - a1 >> 31 & a1;
        let a0 = v - Math.imul(a1, ALPHA) | 0;
        a0 = a0 - (Q_HALF2 - a0 >> 31 & Q2) | 0;
        r0All[rOff + c] = a0;
      }
    }
  };
  const useHintAndPackW1 = (wApprox, hRow, w1Out, w1PackOff) => {
    if (isGamma2_2) {
      for (let c = 0; c < N2; c += 2) {
        let v0 = wApprox[c];
        v0 = v0 + (v0 >> 31 & Q2) | 0;
        v0 = v0 - (Q2 - 1 - v0 >> 31 & Q2) | 0;
        let a10 = Math.imul(v0 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        if (hRow[c]) {
          let a00 = v0 - Math.imul(a10, ALPHA) | 0;
          a00 = a00 - (Q_HALF2 - a00 >> 31 & Q2) | 0;
          a10 = a00 > 0 ? a10 + 1 & 15 : a10 - 1 & 15;
        }
        let v1 = wApprox[c + 1];
        v1 = v1 + (v1 >> 31 & Q2) | 0;
        v1 = v1 - (Q2 - 1 - v1 >> 31 & Q2) | 0;
        let a11 = Math.imul(v1 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        if (hRow[c + 1]) {
          let a01 = v1 - Math.imul(a11, ALPHA) | 0;
          a01 = a01 - (Q_HALF2 - a01 >> 31 & Q2) | 0;
          a11 = a01 > 0 ? a11 + 1 & 15 : a11 - 1 & 15;
        }
        w1Out[w1PackOff++] = a10 | a11 << 4;
      }
    } else {
      const useOne = (idx) => {
        let v = wApprox[idx];
        v = v + (v >> 31 & Q2) | 0;
        v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
        let a1 = Math.imul(v + 127 >> 7, 11275) + (1 << 23) >> 24;
        a1 ^= 43 - a1 >> 31 & a1;
        if (hRow[idx]) {
          let a0 = v - Math.imul(a1, ALPHA) | 0;
          a0 = a0 - (Q_HALF2 - a0 >> 31 & Q2) | 0;
          a1 = a0 > 0 ? a1 === 43 ? 0 : a1 + 1 : a1 === 0 ? 43 : a1 - 1;
        }
        return a1;
      };
      for (let c = 0; c < N2; c += 4) {
        const a0 = useOne(c);
        const a1 = useOne(c + 1);
        const a2 = useOne(c + 2);
        const a3 = useOne(c + 3);
        w1Out[w1PackOff++] = a0 | a1 << 6;
        w1Out[w1PackOff++] = a1 >> 2 | a2 << 4;
        w1Out[w1PackOff++] = a2 >> 4 | a3 << 2;
      }
    }
  };
  return { highBitsAndPackW1, lowBitsSub, useHintAndPackW1 };
}
function getDilithium(opts_) {
  const opts = opts_;
  const { K, L, GAMMA1, GAMMA2, TAU, ETA, OMEGA } = opts;
  const { CRH_BYTES, TR_BYTES, C_TILDE_BYTES, securityLevel } = opts;
  if (![2, 4].includes(ETA))
    throw new Error("Wrong ETA");
  if (![GAMMA1_17, GAMMA1_19].includes(GAMMA1))
    throw new Error("Wrong GAMMA1");
  if (![GAMMA2_1, GAMMA2_2].includes(GAMMA2))
    throw new Error("Wrong GAMMA2");
  const BETA = TAU * ETA;
  const isGamma2_2 = GAMMA2 === GAMMA2_2;
  const INV_Q = 1 / Q2;
  const { highBitsAndPackW1, lowBitsSub, useHintAndPackW1 } = getRounding(GAMMA2);
  const ETA_POLY_BYTES = ETA === 2 ? 96 : 128;
  const Z_POLY_BYTES = GAMMA1 === GAMMA1_17 ? 576 : 640;
  const W1_POLY_BYTES = isGamma2_2 ? 128 : 192;
  const PK_LEN = 32 + K * 320;
  const SK_LEN = 32 + 32 + TR_BYTES + (L + K) * ETA_POLY_BYTES + K * 416;
  const SIG_LEN = C_TILDE_BYTES + L * Z_POLY_BYTES + OMEGA + K;
  const packEta = ETA === 2 ? packEta2 : packEta4;
  const unpackEta = ETA === 2 ? unpackEta2 : unpackEta4;
  const packZ = GAMMA1 === GAMMA1_17 ? packZ18 : packZ20;
  const unpackZ = GAMMA1 === GAMMA1_17 ? unpackZ18 : unpackZ20;
  const matRowMul = (w, wOff, A, aRow, z) => {
    const a0 = aRow;
    const a1 = aRow + 256;
    const a2 = aRow + 512;
    const a3 = aRow + 768;
    if (L === 7) {
      const a4 = aRow + 1024;
      const a5 = aRow + 1280;
      const a6 = aRow + 1536;
      for (let c = 0; c < N2; c++) {
        const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c] + A[a4 + c] * z[1024 + c] + A[a5 + c] * z[1280 + c] + A[a6 + c] * z[1536 + c];
        w[wOff + c] = sum - (sum * INV_Q | 0) * Q2 | 0;
      }
    } else if (L === 5) {
      const a4 = aRow + 1024;
      for (let c = 0; c < N2; c++) {
        const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c] + A[a4 + c] * z[1024 + c];
        w[wOff + c] = sum - (sum * INV_Q | 0) * Q2 | 0;
      }
    } else {
      for (let c = 0; c < N2; c++) {
        const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c];
        w[wOff + c] = sum - (sum * INV_Q | 0) * Q2 | 0;
      }
    }
  };
  const expandMask = (sp, rhoPrime, kappa, maskBuf, out, outOff) => {
    const { st, st32 } = sp;
    st32.fill(0);
    st.set(rhoPrime, 0);
    st[64] = kappa & 255;
    st[65] = kappa >> 8 & 255;
    st[66] = 31;
    st[135] = 128;
    let off = 0;
    for (let b = 0; b < 4; b++) {
      permute2(st32);
      maskBuf.set(st.subarray(0, 136), off);
      off += 136;
    }
    permute2(st32);
    maskBuf.set(st.subarray(0, Z_POLY_BYTES - 544), off);
    unpackZ(out, outOff, maskBuf, 0);
  };
  const signRandBytes = 32;
  const internal = Object.freeze({
    info: Object.freeze({ type: "internal-ml-dsa" }),
    lengths: Object.freeze({
      secretKey: SK_LEN,
      publicKey: PK_LEN,
      seed: 32,
      signature: SIG_LEN,
      signRand: signRandBytes
    }),
    keygen: (seed) => {
      const seedDst = new Uint8Array(32 + 2);
      const randSeed = seed === void 0;
      if (randSeed)
        seed = randomBytes2(32);
      abytesDoc(seed, 32, "seed");
      seedDst.set(seed);
      if (randSeed)
        cleanBytes(seed);
      seedDst[32] = K;
      seedDst[33] = L;
      const sp = newSponge2();
      const seedExpanded = new Uint8Array(128);
      const s1 = new Int32Array(L * N2);
      const s2 = new Int32Array(K * N2);
      const s1Hat = new Int32Array(L * N2);
      const acc = new Float64Array(N2);
      const t = new Int32Array(N2);
      const t0 = new Int32Array(N2);
      const t1 = new Int32Array(N2);
      try {
        shake256Fixed(sp, seedDst, null, null, seedExpanded);
        const rho = seedExpanded.subarray(0, 32);
        const rhoPrime = seedExpanded.subarray(32, 96);
        const K_ = seedExpanded.subarray(96, 128);
        for (let i = 0; i < L; i++)
          expandEta(sp, rhoPrime, i, ETA, s1, i * N2);
        for (let i = 0; i < K; i++)
          expandEta(sp, rhoPrime, L + i, ETA, s2, i * N2);
        s1Hat.set(s1);
        for (let i = 0; i < L; i++)
          nttForward2(s1Hat, i * N2);
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(rho, 0);
        const secretKey = new Uint8Array(SK_LEN);
        secretKey.set(rho, 0);
        secretKey.set(K_, 32);
        let skOff = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, skOff += ETA_POLY_BYTES)
          packEta(secretKey, skOff, s1, i * N2);
        for (let i = 0; i < K; i++, skOff += ETA_POLY_BYTES)
          packEta(secretKey, skOff, s2, i * N2);
        for (let i = 0, pkOff = 32; i < K; i++, pkOff += 320, skOff += 416) {
          acc.fill(0);
          for (let j = 0; j < L; j++)
            expandPolyAMAC(sp, rho, j, i, acc, s1Hat, j * N2);
          for (let c = 0; c < N2; c++) {
            const s = acc[c];
            t[c] = s - (s * INV_Q | 0) * Q2 | 0;
          }
          nttInverse2(t, 0);
          power2RoundInto(t1, t0, t, s2, i * N2);
          packT1(publicKey, pkOff, t1);
          packT0(secretKey, skOff, t0);
        }
        shake256Fixed(sp, publicKey, null, null, secretKey.subarray(64, 64 + TR_BYTES));
        return { publicKey, secretKey };
      } finally {
        cleanBytes(sp.st, seedDst, seedExpanded, s1, s2, s1Hat, t, t0, t1);
        acc.fill(0);
      }
    },
    getPublicKey: (secretKey) => {
      abytesDoc(secretKey, SK_LEN, "secretKey");
      const rho = secretKey.subarray(0, 32);
      const sp = newSponge2();
      const s1Hat = new Int32Array(L * N2);
      const s2 = new Int32Array(K * N2);
      const acc = new Float64Array(N2);
      const tmp = new Int32Array(N2);
      const t1 = new Int32Array(N2);
      try {
        let off = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, off += ETA_POLY_BYTES) {
          unpackEta(s1Hat, i * N2, secretKey, off);
          nttForward2(s1Hat, i * N2);
        }
        for (let i = 0; i < K; i++, off += ETA_POLY_BYTES) {
          unpackEta(s2, i * N2, secretKey, off);
        }
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(rho, 0);
        for (let i = 0, pkOff = 32; i < K; i++, pkOff += 320) {
          acc.fill(0);
          for (let j = 0; j < L; j++)
            expandPolyAMAC(sp, rho, j, i, acc, s1Hat, j * N2);
          for (let c = 0; c < N2; c++) {
            const s = acc[c];
            tmp[c] = s - (s * INV_Q | 0) * Q2 | 0;
          }
          nttInverse2(tmp, 0);
          power2RoundInto(t1, tmp, tmp, s2, i * N2);
          packT1(publicKey, pkOff, t1);
        }
        return publicKey;
      } finally {
        cleanBytes(sp.st, s1Hat, s2, tmp, t1);
        acc.fill(0);
      }
    },
    // NOTE: random is optional.
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2, INTERNAL_SIG_OPT_KEYS);
      opts2 = validateInternalOpts(opts2, INTERNAL_SIG_OPT_KEYS);
      const { extraEntropy: random, externalMu = false } = opts2;
      if (externalMu)
        abytesDoc(msg, CRH_BYTES, "mu");
      else
        abytesDoc(msg, void 0, "msg");
      const ownRnd = random === false || random === void 0;
      const rnd = random === false ? new Uint8Array(32) : random === void 0 ? randomBytes2(signRandBytes) : random;
      abytesDoc(rnd, 32, "extraEntropy");
      const s1Hat = new Int32Array(L * N2);
      const s2Hat = new Int32Array(K * N2);
      const t0Hat = new Int32Array(K * N2);
      try {
        abytesDoc(secretKey, SK_LEN, "secretKey");
        let off = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, off += ETA_POLY_BYTES) {
          unpackEta(s1Hat, i * N2, secretKey, off);
          nttForward2(s1Hat, i * N2);
        }
        for (let i = 0; i < K; i++, off += ETA_POLY_BYTES) {
          unpackEta(s2Hat, i * N2, secretKey, off);
          nttForward2(s2Hat, i * N2);
        }
        for (let i = 0; i < K; i++, off += 416) {
          unpackT0(t0Hat, i * N2, secretKey, off);
          nttForward2(t0Hat, i * N2);
        }
      } catch (error) {
        cleanBytes(s1Hat, s2Hat, t0Hat);
        if (ownRnd)
          cleanBytes(rnd);
        throw error;
      }
      const rho = secretKey.subarray(0, 32);
      const _K = secretKey.subarray(32, 64);
      const tr = secretKey.subarray(64, 64 + TR_BYTES);
      const sp = newSponge2();
      const A = new Int32Array(K * L * N2);
      const mu = externalMu ? msg : new Uint8Array(CRH_BYTES);
      const rhoprime = new Uint8Array(CRH_BYTES);
      const maskBuf = new Uint8Array(Z_POLY_BYTES);
      const y = new Int32Array(L * N2);
      const zNtt = new Int32Array(L * N2);
      const w = new Int32Array(K * N2);
      const w1 = new Uint8Array(K * N2);
      const cTildeIn = new Uint8Array(CRH_BYTES + K * W1_POLY_BYTES);
      const cTilde = new Uint8Array(C_TILDE_BYTES);
      const cHat = new Int32Array(N2);
      const zOut = new Int32Array(L * N2);
      const tmp = new Int32Array(N2);
      const r0All = new Int32Array(K * N2);
      const hintBuf = new Uint8Array(OMEGA + K);
      try {
        for (let i = 0; i < K; i++) {
          for (let j = 0; j < L; j++)
            expandPolyA(sp, rho, j, i, A, (i * L + j) * N2);
        }
        if (!externalMu)
          shake256Fixed(sp, tr, msg, null, mu);
        shake256Fixed(sp, _K, rnd, mu, rhoprime);
        if (ownRnd)
          cleanBytes(rnd);
        cTildeIn.set(mu, 0);
        main_loop: for (let kappa = 0; ; ) {
          for (let i = 0; i < L; i++, kappa++) {
            expandMask(sp, rhoprime, kappa, maskBuf, y, i * N2);
          }
          zNtt.set(y);
          for (let i = 0; i < L; i++)
            nttForward2(zNtt, i * N2);
          for (let i = 0, w1PackOff = CRH_BYTES; i < K; i++, w1PackOff += W1_POLY_BYTES) {
            const wOff = i * N2;
            matRowMul(w, wOff, A, i * L * N2, zNtt);
            nttInverse2(w, wOff);
            highBitsAndPackW1(w, wOff, w1, cTildeIn, w1PackOff);
          }
          shake256Fixed(sp, cTildeIn, null, null, cTilde);
          sampleInBall(sp, cTilde, TAU, cHat);
          nttForward2(cHat, 0);
          for (let i = 0; i < L; i++) {
            const zOff = i * N2;
            mulNTTInto(tmp, s1Hat, zOff, cHat);
            nttInverse2(tmp, 0);
            polyCenter(tmp);
            for (let c = 0; c < N2; c++)
              zOut[zOff + c] = tmp[c] + y[zOff + c] | 0;
            if (polyChknormCentered(zOut, zOff, GAMMA1 - BETA))
              continue main_loop;
          }
          for (let i = 0; i < K; i++) {
            const rOff = i * N2;
            mulNTTInto(tmp, s2Hat, rOff, cHat);
            nttInverse2(tmp, 0);
            lowBitsSub(r0All, rOff, w, tmp);
            if (polyChknormCentered(r0All, rOff, GAMMA2 - BETA))
              continue main_loop;
          }
          let cnt = 0;
          hintBuf.fill(0);
          for (let i = 0; i < K; i++) {
            const hOff = i * N2;
            mulNTTInto(tmp, t0Hat, hOff, cHat);
            nttInverse2(tmp, 0);
            polyCenter(tmp);
            if (polyChknormCentered(tmp, 0, GAMMA2))
              continue main_loop;
            for (let c = 0; c < N2; c++) {
              const zSigned = r0All[hOff + c] + tmp[c] | 0;
              if (zSigned > GAMMA2 || zSigned < -GAMMA2 || zSigned === -GAMMA2 && w1[hOff + c] !== 0) {
                if (cnt >= OMEGA)
                  continue main_loop;
                hintBuf[cnt++] = c;
              }
            }
            hintBuf[OMEGA + i] = cnt;
          }
          const res = new Uint8Array(SIG_LEN);
          res.set(cTilde, 0);
          let sigOff = C_TILDE_BYTES;
          for (let i = 0; i < L; i++, sigOff += Z_POLY_BYTES)
            packZ(res, sigOff, zOut, i * N2);
          res.set(hintBuf, sigOff);
          return res;
        }
      } finally {
        cleanBytes(sp.st, A, s1Hat, s2Hat, t0Hat, rhoprime, maskBuf, y, zNtt, w, w1, cTildeIn, cTilde, cHat, zOut, tmp, r0All, hintBuf);
        if (ownRnd)
          cleanBytes(rnd);
        if (!externalMu)
          cleanBytes(mu);
      }
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateInternalOpts(opts2, INTERNAL_VER_OPT_KEYS);
      const { externalMu = false } = opts2;
      if (externalMu)
        abytesDoc(msg, CRH_BYTES, "mu");
      else
        abytesDoc(msg, void 0, "msg");
      abytesDoc(publicKey, PK_LEN, "publicKey");
      abytesDoc(sig, SIG_LEN, "signature");
      const sigCopy = copyBytes(sig);
      const cTilde = sigCopy.subarray(0, C_TILDE_BYTES);
      const hintOff = C_TILDE_BYTES + L * Z_POLY_BYTES;
      let prevK = 0;
      for (let i = 0; i < K; i++) {
        const ki = sigCopy[hintOff + OMEGA + i];
        if (ki < prevK || ki > OMEGA)
          return false;
        for (let j = prevK + 1; j < ki; j++) {
          if (sigCopy[hintOff + j] <= sigCopy[hintOff + j - 1])
            return false;
        }
        prevK = ki;
      }
      for (let j = prevK; j < OMEGA; j++)
        if (sigCopy[hintOff + j] !== 0)
          return false;
      const z = new Int32Array(L * N2);
      for (let i = 0; i < L; i++) {
        unpackZ(z, i * N2, sigCopy, C_TILDE_BYTES + i * Z_POLY_BYTES);
        if (polyChknormCentered(z, i * N2, GAMMA1 - BETA))
          return false;
        nttForward2(z, i * N2);
      }
      const sp = newSponge2();
      const rho = publicKey.subarray(0, 32);
      const tr = new Uint8Array(TR_BYTES);
      shake256Fixed(sp, publicKey, null, null, tr);
      const mu = externalMu ? msg : new Uint8Array(CRH_BYTES);
      if (!externalMu)
        shake256Fixed(sp, tr, msg, null, mu);
      const cHat = new Int32Array(N2);
      sampleInBall(sp, cTilde, TAU, cHat);
      nttForward2(cHat, 0);
      const c2In = new Uint8Array(CRH_BYTES + K * W1_POLY_BYTES);
      c2In.set(mu, 0);
      const acc = new Float64Array(N2);
      const wApprox = new Int32Array(N2);
      const t1Poly = new Int32Array(N2);
      const hRow = new Uint8Array(N2);
      for (let i = 0, hStart = 0, w1PackOff = CRH_BYTES; i < K; i++, w1PackOff += W1_POLY_BYTES) {
        unpackT1(t1Poly, publicKey, 32 + i * 320);
        for (let c = 0; c < N2; c++)
          t1Poly[c] <<= D;
        nttForward2(t1Poly, 0);
        acc.fill(0);
        for (let j = 0; j < L; j++)
          expandPolyAMAC(sp, rho, j, i, acc, z, j * N2);
        for (let c = 0; c < N2; c++) {
          const ti = t1Poly[c];
          const ci = cHat[c];
          const ct = Math.imul(ti, ci) - Math.imul(ti * ci * INV_Q | 0, Q2) | 0;
          const sum = acc[c] - ct;
          wApprox[c] = sum - (sum * INV_Q | 0) * Q2 | 0;
        }
        nttInverse2(wApprox, 0);
        const hEnd = sigCopy[hintOff + OMEGA + i];
        for (let j = hStart; j < hEnd; j++)
          hRow[sigCopy[hintOff + j]] = 1;
        useHintAndPackW1(wApprox, hRow, c2In, w1PackOff);
        for (let j = hStart; j < hEnd; j++)
          hRow[sigCopy[hintOff + j]] = 0;
        hStart = hEnd;
      }
      const c2 = new Uint8Array(C_TILDE_BYTES);
      shake256Fixed(sp, c2In, null, null, c2);
      return equalBytes(cTilde, c2);
    }
  });
  return Object.freeze({
    info: Object.freeze({ type: "ml-dsa" }),
    internal,
    securityLevel,
    keygen: internal.keygen,
    lengths: internal.lengths,
    getPublicKey: internal.getPublicKey,
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2);
      const M = getMessage(msg, opts2.context);
      const res = internal.sign(M, secretKey, {
        extraEntropy: opts2.extraEntropy,
        externalMu: false
      });
      cleanBytes(M);
      return res;
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateVerOpts(opts2);
      abytesDoc(sig, void 0, "signature");
      return internal.verify(sig, getMessage(msg, opts2.context), publicKey, { externalMu: false });
    },
    prehash: (hash) => {
      checkHash(hash, securityLevel);
      const rawHash = hash;
      return Object.freeze({
        info: Object.freeze({ type: "hashml-dsa" }),
        securityLevel,
        lengths: internal.lengths,
        keygen: internal.keygen,
        getPublicKey: internal.getPublicKey,
        sign: (msg, secretKey, opts2 = {}) => {
          opts2 = validateSigOpts(opts2);
          const M = getMessagePrehash(rawHash, msg, opts2.context);
          const res = internal.sign(M, secretKey, {
            extraEntropy: opts2.extraEntropy,
            externalMu: false
          });
          cleanBytes(M);
          return res;
        },
        verify: (sig, msg, publicKey, opts2 = {}) => {
          opts2 = validateVerOpts(opts2);
          abytesDoc(sig, void 0, "signature");
          return internal.verify(sig, getMessagePrehash(rawHash, msg, opts2.context), publicKey, {
            externalMu: false
          });
        }
      });
    }
  });
}
var ml_dsa87 = /* @__PURE__ */ (() => getDilithium({
  ...PARAMS2[5],
  CRH_BYTES: 64,
  TR_BYTES: 64,
  C_TILDE_BYTES: 64,
  securityLevel: 256
}))();

// PQC-Migration-Pipeline-Sovereign/node_modules/@noble/post-quantum/slh-dsa.js
var INTERNAL_SIG_OPT_KEYS2 = /* @__PURE__ */ Object.freeze(["extraEntropy"]);
var INTERNAL_VER_OPT_KEYS2 = /* @__PURE__ */ Object.freeze([]);
var PARAMS3 = /* @__PURE__ */ (() => Object.freeze({
  "128f": Object.freeze({ W: 16, N: 16, H: 66, D: 22, K: 33, A: 6, securityLevel: 128 }),
  "128s": Object.freeze({ W: 16, N: 16, H: 63, D: 7, K: 14, A: 12, securityLevel: 128 }),
  "192f": Object.freeze({ W: 16, N: 24, H: 66, D: 22, K: 33, A: 8, securityLevel: 192 }),
  "192s": Object.freeze({ W: 16, N: 24, H: 63, D: 7, K: 17, A: 14, securityLevel: 192 }),
  "256f": Object.freeze({ W: 16, N: 32, H: 68, D: 17, K: 35, A: 9, securityLevel: 256 }),
  "256s": Object.freeze({ W: 16, N: 32, H: 64, D: 8, K: 22, A: 14, securityLevel: 256 })
}))();
var AddressType = {
  WOTS: 0,
  WOTSPK: 1,
  HASHTREE: 2,
  FORSTREE: 3,
  FORSPK: 4,
  WOTSPRF: 5,
  FORSPRF: 6
};
var base2b = (outLen, b) => {
  const mask = getMask(b);
  return (bytes) => {
    const baseB = new Uint32Array(outLen);
    for (let out = 0, pos = 0, bits = 0, total = 0; out < outLen; out++) {
      while (bits < b) {
        total = total << 8 | bytes[pos++];
        bits += 8;
      }
      bits -= b;
      baseB[out] = total >>> bits & mask;
    }
    return baseB;
  };
};
var _1n = /* @__PURE__ */ BigInt(1);
var _8n = /* @__PURE__ */ BigInt(8);
var _0xffn = /* @__PURE__ */ BigInt(255);
function getMaskBig(bits) {
  return (_1n << BigInt(bits)) - _1n;
}
function bytesToBigIntBE(bytes, off, len) {
  let n = BigInt(0);
  for (let i = 0; i < len; i++)
    n = n << _8n | BigInt(bytes[off + i]);
  return n;
}
function copyN(dst, dstOff, src, srcOff, n) {
  for (let i = 0; i < n; i++)
    dst[dstOff + i] = src[srcOff + i];
}
function gen(opts, hashOpts_) {
  const hashOpts = hashOpts_;
  const { N: N3, W, H, D: D2, K, A, securityLevel } = opts;
  const getContext = hashOpts.getContext(opts);
  if (W !== 16)
    throw new Error("Unsupported Winternitz parameter");
  const WOTS_LOGW = 4;
  const WOTS_LEN1 = 8 * N3 / WOTS_LOGW;
  const WOTS_LEN2 = 3;
  const TREE_HEIGHT = Math.floor(H / D2);
  const WOTS_LEN = WOTS_LEN1 + WOTS_LEN2;
  const WOTS_BYTES = WOTS_LEN * N3;
  const AUTH_BYTES = TREE_HEIGHT * N3;
  const FORS_TREE_BYTES = (A + 1) * N3;
  const FORS_BYTES = K * FORS_TREE_BYTES;
  const HT_LAYER_BYTES = WOTS_BYTES + AUTH_BYTES;
  const SIG_LEN = N3 + FORS_BYTES + D2 * HT_LAYER_BYTES;
  const PK_LEN = 2 * N3;
  const SK_LEN = 4 * N3;
  const SEED_LEN = 3 * N3;
  const isComp = hashOpts.isCompressed;
  const ADDR_BYTES = isComp ? 22 : 32;
  const OFFSET_LAYER = isComp ? 0 : 3;
  const OFFSET_TREE = isComp ? 1 : 8;
  const OFFSET_TYPE = isComp ? 9 : 19;
  const OFFSET_KP_ADDR2 = isComp ? 12 : 22;
  const OFFSET_KP_ADDR1 = isComp ? 13 : 23;
  const OFFSET_CHAIN_ADDR = isComp ? 17 : 27;
  const OFFSET_TREE_INDEX = isComp ? 18 : 28;
  const OFFSET_HASH_ADDR = isComp ? 21 : 31;
  const SUBTREE_LEN = OFFSET_TREE + 8;
  const WIDE_KP = TREE_HEIGHT > 8;
  const setTree = (addr, tree) => {
    let t = tree;
    for (let i = 7; i >= 0; i--, t >>= _8n)
      addr[OFFSET_TREE + i] = Number(t & _0xffn);
  };
  const setIndex = (addr, index) => {
    addr[OFFSET_TREE_INDEX] = index >>> 24;
    addr[OFFSET_TREE_INDEX + 1] = index >>> 16;
    addr[OFFSET_TREE_INDEX + 2] = index >>> 8;
    addr[OFFSET_TREE_INDEX + 3] = index;
  };
  const setKeypair = (addr, kp) => {
    addr[OFFSET_KP_ADDR1] = kp;
    if (WIDE_KP)
      addr[OFFSET_KP_ADDR2] = kp >>> 8;
  };
  const copySubtree = (dst, src) => {
    for (let i = 0; i < SUBTREE_LEN; i++)
      dst[i] = src[i];
  };
  const copyKeypairAddr = (dst, src) => {
    copySubtree(dst, src);
    dst[OFFSET_KP_ADDR1] = src[OFFSET_KP_ADDR1];
    if (WIDE_KP)
      dst[OFFSET_KP_ADDR2] = src[OFFSET_KP_ADDR2];
  };
  const chainLengthsInto = (msg, out) => {
    let csum = 0;
    for (let i = 0, p = 0; i < N3; i++) {
      const b = msg[i];
      const hi = b >>> 4;
      const lo = b & 15;
      out[p++] = hi;
      out[p++] = lo;
      csum += 30 - hi - lo;
    }
    out[WOTS_LEN1] = csum >>> 8 & 15;
    out[WOTS_LEN1 + 1] = csum >>> 4 & 15;
    out[WOTS_LEN1 + 2] = csum & 15;
  };
  const messageToIndices = base2b(K, A);
  const TREE_BITS = TREE_HEIGHT * (D2 - 1);
  const LEAF_BITS = TREE_HEIGHT;
  const MD_BYTES = Math.ceil(A * K / 8);
  const TREE_BYTES = Math.ceil(TREE_BITS / 8);
  const LEAF_BYTES = Math.ceil(TREE_HEIGHT / 8);
  const HASH_MSG_LEN = MD_BYTES + TREE_BYTES + LEAF_BYTES;
  const TREE_MASK = getMaskBig(TREE_BITS);
  const LEAF_MASK = getMask(LEAF_BITS);
  const TREE_HEIGHT_BIG = BigInt(TREE_HEIGHT);
  const hashMessage = (R, pk, msg, context) => {
    const digest = context.Hmsg(R, pk, msg, HASH_MSG_LEN);
    const md = digest.subarray(0, MD_BYTES);
    const tree = bytesToBigIntBE(digest, MD_BYTES, TREE_BYTES) & TREE_MASK;
    const leafIdx = Number(bytesToBigIntBE(digest, MD_BYTES + TREE_BYTES, LEAF_BYTES)) & LEAF_MASK;
    return { tree, leafIdx, md };
  };
  const forsTreehash = (context, leafIdx, idxOffset, treeAddr, leafAddr, stack, current, authOut, authOff, rootOut, rootOff) => {
    const maxIdx = (1 << A) - 1;
    const forsLeafInto = context.forsLeafInto;
    const thash2Into = context.thash2Into;
    for (let idx = 0; ; idx++) {
      const addrOffset = idx + idxOffset;
      setIndex(leafAddr, addrOffset);
      if (forsLeafInto) {
        forsLeafInto(current, N3, leafAddr);
      } else {
        leafAddr[OFFSET_TYPE] = AddressType.FORSPRF;
        const prf = context.PRFaddr(leafAddr);
        leafAddr[OFFSET_TYPE] = AddressType.FORSTREE;
        copyN(current, N3, context.thash1(prf, leafAddr), 0, N3);
      }
      let h = 0;
      for (let i = idx, o = idxOffset, l = leafIdx; ; h++, i >>>= 1, l >>>= 1, o >>>= 1) {
        if (h === A) {
          copyN(rootOut, rootOff, current, N3, N3);
          return;
        }
        if ((i ^ l) === 1)
          copyN(authOut, authOff + h * N3, current, N3, N3);
        if ((i & 1) === 0 && idx < maxIdx)
          break;
        treeAddr[OFFSET_CHAIN_ADDR] = h + 1;
        setIndex(treeAddr, (i >> 1) + (o >> 1));
        copyN(current, 0, stack, h * N3, N3);
        if (thash2Into)
          thash2Into(current, N3, current, treeAddr);
        else
          copyN(current, N3, context.thashN(2, current, treeAddr), 0, N3);
      }
      copyN(stack, h * N3, current, N3, N3);
    }
  };
  const merkleSign = (context, wotsAddr, treeAddr, leafIdx, wotsSteps, wotsPk, stack, current, leafAddr, pkAddr, sigWotsOut, sigWotsOff, authOut, authOff, rootOut, rootOff) => {
    treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
    leafAddr.fill(0);
    copySubtree(leafAddr, wotsAddr);
    pkAddr.fill(0);
    copySubtree(pkAddr, wotsAddr);
    pkAddr[OFFSET_TYPE] = AddressType.WOTSPK;
    const maxIdx = (1 << TREE_HEIGHT) - 1;
    const wotsChainGen = context.wotsChainGen;
    const thash2Into = context.thash2Into;
    for (let idx = 0; ; idx++) {
      const isTarget = idx === leafIdx && sigWotsOut !== null && wotsSteps !== null;
      setKeypair(leafAddr, idx);
      setKeypair(pkAddr, idx);
      if (wotsChainGen) {
        for (let i = 0; i < WOTS_LEN; i++) {
          leafAddr[OFFSET_CHAIN_ADDR] = i;
          wotsChainGen(wotsPk, i * N3, isTarget ? sigWotsOut : null, sigWotsOff + i * N3, leafAddr, isTarget ? wotsSteps[i] : -1);
        }
      } else {
        for (let i = 0; i < WOTS_LEN; i++) {
          const wotsK = isTarget ? wotsSteps[i] : -1;
          const pkOff = i * N3;
          const pk = wotsPk.subarray(pkOff, pkOff + N3);
          leafAddr[OFFSET_CHAIN_ADDR] = i;
          leafAddr[OFFSET_HASH_ADDR] = 0;
          leafAddr[OFFSET_TYPE] = AddressType.WOTSPRF;
          pk.set(context.PRFaddr(leafAddr));
          leafAddr[OFFSET_TYPE] = AddressType.WOTS;
          for (let k = 0; ; k++) {
            if (k === wotsK)
              copyN(sigWotsOut, sigWotsOff + pkOff, pk, 0, N3);
            if (k === W - 1)
              break;
            leafAddr[OFFSET_HASH_ADDR] = k;
            pk.set(context.thash1(pk, leafAddr));
          }
        }
      }
      copyN(current, N3, context.thashN(WOTS_LEN, wotsPk, pkAddr), 0, N3);
      let h = 0;
      for (let i = idx, l = leafIdx; ; h++, i >>>= 1, l >>>= 1) {
        if (h === TREE_HEIGHT) {
          copyN(rootOut, rootOff, current, N3, N3);
          return;
        }
        if (authOut !== null && (i ^ l) === 1)
          copyN(authOut, authOff + h * N3, current, N3, N3);
        if ((i & 1) === 0 && idx < maxIdx)
          break;
        treeAddr[OFFSET_CHAIN_ADDR] = h + 1;
        setIndex(treeAddr, i >> 1);
        copyN(current, 0, stack, h * N3, N3);
        if (thash2Into)
          thash2Into(current, N3, current, treeAddr);
        else
          copyN(current, N3, context.thashN(2, current, treeAddr), 0, N3);
      }
      copyN(stack, h * N3, current, N3, N3);
    }
  };
  const computeRootInto = (leaf, leafOff, leafIdx, idxOffset, authSrc, authOff, treeHeight, context, addr, buffer, out, outOff) => {
    const thash2Into = context.thash2Into;
    if ((leafIdx & 1) !== 0) {
      copyN(buffer, N3, leaf, leafOff, N3);
      copyN(buffer, 0, authSrc, authOff, N3);
    } else {
      copyN(buffer, 0, leaf, leafOff, N3);
      copyN(buffer, N3, authSrc, authOff, N3);
    }
    leafIdx >>>= 1;
    idxOffset >>>= 1;
    for (let i = 0; i < treeHeight - 1; i++, leafIdx >>>= 1, idxOffset >>>= 1) {
      addr[OFFSET_CHAIN_ADDR] = i + 1;
      setIndex(addr, leafIdx + idxOffset);
      const aOff = authOff + (i + 1) * N3;
      if ((leafIdx & 1) !== 0) {
        if (thash2Into)
          thash2Into(buffer, N3, buffer, addr);
        else
          copyN(buffer, N3, context.thashN(2, buffer, addr), 0, N3);
        copyN(buffer, 0, authSrc, aOff, N3);
      } else {
        if (thash2Into)
          thash2Into(buffer, 0, buffer, addr);
        else
          copyN(buffer, 0, context.thashN(2, buffer, addr), 0, N3);
        copyN(buffer, N3, authSrc, aOff, N3);
      }
    }
    addr[OFFSET_CHAIN_ADDR] = treeHeight;
    setIndex(addr, leafIdx + idxOffset);
    if (thash2Into)
      thash2Into(out, outOff, buffer, addr);
    else
      copyN(out, outOff, context.thashN(2, buffer, addr), 0, N3);
  };
  const internal = Object.freeze({
    info: Object.freeze({ type: "internal-slh-dsa" }),
    lengths: Object.freeze({
      publicKey: PK_LEN,
      secretKey: SK_LEN,
      signature: SIG_LEN,
      seed: SEED_LEN,
      signRand: N3
    }),
    keygen(seed) {
      const ownSeed = seed === void 0;
      if (!ownSeed)
        abytesDoc(seed, SEED_LEN, "seed");
      const s = ownSeed ? randomBytes2(SEED_LEN) : seed;
      const secretSeed = s.subarray(0, N3);
      const secretPRF = s.subarray(N3, 2 * N3);
      const publicSeed = s.subarray(2 * N3, SEED_LEN);
      const context = getContext(publicSeed, secretSeed);
      const topTreeAddr = new Uint8Array(ADDR_BYTES);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const leafAddr = new Uint8Array(ADDR_BYTES);
      const pkAddr = new Uint8Array(ADDR_BYTES);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const stack = new Uint8Array(AUTH_BYTES);
      const current = new Uint8Array(2 * N3);
      try {
        topTreeAddr[OFFSET_LAYER] = D2 - 1;
        wotsAddr[OFFSET_LAYER] = D2 - 1;
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(publicSeed, 0);
        merkleSign(context, wotsAddr, topTreeAddr, ~0 >>> 0, null, wotsPk, stack, current, leafAddr, pkAddr, null, 0, null, 0, publicKey, N3);
        const secretKey = new Uint8Array(SK_LEN);
        secretKey.set(secretSeed, 0);
        secretKey.set(secretPRF, N3);
        secretKey.set(publicKey, 2 * N3);
        return { publicKey, secretKey };
      } finally {
        context.clean();
        topTreeAddr.fill(0);
        wotsAddr.fill(0);
        leafAddr.fill(0);
        pkAddr.fill(0);
        wotsPk.fill(0);
        stack.fill(0);
        current.fill(0);
        if (ownSeed)
          s.fill(0);
      }
    },
    getPublicKey: (secretKey) => {
      abytesDoc(secretKey, SK_LEN, "secretKey");
      return Uint8Array.from(secretKey.subarray(2 * N3, SK_LEN));
    },
    sign: (msg, sk, opts2 = {}) => {
      opts2 = validateSigOpts(opts2, INTERNAL_SIG_OPT_KEYS2);
      abytesDoc(sk, SK_LEN, "secretKey");
      const skSeed = sk.subarray(0, N3);
      const skPRF = sk.subarray(N3, 2 * N3);
      const pk = sk.subarray(2 * N3, SK_LEN);
      const pkSeed = pk.subarray(0, N3);
      const { extraEntropy } = opts2;
      const ownRand = extraEntropy === void 0;
      const random = extraEntropy === false ? pkSeed : ownRand ? randomBytes2(N3) : abytesDoc(extraEntropy, N3);
      const context = getContext(pkSeed, skSeed);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const forsLeaf = new Uint8Array(ADDR_BYTES);
      const forsTreeAddr = new Uint8Array(ADDR_BYTES);
      const forsPkAddr = new Uint8Array(ADDR_BYTES);
      const treeAddr = new Uint8Array(ADDR_BYTES);
      const leafAddr = new Uint8Array(ADDR_BYTES);
      const pkAddr = new Uint8Array(ADDR_BYTES);
      const forsRoots = new Uint8Array(K * N3);
      const forsStack = new Uint8Array(A * N3);
      const htStack = new Uint8Array(AUTH_BYTES);
      const current = new Uint8Array(2 * N3);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const wotsSteps = new Uint32Array(WOTS_LEN);
      const root = new Uint8Array(N3);
      let indices;
      let R;
      try {
        const SIG = new Uint8Array(SIG_LEN);
        R = context.PRFmsg(skPRF, random, msg);
        SIG.set(R, 0);
        let { tree, leafIdx, md } = hashMessage(R, pk, msg, context);
        wotsAddr[OFFSET_TYPE] = AddressType.WOTS;
        setTree(wotsAddr, tree);
        setKeypair(wotsAddr, leafIdx);
        copyKeypairAddr(forsLeaf, wotsAddr);
        copyKeypairAddr(forsTreeAddr, wotsAddr);
        indices = messageToIndices(md);
        let sigOff = N3;
        const prfInto = context.prfInto;
        for (let i = 0; i < K; i++) {
          const idxOffset = i << A;
          forsTreeAddr[OFFSET_TYPE] = AddressType.FORSPRF;
          forsTreeAddr[OFFSET_CHAIN_ADDR] = 0;
          setIndex(forsTreeAddr, indices[i] + idxOffset);
          if (prfInto)
            prfInto(SIG, sigOff, forsTreeAddr);
          else
            copyN(SIG, sigOff, context.PRFaddr(forsTreeAddr), 0, N3);
          sigOff += N3;
          forsTreeAddr[OFFSET_TYPE] = AddressType.FORSTREE;
          forsTreehash(context, indices[i], idxOffset, forsTreeAddr, forsLeaf, forsStack, current, SIG, sigOff, forsRoots, i * N3);
          sigOff += A * N3;
        }
        copyKeypairAddr(forsPkAddr, wotsAddr);
        forsPkAddr[OFFSET_TYPE] = AddressType.FORSPK;
        root.set(context.thashN(K, forsRoots, forsPkAddr));
        treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
        for (let i = 0; i < D2; i++, tree >>= TREE_HEIGHT_BIG) {
          treeAddr[OFFSET_LAYER] = i;
          setTree(treeAddr, tree);
          copySubtree(wotsAddr, treeAddr);
          setKeypair(wotsAddr, leafIdx);
          chainLengthsInto(root, wotsSteps);
          merkleSign(context, wotsAddr, treeAddr, leafIdx, wotsSteps, wotsPk, htStack, current, leafAddr, pkAddr, SIG, sigOff, SIG, sigOff + WOTS_BYTES, root, 0);
          sigOff += HT_LAYER_BYTES;
          leafIdx = Number(tree & BigInt(LEAF_MASK));
        }
        return SIG;
      } finally {
        context.clean();
        if (R !== void 0)
          R.fill(0);
        if (ownRand)
          random.fill(0);
        if (indices !== void 0)
          indices.fill(0);
        wotsAddr.fill(0);
        forsLeaf.fill(0);
        forsTreeAddr.fill(0);
        forsPkAddr.fill(0);
        treeAddr.fill(0);
        leafAddr.fill(0);
        pkAddr.fill(0);
        forsRoots.fill(0);
        forsStack.fill(0);
        htStack.fill(0);
        current.fill(0);
        wotsPk.fill(0);
        wotsSteps.fill(0);
        root.fill(0);
      }
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      validateVerOpts(opts2, INTERNAL_VER_OPT_KEYS2);
      abytesDoc(publicKey, PK_LEN, "publicKey");
      abytesDoc(sig, SIG_LEN, "signature");
      const pkSeed = publicKey.subarray(0, N3);
      const pubRoot = publicKey.subarray(N3, PK_LEN);
      const context = getContext(pkSeed);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const forsTreeAddr = new Uint8Array(ADDR_BYTES);
      const forsPkAddr = new Uint8Array(ADDR_BYTES);
      const treeAddr = new Uint8Array(ADDR_BYTES);
      const wotsPkAddr = new Uint8Array(ADDR_BYTES);
      const forsRoots = new Uint8Array(K * N3);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const wotsSteps = new Uint32Array(WOTS_LEN);
      const buffer = new Uint8Array(2 * N3);
      const leafBuf = new Uint8Array(N3);
      const root = new Uint8Array(N3);
      try {
        const random = sig.subarray(0, N3);
        let { tree, leafIdx, md } = hashMessage(random, publicKey, msg, context);
        wotsAddr[OFFSET_TYPE] = AddressType.WOTS;
        setTree(wotsAddr, tree);
        setKeypair(wotsAddr, leafIdx);
        copyKeypairAddr(forsTreeAddr, wotsAddr);
        forsTreeAddr[OFFSET_TYPE] = AddressType.FORSTREE;
        const indices = messageToIndices(md);
        const thash1Into = context.thash1Into;
        let sigOff = N3;
        for (let i = 0; i < K; i++) {
          const idxOffset = i << A;
          forsTreeAddr[OFFSET_CHAIN_ADDR] = 0;
          setIndex(forsTreeAddr, indices[i] + idxOffset);
          if (thash1Into)
            thash1Into(leafBuf, 0, sig, sigOff, forsTreeAddr);
          else
            copyN(leafBuf, 0, context.thash1(sig.subarray(sigOff, sigOff + N3), forsTreeAddr), 0, N3);
          sigOff += N3;
          computeRootInto(leafBuf, 0, indices[i], idxOffset, sig, sigOff, A, context, forsTreeAddr, buffer, forsRoots, i * N3);
          sigOff += A * N3;
        }
        copyKeypairAddr(forsPkAddr, wotsAddr);
        forsPkAddr[OFFSET_TYPE] = AddressType.FORSPK;
        root.set(context.thashN(K, forsRoots, forsPkAddr));
        treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
        wotsPkAddr[OFFSET_TYPE] = AddressType.WOTSPK;
        const wotsChainVer = context.wotsChainVer;
        for (let i = 0; i < D2; i++, tree >>= TREE_HEIGHT_BIG) {
          treeAddr[OFFSET_LAYER] = i;
          setTree(treeAddr, tree);
          copySubtree(wotsAddr, treeAddr);
          setKeypair(wotsAddr, leafIdx);
          copyKeypairAddr(wotsPkAddr, wotsAddr);
          chainLengthsInto(root, wotsSteps);
          if (wotsChainVer) {
            for (let j = 0; j < WOTS_LEN; j++) {
              wotsAddr[OFFSET_CHAIN_ADDR] = j;
              wotsChainVer(wotsPk, j * N3, sig, sigOff + j * N3, wotsAddr, wotsSteps[j]);
            }
          } else {
            for (let j = 0; j < WOTS_LEN; j++) {
              wotsAddr[OFFSET_CHAIN_ADDR] = j;
              const start = wotsSteps[j];
              const pkOff = j * N3;
              const out = wotsPk.subarray(pkOff, pkOff + N3);
              copyN(wotsPk, pkOff, sig, sigOff + pkOff, N3);
              for (let k = start; k < W - 1; k++) {
                wotsAddr[OFFSET_HASH_ADDR] = k;
                out.set(context.thash1(out, wotsAddr));
              }
            }
          }
          sigOff += WOTS_BYTES;
          leafBuf.set(context.thashN(WOTS_LEN, wotsPk, wotsPkAddr));
          computeRootInto(leafBuf, 0, leafIdx, 0, sig, sigOff, TREE_HEIGHT, context, treeAddr, buffer, root, 0);
          sigOff += AUTH_BYTES;
          leafIdx = Number(tree & BigInt(LEAF_MASK));
        }
        return equalBytes(root, pubRoot);
      } finally {
        context.clean();
      }
    }
  });
  return Object.freeze({
    info: Object.freeze({ type: "slh-dsa" }),
    internal,
    securityLevel,
    lengths: internal.lengths,
    keygen: internal.keygen,
    getPublicKey: internal.getPublicKey,
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2);
      const M = getMessage(msg, opts2.context);
      const res = internal.sign(M, secretKey, { extraEntropy: opts2.extraEntropy });
      cleanBytes(M);
      return res;
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateVerOpts(opts2);
      return internal.verify(sig, getMessage(msg, opts2.context), publicKey);
    },
    prehash: (hash) => {
      checkHash(hash, securityLevel);
      const rawHash = hash;
      return Object.freeze({
        info: Object.freeze({ type: "hashslh-dsa" }),
        lengths: internal.lengths,
        keygen: internal.keygen,
        getPublicKey: internal.getPublicKey,
        sign: (msg, secretKey, opts2 = {}) => {
          opts2 = validateSigOpts(opts2);
          const M = getMessagePrehash(rawHash, msg, opts2.context);
          const res = internal.sign(M, secretKey, { extraEntropy: opts2.extraEntropy });
          cleanBytes(M);
          return res;
        },
        verify: (sig, msg, publicKey, opts2 = {}) => {
          opts2 = validateVerOpts(opts2);
          return internal.verify(sig, getMessagePrehash(rawHash, msg, opts2.context), publicKey);
        }
      });
    }
  });
}
var genShake2 = () => (opts) => (pubSeed, skSeed) => {
  const { N: N3 } = opts;
  const h0 = shake256.create({}).update(pubSeed);
  const h0tmp = h0.clone();
  const st = new Uint8Array(200);
  const st32 = new Uint32Array(st.buffer);
  const thashOut = new Uint8Array(N3);
  const prfOut = new Uint8Array(N3);
  const chainBuf = new Uint8Array(N3);
  const off1 = N3 + 32;
  const pad1 = off1 + N3;
  const pad2 = off1 + 2 * N3;
  const permute3 = () => {
    swap32IfBE(st32);
    keccakP(st32);
    swap32IfBE(st32);
  };
  const hash1Block = (addr, inp, inpOff) => {
    st32.fill(0);
    for (let i = 0; i < N3; i++)
      st[i] = pubSeed[i];
    for (let i = 0; i < 32; i++)
      st[N3 + i] = addr[i];
    for (let i = 0; i < N3; i++)
      st[off1 + i] = inp[inpOff + i];
    st[pad1] = 31;
    st[135] = 128;
    permute3();
  };
  const thash = (blocks, input, addr) => {
    const len = blocks * N3;
    if (blocks === 1) {
      hash1Block(addr, input, 0);
      copyN(thashOut, 0, st, 0, N3);
      return thashOut;
    }
    if (blocks === 2) {
      st32.fill(0);
      for (let i = 0; i < N3; i++)
        st[i] = pubSeed[i];
      for (let i = 0; i < 32; i++)
        st[N3 + i] = addr[i];
      const n2 = N3 << 1;
      for (let i = 0; i < n2; i++)
        st[off1 + i] = input[i];
      st[pad2] = 31;
      st[135] = 128;
      permute3();
      copyN(thashOut, 0, st, 0, N3);
      return thashOut;
    }
    h0._cloneInto(h0tmp).update(addr).update(input.length === len ? input : input.subarray(0, len)).xofInto(thashOut);
    return thashOut;
  };
  return {
    PRFaddr: (addr) => {
      if (!skSeed)
        throw new Error("no sk seed");
      hash1Block(addr, skSeed, 0);
      copyN(prfOut, 0, st, 0, N3);
      return prfOut;
    },
    prfInto: (out, outOff, addr) => {
      if (!skSeed)
        throw new Error("no sk seed");
      hash1Block(addr, skSeed, 0);
      copyN(out, outOff, st, 0, N3);
    },
    PRFmsg: (skPRF, random, msg) => {
      return shake256.create({}).update(skPRF).update(random).update(msg).digest().subarray(0, N3);
    },
    Hmsg: (R, pk, m, outLen) => {
      return shake256.create({}).update(R.subarray(0, N3)).update(pk).update(m).xof(outLen);
    },
    thash1: thash.bind(null, 1),
    thashN: thash,
    thash1Into: (out, outOff, inp, inpOff, addr) => {
      hash1Block(addr, inp, inpOff);
      copyN(out, outOff, st, 0, N3);
    },
    thash2Into: (out, outOff, inp, addr) => {
      st32.fill(0);
      for (let i = 0; i < N3; i++)
        st[i] = pubSeed[i];
      for (let i = 0; i < 32; i++)
        st[N3 + i] = addr[i];
      const n2 = N3 << 1;
      for (let i = 0; i < n2; i++)
        st[off1 + i] = inp[i];
      st[pad2] = 31;
      st[135] = 128;
      permute3();
      copyN(out, outOff, st, 0, N3);
    },
    forsLeafInto: (out, outOff, addr) => {
      if (!skSeed)
        throw new Error("no sk seed");
      addr[19] = AddressType.FORSPRF;
      hash1Block(addr, skSeed, 0);
      copyN(chainBuf, 0, st, 0, N3);
      addr[19] = AddressType.FORSTREE;
      hash1Block(addr, chainBuf, 0);
      copyN(out, outOff, st, 0, N3);
    },
    wotsChainGen: (pkOut, pkOff, sigOut, sigOff, addr, sigStep) => {
      if (!skSeed)
        throw new Error("no sk seed");
      addr[31] = 0;
      addr[19] = AddressType.WOTSPRF;
      hash1Block(addr, skSeed, 0);
      copyN(chainBuf, 0, st, 0, N3);
      addr[19] = AddressType.WOTS;
      if (sigStep === 0)
        copyN(sigOut, sigOff, chainBuf, 0, N3);
      for (let k = 0; k < 15; k++) {
        addr[31] = k;
        hash1Block(addr, chainBuf, 0);
        copyN(chainBuf, 0, st, 0, N3);
        if (k + 1 === sigStep)
          copyN(sigOut, sigOff, chainBuf, 0, N3);
      }
      copyN(pkOut, pkOff, chainBuf, 0, N3);
    },
    wotsChainVer: (pkOut, pkOff, sigIn, sigOff, addr, start) => {
      copyN(chainBuf, 0, sigIn, sigOff, N3);
      for (let k = start; k < 15; k++) {
        addr[31] = k;
        hash1Block(addr, chainBuf, 0);
        copyN(chainBuf, 0, st, 0, N3);
      }
      copyN(pkOut, pkOff, chainBuf, 0, N3);
    },
    clean: () => {
      h0.destroy();
      h0tmp.destroy();
      st.fill(0);
      thashOut.fill(0);
      prfOut.fill(0);
      chainBuf.fill(0);
    }
  };
};
var SHAKE_SIMPLE = /* @__PURE__ */ (() => ({ isCompressed: false, getContext: genShake2() }))();
var slh_dsa_shake_256s = /* @__PURE__ */ (() => gen(PARAMS3["256s"], SHAKE_SIMPLE))();

// PQC-Migration-Pipeline-Sovereign/packages/syzygy-telco-5g-rpki-verify/src/pqc.mjs
var ML_KEM_1024_PK_BYTES = 1568;
var ML_KEM_1024_CT_BYTES = 1568;
var ML_DSA_87_PK_BYTES = 2592;
var ML_DSA_87_SIG_BYTES = 4627;
var SLH_DSA_256S_PK_BYTES = 64;
var SLH_DSA_256S_SIG_BYTES = 29792;
function canonicalizeJson(value) {
  if (value === null) return "null";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error(`Non-finite number: ${String(value)}`);
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => v === void 0 ? "null" : canonicalizeJson(v)).join(",")}]`;
  const keys = Object.keys(value).filter((k) => value[k] !== void 0).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(value[k])}`).join(",")}}`;
}
function stripAttestations(bundle) {
  if (!bundle || typeof bundle !== "object" || Array.isArray(bundle)) return {};
  const out = {};
  for (const k of Object.keys(bundle)) {
    if (k === "pqcAttestation") continue;
    out[k] = bundle[k];
  }
  return out;
}
function computeDualDigest(payload, domain = "SYZYGY-TELCO-5G-RPKI-V1") {
  const canonical = `${domain}:${canonicalizeJson(payload)}`;
  const sha512Hex = crypto2.createHash("sha512").update(canonical, "utf8").digest("hex");
  const sha3_512Hex = crypto2.createHash("sha3-512").update(canonical, "utf8").digest("hex");
  const dualCombinerHex = crypto2.createHash("sha3-512").update(`${domain}:COMBINER:${sha512Hex}:${sha3_512Hex}`, "utf8").digest("hex");
  return { domain, sha512Hex, sha3_512Hex, dualCombinerHex };
}
function timingSafeHexMatch(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (!/^[0-9a-f]{128}$/i.test(a) || !/^[0-9a-f]{128}$/i.test(b)) return false;
  const ba = Buffer.from(a.toLowerCase(), "utf8");
  const bb = Buffer.from(b.toLowerCase(), "utf8");
  return ba.length === bb.length && crypto2.timingSafeEqual(ba, bb);
}
function buildSigningTranscript(dualCombinerHex, purpose) {
  return new TextEncoder().encode(`SYZYGY-TELCO-5G-RPKI-PQC-V1:${purpose}:${String(dualCombinerHex).toLowerCase()}`);
}
var KEY_CACHE = /* @__PURE__ */ new Map();
function generateTelcoPqcKeySet(seedLabel = "SYZYGY-TELCO-CORE-KEYSET-V1") {
  if (seedLabel && KEY_CACHE.has(seedLabel)) return KEY_CACHE.get(seedLabel);
  const mlDsaSeed = seedLabel ? new Uint8Array(crypto2.createHash("sha256").update(`${seedLabel}:mldsa87`).digest()) : void 0;
  const slhSeed = seedLabel ? new Uint8Array(
    Buffer.concat([
      crypto2.createHash("sha256").update(`${seedLabel}:slh1`).digest(),
      crypto2.createHash("sha256").update(`${seedLabel}:slh2`).digest(),
      crypto2.createHash("sha256").update(`${seedLabel}:slh3`).digest()
    ])
  ) : void 0;
  const kemSeed = seedLabel ? new Uint8Array(
    Buffer.concat([
      crypto2.createHash("sha256").update(`${seedLabel}:kem1`).digest(),
      crypto2.createHash("sha256").update(`${seedLabel}:kem2`).digest()
    ])
  ) : void 0;
  const keySet = {
    mlDsa87: mlDsaSeed ? ml_dsa87.keygen(mlDsaSeed) : ml_dsa87.keygen(),
    slhDsa256s: slhSeed ? slh_dsa_shake_256s.keygen(slhSeed) : slh_dsa_shake_256s.keygen(),
    mlKem1024: kemSeed ? ml_kem1024.keygen(kemSeed) : ml_kem1024.keygen()
  };
  if (seedLabel) KEY_CACHE.set(seedLabel, keySet);
  return keySet;
}
function verifyMlDsa87Seal(dualCombinerHex, seal, purpose = "ORAN-XAPP-HI1") {
  if (!seal || typeof seal !== "object") return { valid: false, reason: "Missing ML-DSA-87 attestation object." };
  if (seal.algorithm !== "ML-DSA-87" && seal.algorithm !== "FIPS-204-ML-DSA-87") {
    return { valid: false, reason: `Unsupported ML-DSA algorithm: ${String(seal.algorithm)}` };
  }
  if (!timingSafeHexMatch(seal.signedDigestHex, dualCombinerHex)) {
    return { valid: false, reason: "ML-DSA-87 signedDigestHex does not match recomputed dualCombinerHex." };
  }
  const pkBuf = typeof seal.publicKeyBase64 === "string" ? Buffer.from(seal.publicKeyBase64.trim(), "base64") : null;
  const sigBuf = typeof seal.signatureBase64 === "string" ? Buffer.from(seal.signatureBase64.trim(), "base64") : null;
  if (!pkBuf || pkBuf.byteLength !== ML_DSA_87_PK_BYTES) {
    return { valid: false, reason: `Invalid ML-DSA-87 publicKey length: ${pkBuf ? pkBuf.byteLength : 0} (expected ${ML_DSA_87_PK_BYTES} B).` };
  }
  if (!sigBuf || sigBuf.byteLength !== ML_DSA_87_SIG_BYTES) {
    return { valid: false, reason: `Invalid ML-DSA-87 signature length: ${sigBuf ? sigBuf.byteLength : 0} (expected ${ML_DSA_87_SIG_BYTES} B).` };
  }
  try {
    const msg = buildSigningTranscript(dualCombinerHex, purpose);
    const ok = ml_dsa87.verify(new Uint8Array(sigBuf), msg, new Uint8Array(pkBuf));
    return ok ? { valid: true, reason: "FIPS 204 ML-DSA-87 verified live via @noble/post-quantum." } : { valid: false, reason: "ML-DSA-87 cryptographic signature verification FAILED." };
  } catch (err) {
    return { valid: false, reason: `ML-DSA-87 verify error: ${err instanceof Error ? err.message : String(err)}` };
  }
}
function verifySlhDsa256sSeal(dualCombinerHex, seal, purpose = "LI-RPKI-AUDIT") {
  if (!seal || typeof seal !== "object") return { valid: false, reason: "Missing SLH-DSA-SHAKE-256s archival audit seal." };
  if (seal.algorithm !== "SLH-DSA-SHAKE-256s" && seal.algorithm !== "FIPS-205-SLH-DSA-SHAKE-256s") {
    return { valid: false, reason: `Unsupported SLH-DSA algorithm: ${String(seal.algorithm)}` };
  }
  if (!timingSafeHexMatch(seal.signedDigestHex, dualCombinerHex)) {
    return { valid: false, reason: "SLH-DSA-256s signedDigestHex does not match recomputed dualCombinerHex." };
  }
  const pkBuf = typeof seal.publicKeyBase64 === "string" ? Buffer.from(seal.publicKeyBase64.trim(), "base64") : null;
  const sigBuf = typeof seal.signatureBase64 === "string" ? Buffer.from(seal.signatureBase64.trim(), "base64") : null;
  if (!pkBuf || pkBuf.byteLength !== SLH_DSA_256S_PK_BYTES) {
    return { valid: false, reason: `Invalid SLH-DSA-256s publicKey length: ${pkBuf ? pkBuf.byteLength : 0} (expected ${SLH_DSA_256S_PK_BYTES} B).` };
  }
  if (!sigBuf || sigBuf.byteLength !== SLH_DSA_256S_SIG_BYTES) {
    return { valid: false, reason: `Invalid SLH-DSA-256s signature length: ${sigBuf ? sigBuf.byteLength : 0} (expected ${SLH_DSA_256S_SIG_BYTES} B).` };
  }
  try {
    const msg = buildSigningTranscript(dualCombinerHex, purpose);
    const ok = slh_dsa_shake_256s.verify(new Uint8Array(sigBuf), msg, new Uint8Array(pkBuf));
    return ok ? { valid: true, reason: "FIPS 205 SLH-DSA-SHAKE-256s verified live via @noble/post-quantum." } : { valid: false, reason: "SLH-DSA-SHAKE-256s cryptographic signature verification FAILED." };
  } catch (err) {
    return { valid: false, reason: `SLH-DSA-256s verify error: ${err instanceof Error ? err.message : String(err)}` };
  }
}
function verifyMlKem1024Capsule(kemObj) {
  if (!kemObj || typeof kemObj !== "object") return { valid: false, reason: "Missing ML-KEM-1024 SEPP/SUCI key encapsulation." };
  if (kemObj.algorithm !== "ML-KEM-1024" && kemObj.algorithm !== "FIPS-203-ML-KEM-1024") {
    return { valid: false, reason: `Unsupported KEM algorithm: ${String(kemObj.algorithm)} (expected ML-KEM-1024).` };
  }
  const pkBuf = typeof kemObj.publicKeyBase64 === "string" ? Buffer.from(kemObj.publicKeyBase64.trim(), "base64") : null;
  const ctBuf = typeof kemObj.cipherTextBase64 === "string" ? Buffer.from(kemObj.cipherTextBase64.trim(), "base64") : null;
  if (!pkBuf || pkBuf.byteLength !== ML_KEM_1024_PK_BYTES) {
    return { valid: false, reason: `Invalid ML-KEM-1024 publicKey length: ${pkBuf ? pkBuf.byteLength : 0} (expected ${ML_KEM_1024_PK_BYTES} B).` };
  }
  if (!ctBuf || ctBuf.byteLength !== ML_KEM_1024_CT_BYTES) {
    return { valid: false, reason: `Invalid ML-KEM-1024 cipherText length: ${ctBuf ? ctBuf.byteLength : 0} (expected ${ML_KEM_1024_CT_BYTES} B).` };
  }
  try {
    const probe = ml_kem1024.encapsulate(new Uint8Array(pkBuf));
    if (probe.cipherText.length !== ML_KEM_1024_CT_BYTES || probe.sharedSecret.length !== 32) {
      return { valid: false, reason: "ML-KEM-1024 public key live encapsulation probe failed." };
    }
    return { valid: true, reason: "FIPS 203 ML-KEM-1024 public key & 1,568-byte ciphertext validated live via @noble/post-quantum." };
  } catch (err) {
    return { valid: false, reason: `ML-KEM-1024 key validation error: ${err instanceof Error ? err.message : String(err)}` };
  }
}
function signTelcoBundle(unsignedBundle, options = {}) {
  const includeSlhDsa = options.includeSlhDsa !== false;
  const keySet = options.keySet || generateTelcoPqcKeySet(options.seedLabel || "SYZYGY-TELCO-CORE-KEYSET-V1");
  const clean2 = stripAttestations(unsignedBundle);
  const digest = computeDualDigest(clean2);
  const mlMsg = buildSigningTranscript(digest.dualCombinerHex, "ORAN-XAPP-HI1");
  const mlSig = ml_dsa87.sign(mlMsg, keySet.mlDsa87.secretKey);
  const kemEnc = ml_kem1024.encapsulate(keySet.mlKem1024.publicKey);
  let slhSeal = options.precomputedSlhDsa || null;
  if (!slhSeal && includeSlhDsa) {
    const slhMsg = buildSigningTranscript(digest.dualCombinerHex, "LI-RPKI-AUDIT");
    const slhSig = slh_dsa_shake_256s.sign(slhMsg, keySet.slhDsa256s.secretKey);
    slhSeal = {
      algorithm: "SLH-DSA-SHAKE-256s",
      keyId: "syzygy-telco-slhdsa256s-2026",
      publicKeyBase64: Buffer.from(keySet.slhDsa256s.publicKey).toString("base64"),
      signatureBase64: Buffer.from(slhSig).toString("base64"),
      signedDigestHex: digest.dualCombinerHex
    };
  }
  return {
    ...clean2,
    pqcAttestation: {
      digests: digest,
      mlDsa87: {
        algorithm: "ML-DSA-87",
        keyId: "syzygy-telco-mldsa87-2026",
        publicKeyBase64: Buffer.from(keySet.mlDsa87.publicKey).toString("base64"),
        signatureBase64: Buffer.from(mlSig).toString("base64"),
        signedDigestHex: digest.dualCombinerHex
      },
      mlKem1024: {
        algorithm: "ML-KEM-1024",
        keyId: "syzygy-telco-mlkem1024-2026",
        publicKeyBase64: Buffer.from(keySet.mlKem1024.publicKey).toString("base64"),
        cipherTextBase64: Buffer.from(kemEnc.cipherText).toString("base64"),
        sharedSecretSha3_256Hex: crypto2.createHash("sha3-256").update(kemEnc.sharedSecret).digest("hex")
      },
      ...slhSeal ? { slhDsa256s: slhSeal } : {}
    }
  };
}

// PQC-Migration-Pipeline-Sovereign/packages/syzygy-telco-5g-rpki-verify/src/goldenSlhSeal.mjs
var PRECOMPUTED_GOLDEN_SLH_SEAL = Object.freeze({
  "7b53e04a39f4c01ae598c86f4c7e1b6bfd0006fd83f1e32aac7fca4e4d708d6c1d4b2cec8e93a305846fa120472b37f826274d55f03a2d6bab7b976334ad7911": {
    "algorithm": "SLH-DSA-SHAKE-256s",
    "keyId": "syzygy-telco-slhdsa256s-2026",
    "publicKeyBase64": "KFov8Ed9ZkfIFjgOovQ8Ll6q8we8NutA3IMY3zqecBP+HmPNhi9WnLpQp8p5LuEHI8bdA/IjoVZYlzCtaIjRLg==",
    "signatureBase64": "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",
    "signedDigestHex": "7b53e04a39f4c01ae598c86f4c7e1b6bfd0006fd83f1e32aac7fca4e4d708d6c1d4b2cec8e93a305846fa120472b37f826274d55f03a2d6bab7b976334ad7911"
  }
});

// PQC-Migration-Pipeline-Sovereign/packages/syzygy-telco-5g-rpki-verify/src/engines.mjs
var SUCI_HONESTY_TAG = "PRE_NORMATIVE_TR33703_PROPRIETARY_ID_12_15_HYBRID";
var WG11_LIAISON_2198_TAG = "WG11_LIAISON_2198_STUDY_READINESS";
var ASPA_DRAFT_STATUS_TAG = "IESG_CLEARED_DRAFT_34_NO_RFC_YET";
var FCC_WC24_146_NPRM_TAG = "UNADOPTED_NPRM_ADVISORY_ONLY";
var PQC_RPKI_EXPANSION_FACTOR = 4.74;
var PQC_RPKI_BASE_GIB = 1.017;
var PQC_RPKI_EXPANDED_GIB = 4.825;
function evaluateAspaValleyFreePath({
  asPath = [],
  receivedFromRole = "customer",
  // 'customer' | 'lateral_peer' | 'provider'
  aspaProvidersByAsn = {},
  roaValidOrigin = true
} = {}) {
  if (!Array.isArray(asPath) || asPath.length === 0) {
    return { valid: false, status: "INVALID", reason: "Empty or missing AS_PATH.", collapsedPath: [] };
  }
  const collapsed = [];
  let prependsDetected = false;
  for (const asn of asPath) {
    const n2 = Number(asn);
    if (!Number.isInteger(n2) || n2 <= 0) {
      return { valid: false, status: "INVALID", reason: `Invalid ASN in AS_PATH: ${String(asn)}`, collapsedPath: [] };
    }
    if (collapsed.length === 0 || collapsed[collapsed.length - 1] !== n2) {
      collapsed.push(n2);
    } else {
      prependsDetected = true;
    }
  }
  const originToLocal = [...collapsed].reverse();
  const hopRel = (customerAsn, candidateProviderAsn) => {
    const table = aspaProvidersByAsn[String(customerAsn)];
    if (!Array.isArray(table)) return "NO_ATTESTATION";
    return table.map(Number).includes(candidateProviderAsn) ? "PROVIDER_PLUS" : "NOT_PROVIDER_PLUS";
  };
  if (receivedFromRole === "customer" || receivedFromRole === "lateral_peer") {
    let hasUnknown = false;
    for (let i = 0; i < originToLocal.length - 1; i += 1) {
      const rel = hopRel(originToLocal[i], originToLocal[i + 1]);
      if (rel === "NOT_PROVIDER_PLUS") {
        return {
          valid: false,
          status: "INVALID",
          routeLeakDetected: true,
          roaValidOrigin,
          prependsDetected,
          section7_4PrependCaveat: true,
          collapsedPath: collapsed,
          reason: `ASPA INVALID valley-free route leak on ${receivedFromRole} path: AS${originToLocal[i]} does not authorize AS${originToLocal[i + 1]} as upstream provider.`
        };
      }
      if (rel === "NO_ATTESTATION") hasUnknown = true;
    }
    const status2 = !roaValidOrigin ? "INVALID" : hasUnknown ? "UNKNOWN" : "VALID";
    return {
      valid: status2 === "VALID",
      status: status2,
      routeLeakDetected: false,
      roaValidOrigin,
      prependsDetected,
      section7_4PrependCaveat: true,
      collapsedPath: collapsed,
      reason: status2 === "VALID" ? `ROV VALID & ASPA VALID valley-free ${receivedFromRole} path (${collapsed.join(" -> ")}).` : !roaValidOrigin ? "RFC 6811 ROV INVALID origin hijack detected." : "ASPA UNKNOWN: one or more hops lack an ASPA customer-to-provider attestation."
    };
  }
  const n = originToLocal.length;
  let maxUp = n - 1;
  for (let i = 0; i < n - 1; i += 1) {
    if (hopRel(originToLocal[i], originToLocal[i + 1]) === "NOT_PROVIDER_PLUS") {
      maxUp = i;
      break;
    }
  }
  let minDown = 0;
  for (let j = n - 1; j > 0; j -= 1) {
    if (hopRel(originToLocal[j], originToLocal[j - 1]) === "NOT_PROVIDER_PLUS") {
      minDown = j;
      break;
    }
  }
  if (maxUp + 1 < minDown) {
    return {
      valid: false,
      status: "INVALID",
      routeLeakDetected: true,
      roaValidOrigin,
      prependsDetected,
      section7_4PrependCaveat: true,
      collapsedPath: collapsed,
      reason: `ASPA INVALID valley detected on provider path (${collapsed.join(" -> ")}): up-ramp ends at index ${maxUp}, down-ramp starts at ${minDown}.`
    };
  }
  const status = roaValidOrigin ? "VALID" : "INVALID";
  return {
    valid: status === "VALID",
    status,
    routeLeakDetected: false,
    roaValidOrigin,
    prependsDetected,
    section7_4PrependCaveat: true,
    collapsedPath: collapsed,
    reason: status === "VALID" ? `ROV VALID & ASPA VALID valley-free provider path (${collapsed.join(" -> ")}).` : "RFC 6811 ROV INVALID origin hijack detected."
  };
}
function evaluatePqcRpkiSizing({
  rpAllocatedRamGib = 8,
  rpAllocatedDiskGib = 16,
  edgeRouterVerifiesRpkiSignatures = false,
  informationalExperimentalTagged = true
} = {}) {
  const ramOk = Number(rpAllocatedRamGib) >= PQC_RPKI_EXPANDED_GIB * 1.25;
  const diskOk = Number(rpAllocatedDiskGib) >= PQC_RPKI_EXPANDED_GIB * 2;
  const rtrOffloadOk = edgeRouterVerifiesRpkiSignatures === false;
  return {
    baseRepoGib: PQC_RPKI_BASE_GIB,
    expandedPqcRepoGib: PQC_RPKI_EXPANDED_GIB,
    expansionFactor: PQC_RPKI_EXPANSION_FACTOR,
    ramOk,
    diskOk,
    rtrOffloadOk,
    informationalExperimentalTagged: informationalExperimentalTagged === true,
    compliant: ramOk && diskOk && rtrOffloadOk && informationalExperimentalTagged === true
  };
}
function verifyTelcoBundle(bundle, options = {}) {
  const profile = String(options.profile || "all").toLowerCase();
  const strict = Boolean(options.strict);
  const selectedRules = listRulesByProfile(profile);
  if (!bundle || typeof bundle !== "object" || Array.isArray(bundle)) {
    const findings2 = selectedRules.map((r) => ({
      ruleId: r.id,
      family: r.family,
      severity: r.severity,
      title: r.title,
      basis: r.basis,
      status: "FAIL",
      evidence: "Bundle payload must be a non-null JSON object."
    }));
    return {
      ok: false,
      verdict: "TELCO_CORE_VETOED",
      packageName: PACKAGE_NAME,
      packageVersion: PACKAGE_VERSION,
      profile,
      totalRules: selectedRules.length,
      passedCount: 0,
      warningCount: 0,
      failedCount: findings2.length,
      scorePct: 0,
      digests: null,
      aspaEvaluation: null,
      pqcRpkiSizing: null,
      findings: findings2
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
  const aspaEvaluation = bgp.sampleRouteCheck && typeof bgp.sampleRouteCheck === "object" ? evaluateAspaValleyFreePath(bgp.sampleRouteCheck) : { valid: false, status: "INVALID", reason: "Missing bgpRpki.sampleRouteCheck path verification payload." };
  const pqcRpkiSizing = bgp.pqcRpkiSizing && typeof bgp.pqcRpkiSizing === "object" ? evaluatePqcRpkiSizing(bgp.pqcRpkiSizing) : { compliant: false, baseRepoGib: PQC_RPKI_BASE_GIB, expandedPqcRepoGib: PQC_RPKI_EXPANDED_GIB, expansionFactor: PQC_RPKI_EXPANSION_FACTOR };
  const evaluators = {
    "TELCO-01": () => {
      const ok2 = g5.suciHonestyTag === SUCI_HONESTY_TAG && g5.ts33501ProfileAOrBBaseline === true && g5.akaSymmetricGroverOnlyAcknowledged === true;
      return ok2 ? { status: "PASS", evidence: `3GPP TS 33.501 V20.3.0 / TR 33.703 SUCI honesty (${SUCI_HONESTY_TAG}) & symmetric 5G-AKA verified.` } : { status: "FAIL", evidence: `SUCI_HONESTY_VIOLATION: Must tag ML-KEM-1024 SUCI as ${SUCI_HONESTY_TAG} and recognize 5G-AKA as symmetric.` };
    },
    "TELCO-02": () => {
      const ok2 = g5.seppN32Rfc9954HybridPqTls13 === true && /ML-KEM-1024/i.test(String(g5.seppN32KemSuite || "")) && g5.gsmaPq05Aligned === true;
      return ok2 ? { status: "PASS", evidence: `SEPP N32-c/N32-f protected by RFC 9954 hybrid PQ-TLS 1.3 (${g5.seppN32KemSuite}, GSMA PQ.05).` } : { status: "FAIL", evidence: "SEPP N32 roaming HNDL boundary lacks RFC 9954 ML-KEM-1024 hybrid PQ-TLS 1.3." };
    },
    "TELCO-03": () => {
      const ok2 = g5.n2n3Rfc9370HybridIpsec === true && g5.n2n3AntiReplayEnabled === true;
      return ok2 ? { status: "PASS", evidence: "RFC 9370 hybrid PQ-IKEv2/IPsec with anti-replay active on N2/N3 backhaul." } : { status: "FAIL", evidence: "Missing RFC 9370 hybrid PQ-IKEv2/IPsec on N2/N3 backhaul." };
    },
    "TELCO-04": () => {
      const ok2 = g5.diameterSs7SilentDowngradeBlocked === true;
      return ok2 ? { status: "PASS", evidence: "Silent Diameter/SS7 roaming downgrade hard-blocked at SEPP border." } : { status: "FAIL", evidence: "DOWNGRADE_EXPOSURE: Silent Diameter/SS7 fallback permitted on roaming gateway." };
    },
    "TELCO-05": () => {
      const ok2 = computedDigests && timingSafeHexMatch(att.digests?.sha512Hex, computedDigests.sha512Hex) && timingSafeHexMatch(att.digests?.sha3_512Hex, computedDigests.sha3_512Hex) && timingSafeHexMatch(att.digests?.dualCombinerHex, computedDigests.dualCombinerHex);
      return ok2 ? { status: "PASS", evidence: `Dual-Family SHA-512||SHA3-512 digest verified (${computedDigests.dualCombinerHex.slice(0, 20)}...).` } : { status: "FAIL", evidence: "SHA-512||SHA3-512 payload digest missing or tampered." };
    },
    "TELCO-06": () => {
      const v = verifyMlKem1024Capsule(att.mlKem1024);
      return { status: v.valid ? "PASS" : "FAIL", evidence: v.reason };
    },
    "TELCO-07": () => {
      const ms = Number(oran.nearRtRicLoopMs);
      const ok2 = Number.isFinite(ms) && ms >= 10 && ms <= 1e3 && oran.distinguishesNearRtFromMacPhy === true;
      return ok2 ? { status: "PASS", evidence: `O-RAN Near-RT RIC E2 loop ${ms} ms within exact 10 ms \u2013 1,000 ms architectural window (O-DU/O-RU <10 ms distinguished).` } : { status: "FAIL", evidence: `ORAN_TIMING_VIOLATION: Near-RT RIC loop=${String(oran.nearRtRicLoopMs)} ms must lie in [10, 1000] ms (never conflate with <10 ms O-DU PHY).` };
    },
    "TELCO-08": () => {
      const ok2 = oran.etsiTs104104E2Ipsec === true && oran.etsiTs104104A1O1O2Mtls === true;
      return ok2 ? { status: "PASS", evidence: "ETSI TS 104 104 V9.1.0 E2 IPsec/IKEv2 and A1/O1/O2 TLS 1.3 mTLS enforced." } : { status: "FAIL", evidence: "ETSI TS 104 104 violation: missing E2 IPsec/IKEv2 or A1/O1/O2 mTLS." };
    },
    "TELCO-09": () => {
      const ok2 = oran.xappArtifactSigned === true && oran.wg11Liaison2198Tag === WG11_LIAISON_2198_TAG;
      return ok2 ? { status: "PASS", evidence: `Signed xApp provenance & O-RAN WG11 IETF Liaison #2198 (${WG11_LIAISON_2198_TAG}) verified.` } : { status: "FAIL", evidence: `Unsigned xApp or missing WG11 Liaison #2198 honesty tag (${WG11_LIAISON_2198_TAG}).` };
    },
    "TELCO-10": () => {
      const ok2 = oran.e2smLeastPrivilegeScope === true && oran.wildcardControlSubscriptionBlocked === true;
      return ok2 ? { status: "PASS", evidence: "Least-privilege E2SM KPM/RC subscription scope enforced (wildcard RIC control blocked)." } : { status: "FAIL", evidence: "Wildcard or overly broad E2SM RIC control subscription detected." };
    },
    "TELCO-11": () => {
      const days = Number(oran.mtlsCertMaxLifetimeDays);
      const ok2 = oran.zeroDefaultCredentials === true && Number.isFinite(days) && days > 0 && days <= 90;
      return ok2 ? { status: "PASS", evidence: `Zero default credentials; SMO/RIC mTLS cert max lifetime ${days}d (<=90d).` } : { status: "FAIL", evidence: `Default credentials present or mTLS cert lifetime ${String(oran.mtlsCertMaxLifetimeDays)}d exceeds 90d.` };
    },
    "TELCO-12": () => {
      if (!computedDigests) return { status: "FAIL", evidence: "Cannot verify ML-DSA-87 without canonical payload digest." };
      const v = verifyMlDsa87Seal(computedDigests.dualCombinerHex, att.mlDsa87, "ORAN-XAPP-HI1");
      return { status: v.valid ? "PASS" : "FAIL", evidence: v.reason };
    },
    "TELCO-13": () => {
      const ok2 = bgp.rfc6811RovInvalidDrop === true && bgp.rfc9234BgpRolesOtcEnabled === true;
      return ok2 ? { status: "PASS", evidence: "RFC 6811/9582 RPKI ROV invalid-drop & RFC 9234 BGP Roles (OTC) enforced." } : { status: "FAIL", evidence: "RPKI ROV invalid-drop or RFC 9234 BGP Roles OTC disabled." };
    },
    "TELCO-14": () => {
      const ok2 = bgp.aspaDraftStatusTag === ASPA_DRAFT_STATUS_TAG && bgp.aspaSection7_4PrependCaveatDocumented === true && bgp.rtrV2Draft8210bisSupported === true;
      return ok2 ? { status: "PASS", evidence: `ASPA draft-34 honesty (${ASPA_DRAFT_STATUS_TAG}), \xA77.4 prepend caveat & RTR v2 (8210bis-32) verified.` } : { status: "FAIL", evidence: `ASPA_HONESTY_VIOLATION: Must cite ${ASPA_DRAFT_STATUS_TAG} (no RFC yet) and document \xA77.4 AS_PATH prepend caveat.` };
    },
    "TELCO-15": () => {
      return pqcRpkiSizing.compliant ? { status: "PASS", evidence: `draft-ietf-sidrops-pqc-rpki-00 (Informational) 4.74x RP sizing (${PQC_RPKI_BASE_GIB}->${PQC_RPKI_EXPANDED_GIB} GiB) verified with RTR edge offload.` } : { status: "FAIL", evidence: "PQC_RPKI_SIZING_VETO: RP validator under-provisioned for 4.74x (4.825 GiB) expansion or edge router misconfigured to verify signatures." };
    },
    "TELCO-16": () => {
      const ok2 = bgp.manrsFiltering === true && bgp.manrsAntiSpoofingUrpf === true && bgp.manrsGlobalValidation === true;
      return ok2 ? { status: "PASS", evidence: "MANRS prefix filtering, uRPF anti-spoofing, and global validation verified." } : { status: "FAIL", evidence: "Incomplete MANRS routing hygiene controls." };
    },
    "TELCO-17": () => {
      if (bgp.fccWc24_146StatusTag !== FCC_WC24_146_NPRM_TAG) {
        return {
          status: "FAIL",
          evidence: `FCC_NPRM_HONESTY_VIOLATION: fccWc24_146StatusTag must be "${FCC_WC24_146_NPRM_TAG}" (WC 24-146 is an unadopted NPRM).`
        };
      }
      if (bgp.fccWc24_146ReadinessPlanPrepared !== true) {
        return {
          status: "WARN",
          evidence: `Advisory (${FCC_WC24_146_NPRM_TAG}): BGP RPKI reporting readiness plan not yet documented.`
        };
      }
      return { status: "PASS", evidence: `FCC WC 24-146 BGP readiness tracked honestly (${FCC_WC24_146_NPRM_TAG}).` };
    },
    "TELCO-18": () => {
      return aspaEvaluation.valid ? { status: "PASS", evidence: aspaEvaluation.reason } : { status: "FAIL", evidence: aspaEvaluation.reason };
    },
    "TELCO-19": () => {
      const ok2 = li.defensiveIsolationOnly === true && li.offensiveInterceptionCapabilitiesPresent === false && li.fcc25_9RescindedByFcc25_81Acknowledged === true && li.fcc26_74Section214Certified === true && li.euNis2Art21Aligned === true;
      return ok2 ? { status: "PASS", evidence: "Strictly defensive LI boundary, FCC 25-81 rescission of FCC 25-9, CALEA, FCC 26-74 & NIS2 Art. 21(2) verified." } : { status: "FAIL", evidence: "LI_BOUNDARY_OR_STATUTE_VETO: Must enforce defensive-only posture and acknowledge Nov 2025 FCC 25-81 rescission of FCC 25-9." };
    },
    "TELCO-20": () => {
      const ok2 = li.admfLipfMdf2Mdf3LogicallySeparated === true && li.oobManagementAclEnforced === true && li.ts33128V18Compliant === true;
      return ok2 ? { status: "PASS", evidence: "3GPP TS 33.126/127/128 V18.17.0 & ETSI TS 102 232 ADMF/LIPF/MDF2/MDF3 logical enclave separation & OOB ACLs verified." } : { status: "FAIL", evidence: "LI enclave separation violation: ADMF/LIPF/MDF2/MDF3 co-mingled or OOB management exposed." };
    },
    "TELCO-21": () => {
      const ok2 = Number.isInteger(li.unpatchedAa25_239aEdgeCveCount) && li.unpatchedAa25_239aEdgeCveCount === 0 && Number.isInteger(li.rogueGreOrAclDriftCount) && li.rogueGreOrAclDriftCount === 0 && li.goldenConfigDriftMonitoringActive === true;
      return ok2 ? { status: "PASS", evidence: "CISA AA25-239A post-Salt-Typhoon audit clean: 0 edge CVEs (CVE-2023-20198/2018-0171), 0 rogue GRE/ACL drift." } : { status: "FAIL", evidence: `SALT_TYPHOON_EXPOSURE: unpatchedEdgeCves=${String(li.unpatchedAa25_239aEdgeCveCount)}, rogueGreAclDrift=${String(li.rogueGreOrAclDriftCount)}.` };
    },
    "TELCO-22": () => {
      const maxDays = Number(li.maxActiveWarrantDurationDays);
      const ok2 = li.titleIIIAutoExpiryKillSwitchEnabled === true && Number.isFinite(maxDays) && maxDays >= 0 && maxDays <= 30;
      return ok2 ? { status: "PASS", evidence: `Title III (18 U.S.C. \xA7 2518(5)) <=30-day auto-expiry kill-switch enforced (max active slot=${maxDays}d).` } : { status: "FAIL", evidence: `TITLE_III_EXPIRY_VETO: Warrant duration ${String(li.maxActiveWarrantDurationDays)}d exceeds 30-day statutory ceiling or kill-switch disabled.` };
    },
    "TELCO-23": () => {
      const cust = Number(li.hi1DualControlCustodiansCount);
      const ok2 = Number.isInteger(cust) && cust >= 2 && li.hi1WarrantDigestCryptographicallyBound === true;
      return ok2 ? { status: "PASS", evidence: `Dual-control judicial HI1 authorization verified (${cust} independent custodians + cryptographic digest binding).` } : { status: "FAIL", evidence: `Single-admin HI1 compromise risk: custodians=${String(li.hi1DualControlCustodiansCount)} (<2 required) or unbound digest.` };
    },
    "TELCO-24": () => {
      if (!computedDigests) return { status: "FAIL", evidence: "Cannot verify SLH-DSA-256s without canonical payload digest." };
      const v = verifySlhDsa256sSeal(computedDigests.dualCombinerHex, att.slhDsa256s, "LI-RPKI-AUDIT");
      return { status: v.valid ? "PASS" : "FAIL", evidence: v.reason };
    }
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
      evidence: res.evidence
    };
  });
  const passedCount = findings.filter((f) => f.status === "PASS").length;
  const warningCount = findings.filter((f) => f.status === "WARN").length;
  const failedCount = findings.filter((f) => f.status === "FAIL").length;
  const ok = failedCount === 0 && (!strict || warningCount === 0);
  const verdict = failedCount > 0 ? "TELCO_CORE_VETOED" : warningCount > 0 ? "ADVISORY_WARNINGS" : "TELCO_CORE_CERTIFIED";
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
    scorePct: findings.length > 0 ? Number((passedCount / findings.length * 100).toFixed(1)) : 0,
    digests: computedDigests,
    aspaEvaluation,
    pqcRpkiSizing,
    findings
  };
}
var CACHED_GOLDEN = null;
function createGoldenTelcoBundle() {
  if (CACHED_GOLDEN) return structuredClone(CACHED_GOLDEN);
  const unsigned = {
    bundleId: "SYZ-TELCO-CORE-GOLDEN-2026-01",
    operator: "Nordic-Benelux Sovereign 5G SA Carrier (AS64512)",
    fiveGSa: {
      suciHonestyTag: SUCI_HONESTY_TAG,
      ts33501ProfileAOrBBaseline: true,
      akaSymmetricGroverOnlyAcknowledged: true,
      seppN32Rfc9954HybridPqTls13: true,
      seppN32KemSuite: "X25519+ML-KEM-1024 (RFC 9954)",
      gsmaPq05Aligned: true,
      n2n3Rfc9370HybridIpsec: true,
      n2n3AntiReplayEnabled: true,
      diameterSs7SilentDowngradeBlocked: true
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
      mtlsCertMaxLifetimeDays: 30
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
        informationalExperimentalTagged: true
      },
      sampleRouteCheck: {
        asPath: [64512, 64520, 64530],
        receivedFromRole: "customer",
        roaValidOrigin: true,
        aspaProvidersByAsn: {
          64530: [64520],
          64520: [64512]
        }
      }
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
      hi1WarrantDigestCryptographicallyBound: true
    }
  };
  const digest = computeDualDigest(unsigned);
  const preSlh = PRECOMPUTED_GOLDEN_SLH_SEAL[digest.dualCombinerHex] || null;
  CACHED_GOLDEN = signTelcoBundle(unsigned, {
    seedLabel: "SYZYGY-TELCO-GOLDEN-KEYSET-V1",
    precomputedSlhDsa: preSlh
  });
  return structuredClone(CACHED_GOLDEN);
}

// PQC-Migration-Pipeline-Sovereign/packages/syzygy-telco-5g-rpki-verify/src/sarif.mjs
import crypto3 from "node:crypto";
function toSarifLevel(severity, status) {
  if (status === "WARN") return "warning";
  if (severity === "CRITICAL" || severity === "HIGH") return "error";
  return "warning";
}
function formatTelcoSarif(report, targetFile = "telco-bundle.json") {
  const idxMap = /* @__PURE__ */ new Map();
  const rules = TELCO_VERIFY_RULES.map((r, i) => {
    idxMap.set(r.id, i);
    return {
      id: r.id,
      name: `${r.id.replace(/-/g, "")}_${r.family}`,
      shortDescription: { text: r.title },
      help: { text: `Standards/Statutory Basis: ${r.basis}` },
      defaultConfiguration: { level: toSarifLevel(r.severity, "FAIL") },
      properties: {
        family: r.family,
        basis: r.basis,
        tags: ["telecom-security", "5g-sa-pqc", "o-ran-wg11", "bgp-rpki-aspa", "salt-typhoon-defense"]
      }
    };
  });
  const uri = String(targetFile || "telco-bundle.json").replace(/^\/+/, "");
  const results = (report?.findings || []).filter((f) => f.status !== "PASS").map((f) => ({
    ruleId: f.ruleId,
    ruleIndex: idxMap.get(f.ruleId) ?? 0,
    level: toSarifLevel(f.severity, f.status),
    message: { text: `[${f.status}] ${f.title} (${f.basis}): ${f.evidence}` },
    locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: 1 } } }],
    partialFingerprints: {
      primaryLocationLineHash: crypto3.createHash("sha256").update(`${f.ruleId}:${uri}:${f.status}:${f.evidence}`).digest("hex").slice(0, 32)
    }
  }));
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: { name: PACKAGE_NAME, version: PACKAGE_VERSION, informationUri: REPO_URL, rules }
        },
        results
      }
    ]
  };
}

// PQC-Migration-Pipeline-Sovereign/packages/syzygy-telco-5g-rpki-verify/src/cbom.mjs
import crypto4 from "node:crypto";
function formatTelcoCycloneDxCbom(report, targetFile = "telco-bundle.json") {
  const byId = new Map((report?.findings || []).map((f) => [f.ruleId, f]));
  const components = [
    {
      type: "cryptographic-asset",
      "bom-ref": "crypto-sha512",
      name: "SHA-512",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { primitive: "hash", parameterSetIdentifier: "512", classicalSecurityLevel: 256, nistQuantumSecurityLevel: 2 },
        oid: "2.16.840.1.101.3.4.2.3"
      }
    },
    {
      type: "cryptographic-asset",
      "bom-ref": "crypto-sha3-512",
      name: "SHA3-512",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { primitive: "hash", parameterSetIdentifier: "512", classicalSecurityLevel: 256, nistQuantumSecurityLevel: 2 },
        oid: "2.16.840.1.101.3.4.2.10"
      }
    }
  ];
  if (byId.get("TELCO-06")?.status === "PASS") {
    components.push(
      {
        type: "cryptographic-asset",
        "bom-ref": "crypto-ml-kem-1024",
        name: "ML-KEM-1024",
        cryptoProperties: {
          assetType: "algorithm",
          algorithmProperties: { primitive: "kem", parameterSetIdentifier: "1024", classicalSecurityLevel: 256, nistQuantumSecurityLevel: 5 },
          oid: "2.16.840.1.101.3.4.4.3"
        }
      },
      {
        type: "cryptographic-asset",
        "bom-ref": "crypto-aes-256-gcm",
        name: "AES-256-GCM",
        cryptoProperties: {
          assetType: "algorithm",
          algorithmProperties: { primitive: "ae", parameterSetIdentifier: "256", classicalSecurityLevel: 256, nistQuantumSecurityLevel: 2 },
          oid: "2.16.840.1.101.3.4.1.46"
        }
      }
    );
  }
  if (byId.get("TELCO-12")?.status === "PASS") {
    components.push({
      type: "cryptographic-asset",
      "bom-ref": "crypto-ml-dsa-87",
      name: "ML-DSA-87",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { primitive: "signature", parameterSetIdentifier: "87", classicalSecurityLevel: 256, nistQuantumSecurityLevel: 5 },
        oid: "2.16.840.1.101.3.4.3.19"
      }
    });
  }
  if (byId.get("TELCO-24")?.status === "PASS") {
    components.push({
      type: "cryptographic-asset",
      "bom-ref": "crypto-slh-dsa-shake-256s",
      name: "SLH-DSA-SHAKE-256s",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { primitive: "signature", parameterSetIdentifier: "256s", classicalSecurityLevel: 256, nistQuantumSecurityLevel: 5 },
        oid: "2.16.840.1.101.3.4.3.30"
      }
    });
  }
  const seedHex = crypto4.createHash("sha256").update(`${PACKAGE_NAME}:${targetFile}:${report?.digests?.dualCombinerHex || "none"}`).digest("hex");
  const serialNumber = `urn:uuid:${seedHex.replace(/^(.{8})(.{4})(.{3})(.{3})(.{12}).*$/, "$1-$2-4$3-a$4-$5")}`;
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber,
    version: 1,
    metadata: {
      timestamp: (/* @__PURE__ */ new Date()).toISOString(),
      tools: {
        components: [{ type: "application", name: PACKAGE_NAME, version: PACKAGE_VERSION, publisher: PACKAGE_AUTHOR }]
      },
      component: {
        type: "data",
        name: String(targetFile || "telco-bundle.json"),
        properties: [
          { name: "syzygy:telco:verdict", value: String(report?.verdict || "UNKNOWN") },
          { name: "syzygy:telco:defensiveOnly", value: "STRICTLY_DEFENSIVE_LI_AND_ROUTING_VERIFICATION" },
          { name: "syzygy:telco:passedRules", value: `${report?.passedCount ?? 0}/${report?.totalRules ?? 24}` }
        ]
      }
    },
    components
  };
}

// PQC-Migration-Pipeline-Sovereign/packages/syzygy-telco-5g-rpki-verify/src/actionEntry.mjs
function runAction() {
  const bundlePath = (process.env.INPUT_BUNDLE || "").trim();
  const profile = (process.env.INPUT_PROFILE || "all").trim() || "all";
  const strict = (process.env.INPUT_STRICT || "false").trim().toLowerCase() === "true";
  const sarifOut = (process.env["INPUT_SARIF-OUT"] || process.env.INPUT_SARIF_OUT || "").trim();
  const cbomOut = (process.env["INPUT_CBOM-OUT"] || process.env.INPUT_CBOM_OUT || "").trim();
  const licenseInput = (process.env.INPUT_LICENSE || process.env.SYZYGY_LICENSE || "").trim();
  if (licenseInput) {
    const lic = resolveSyzygyLicense([], { ...process.env, SYZYGY_LICENSE: licenseInput });
    if (lic.present && lic.certificate) {
      const verdict = verifySyzygyLicenseOffline(lic.certificate, { crlObj: lic.crl, env: process.env });
      const badge = formatCiAttestationBadge(verdict);
      if (badge) process.stdout.write(`${badge}
`);
    }
  }
  let bundle;
  let targetName = "golden-selftest.json";
  if (bundlePath) {
    targetName = bundlePath;
    bundle = JSON.parse(fs2.readFileSync(path.resolve(bundlePath), "utf8"));
  } else {
    bundle = createGoldenTelcoBundle();
  }
  const report = verifyTelcoBundle(bundle, { profile, strict });
  if (sarifOut) {
    const p = path.resolve(sarifOut);
    fs2.mkdirSync(path.dirname(p), { recursive: true });
    fs2.writeFileSync(p, `${JSON.stringify(formatTelcoSarif(report, targetName), null, 2)}
`, "utf8");
  }
  if (cbomOut) {
    const p = path.resolve(cbomOut);
    fs2.mkdirSync(path.dirname(p), { recursive: true });
    fs2.writeFileSync(p, `${JSON.stringify(formatTelcoCycloneDxCbom(report, targetName), null, 2)}
`, "utf8");
  }
  if (process.env.GITHUB_OUTPUT) {
    const out = [
      `verdict=${report.verdict}`,
      `passed_count=${report.passedCount}`,
      `failed_count=${report.failedCount}`,
      `warning_count=${report.warningCount}`,
      `score_pct=${report.scorePct}`
    ].join("\n") + "\n";
    fs2.appendFileSync(process.env.GITHUB_OUTPUT, out, "utf8");
  }
  if (process.env.GITHUB_STEP_SUMMARY) {
    const md = [
      `### SYZYGY Telco-Core Security Check \u2014 \`${PACKAGE_NAME}@${PACKAGE_VERSION}\``,
      "",
      "| Target | Verdict | Passed | Warnings | Failed | Runtime Deps |",
      "| :--- | :---: | :---: | :---: | :---: | :---: |",
      `| \`${targetName}\` | **${report.verdict}** | ${report.passedCount}/${report.totalRules} | ${report.warningCount} | ${report.failedCount} | 1 (\`@noble/post-quantum\`) |`,
      "",
      "> Strictly Defensive Telecom Routing & LI Enclave Verifier. Commercial portal: https://syzygy-pqc.eu/?telco=demo",
      ""
    ].join("\n");
    fs2.appendFileSync(process.env.GITHUB_STEP_SUMMARY, md, "utf8");
  }
  process.stdout.write(
    `${JSON.stringify({ ok: report.ok, verdict: report.verdict, passed: `${report.passedCount}/${report.totalRules}`, target: targetName })}
`
  );
  process.exitCode = report.ok ? 0 : 2;
}
runAction();
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * SYZYGY Offline Fail-Closed Pinned FIPS-204 ML-DSA-87 `.syzygy-lic.json` & `syzygy-crl-v1` Verifier.
 * Zero external dependencies (`node:crypto` + `node:fs` only).
 *
 * Security Invariants (Wave 89 Track 89-A S1 Hardening):
 *   - Pins SYZYGY's production ML-DSA-87 SPKI public key (`syz-lic-mldsa87-21348af9b210c175`) by default.
 *   - Fails CLOSED (`valid: false`, `tier: 'FREE'`) on missing signature, `canonicalPayload` tampering,
 *     embedded public-key mismatch (unless explicit `opts.allowCustomPin === true`), expired/forged CRL,
 *     invalid `ML-DSA-87` signature, or Node `< 24.7` native `'ml-dsa-87'` unavailability without an
 *     `opts.verifyMlDsa87(transcriptBytes, sigBytes, rawPubKeyBytes)` callback (wired by `@noble/post-quantum`).
 *   - Uses `crypto.timingSafeEqual` for all digest and public-key comparisons.
 *   - Enforces exact/dot-subdomain CI org boundary matching (defeating `my-acme-evil` spoofing).
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * 24 Deterministic Fail-Closed Telecom Security & PQC Rules (`TELCO-01`..`TELCO-24`)
 * for `@syzygy-pqc/telco-5g-rpki-verify` v1.0.0.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Real FIPS 203 (ML-KEM-1024), FIPS 204 (ML-DSA-87), and FIPS 205 (SLH-DSA-SHAKE-256s)
 * cryptographic primitives via @noble/post-quantum for @syzygy-pqc/telco-5g-rpki-verify v1.0.0.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pre-computed REAL FIPS 205 SLH-DSA-SHAKE-256s (29,792 B) immutable audit seal generated via
 * @noble/post-quantum@0.8.0 for the golden self-test bundle (verified cryptographically live on every run).
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Core deterministic 24-rule fail-closed telecom verification engine (`TELCO-01`..`TELCO-24`)
 * for `@syzygy-pqc/telco-5g-rpki-verify` v1.0.0.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * OASIS SARIF 2.1.0 formatter for @syzygy-pqc/telco-5g-rpki-verify v1.0.0.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Dynamic OWASP CycloneDX 1.6 CBOM formatter for @syzygy-pqc/telco-5g-rpki-verify v1.0.0.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unified public ESM entry point for @syzygy-pqc/telco-5g-rpki-verify v1.0.0.
 * Runtime dependencies: 1 audited library (`@noble/post-quantum`).
 * Strictly defensive carrier security, BGP RPKI/ASPA verification & LI enclave hardening.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pre-bundled offline Node 24 GitHub Action entry point for `@syzygy-pqc/telco-5g-rpki-verify@1.0.0`.
 */
/*! Bundled license information:

@noble/post-quantum/utils.js:
@noble/post-quantum/ml-kem.js:
@noble/post-quantum/ml-dsa.js:
@noble/post-quantum/slh-dsa.js:
  (*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) *)
*/
