#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson =
    __syzArgv.includes('--json') ||
    __syzArgv.includes('--sarif') ||
    __syzArgv.includes('--cbom') ||
    __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif') || a.startsWith('--format=cbom'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({
        pkgSlug: 'telco-5g-rpki-verify',
        starterSkuId: 'syz-telco-5g-starter-mo',
        cliffSlug: 'telco-5g-salt-typhoon-2027',
        quiet: __syzQuiet,
        jsonMode: __syzJson,
        exitCode: typeof code === 'number' ? code : 0,
      });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Executable CLI for @syzygy-pqc/telco-5g-rpki-verify v1.0.0 (Package #33).
 * 1 audited runtime dependency: @noble/post-quantum (real FIPS 203/204/205).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  ML_DSA_87_SIG_BYTES,
  PACKAGE_AUTHOR,
  PACKAGE_NAME,
  PACKAGE_VERSION,
  createGoldenTelcoBundle,
  formatTelcoCycloneDxCbom,
  formatTelcoSarif,
  formatTelcoTextReport,
  listRulesByProfile,
  verifyTelcoBundle,
} from '../src/index.mjs';

const HELP_TEXT = `${PACKAGE_NAME} v${PACKAGE_VERSION}
Open-Core 5G SA PQC (RFC 9954), O-RAN WG11, BGP RPKI/ASPA & Defensive LI Enclave Verifier (24 Rules)
${PACKAGE_AUTHOR} | Apache-2.0 License | 1 audited dep (@noble/post-quantum)

USAGE:
  syzygy-telco-verify <command> [options]

COMMANDS:
  verify <bundle.json> [--profile all|5g|oran|bgp|li] [--strict]
                       [--json|--sarif|--cbom] [--out <file>] [--sarif-out <file>] [--cbom-out <file>]
                       [--license <file>] [--crl <file>] [--quiet]
  --self-test | selftest [--json] [--quiet]
  sample [--out <file.json>]
  rules [--profile <name>] [--json]
  version | --help

EXIT CODES:
  0  TELCO_CORE_CERTIFIED (or ADVISORY_WARNINGS without --strict)
  2  TELCO_CORE_VETOED (non-compliant / route-leak / forged PQC / AA25-239A drift / >30d Title III)
  1  CLI usage or file I/O error
`;

const BOOL_FLAGS = new Set(['self-test', 'strict', 'json', 'sarif', 'cbom', 'quiet', 'help', 'version']);
const VAL_FLAGS = new Set(['profile', 'out', 'sarif-out', 'cbom-out', 'license', 'crl', 'format']);

function parseArgs(argv) {
  const flags = {};
  const positionals = [];
  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (tok === '-h' || tok === '--help') flags.help = true;
    else if (tok === '-V' || tok === '--version') flags.version = true;
    else if (tok.startsWith('--')) {
      const eq = tok.indexOf('=');
      const key = eq !== -1 ? tok.slice(2, eq) : tok.slice(2);
      if (BOOL_FLAGS.has(key)) {
        flags[key] = eq !== -1 ? ['true', '1'].includes(tok.slice(eq + 1).toLowerCase()) : true;
      } else if (VAL_FLAGS.has(key)) {
        if (eq !== -1) flags[key] = tok.slice(eq + 1);
        else {
          const next = argv[i + 1];
          if (next === undefined || next.startsWith('-')) return { error: `Flag --${key} requires a value.` };
          flags[key] = next;
          i += 1;
        }
      } else {
        return { error: `Unknown option: --${key}` };
      }
    } else {
      positionals.push(tok);
    }
  }
  return { flags, positionals, error: null };
}

function writeOut(content, outPath) {
  const finalStr = content.endsWith('\n') ? content : `${content}\n`;
  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, finalStr, 'utf8');
    return resolved;
  }
  process.stdout.write(finalStr);
  return null;
}

function runSelfTest(flags) {
  const golden = createGoldenTelcoBundle();
  const okRep = verifyTelcoBundle(golden, { strict: true });

  // Adversarial forged ML-DSA-87 + BGP ASPA route leak + <10ms Near-RT RIC error + >30d Title III breach
  const bad = createGoldenTelcoBundle();
  bad.pqcAttestation.mlDsa87.signatureBase64 = crypto.randomBytes(ML_DSA_87_SIG_BYTES).toString('base64');
  bad.oranWg11.nearRtRicLoopMs = 2.0; // invalid <10ms O-DU/PHY conflation
  bad.bgpRpki.sampleRouteCheck.asPath = [64512, 64599, 64530]; // unauthorized leak hop
  bad.defensiveLi.maxActiveWarrantDurationDays = 45; // breaches 30-day Title III ceiling
  const badRep = verifyTelcoBundle(bad, { strict: true });
  const badIds = new Set(badRep.findings.filter((f) => f.status === 'FAIL').map((f) => f.ruleId));

  const sarif = formatTelcoSarif(badRep, 'adversarial.json');
  const cbom = formatTelcoCycloneDxCbom(okRep, 'golden.json');

  const allOk =
    okRep.ok &&
    okRep.passedCount === 24 &&
    !badRep.ok &&
    badIds.has('TELCO-07') &&
    badIds.has('TELCO-12') &&
    badIds.has('TELCO-18') &&
    badIds.has('TELCO-22') &&
    sarif.version === '2.1.0' &&
    sarif.runs[0].tool.driver.rules.length === 24 &&
    cbom.bomFormat === 'CycloneDX' &&
    cbom.specVersion === '1.6' &&
    cbom.components.length >= 5;

  const summary = {
    status: allOk ? 'SELF_TEST_PASS' : 'SELF_TEST_FAIL',
    package: PACKAGE_NAME,
    version: PACKAGE_VERSION,
    goldenPassed: `${okRep.passedCount}/${okRep.totalRules}`,
    adversarialBlocked: ['TELCO-07', 'TELCO-12', 'TELCO-18', 'TELCO-22'].filter((id) => badIds.has(id)),
    sarifVersion: sarif.version,
    cbomSpecVersion: cbom.specVersion,
    cbomCryptoComponents: cbom.components.map((c) => c.name),
  };
  writeOut(JSON.stringify(summary, null, 2), flags.out);
  return allOk ? 0 : 2;
}

function main() {
  const raw = process.argv.slice(2);
  if (raw.length === 0) {
    process.stdout.write(HELP_TEXT);
    return 0;
  }
  const parsed = parseArgs(raw);
  if (parsed.error) {
    process.stderr.write(`Error: ${parsed.error}\n`);
    return 1;
  }
  const { flags, positionals } = parsed;
  if (flags.help) {
    process.stdout.write(HELP_TEXT);
    return 0;
  }
  if (flags.version || positionals[0] === 'version') {
    process.stdout.write(`${PACKAGE_NAME} v${PACKAGE_VERSION}\n`);
    return 0;
  }
  if (flags['self-test'] || positionals[0] === 'selftest' || positionals[0] === 'self-test') {
    return runSelfTest(flags);
  }
  if (positionals[0] === 'sample') {
    writeOut(JSON.stringify(createGoldenTelcoBundle(), null, 2), flags.out);
    return 0;
  }
  if (positionals[0] === 'rules') {
    const rules = listRulesByProfile(flags.profile || 'all');
    if (flags.json || flags.format === 'json') {
      writeOut(JSON.stringify({ totalRules: rules.length, rules }, null, 2), flags.out);
    } else {
      writeOut(rules.map((r) => `${r.id} [${r.severity.padEnd(8)}] (${r.family}) ${r.title} — ${r.basis}`).join('\n'), flags.out);
    }
    return 0;
  }
  if (positionals[0] === 'verify') {
    const fileArg = positionals[1];
    if (!fileArg) {
      process.stderr.write('Error: Missing <bundle.json>. Usage: syzygy-telco-verify verify <bundle.json>\n');
      return 1;
    }
    let bundle;
    try {
      bundle = JSON.parse(fs.readFileSync(path.resolve(fileArg), 'utf8'));
    } catch (err) {
      process.stderr.write(`Error reading/parsing "${fileArg}": ${err instanceof Error ? err.message : String(err)}\n`);
      return 1;
    }
    const report = verifyTelcoBundle(bundle, { profile: flags.profile || 'all', strict: Boolean(flags.strict) });
    if (flags['sarif-out']) writeOut(JSON.stringify(formatTelcoSarif(report, fileArg), null, 2), flags['sarif-out']);
    if (flags['cbom-out']) writeOut(JSON.stringify(formatTelcoCycloneDxCbom(report, fileArg), null, 2), flags['cbom-out']);

    const payload =
      flags.sarif || flags.format === 'sarif'
        ? JSON.stringify(formatTelcoSarif(report, fileArg), null, 2)
        : flags.cbom || flags.format === 'cbom'
          ? JSON.stringify(formatTelcoCycloneDxCbom(report, fileArg), null, 2)
          : flags.json || flags.format === 'json'
            ? JSON.stringify(report, null, 2)
            : formatTelcoTextReport(report);
    writeOut(payload, flags.out);
    return report.ok ? 0 : 2;
  }

  process.stderr.write(`Error: Unknown command "${positionals[0] || ''}". Run \`syzygy-telco-verify --help\`.\n`);
  return 1;
}

process.exitCode = main();
