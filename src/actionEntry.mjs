/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pre-bundled offline Node 24 GitHub Action entry point for `@syzygy-pqc/telco-5g-rpki-verify@1.0.0`.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  resolveSyzygyLicense,
  verifySyzygyLicenseOffline,
  formatCiAttestationBadge,
} from '../bin/_syzygyLicenseClient.mjs';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  createGoldenTelcoBundle,
  formatTelcoCycloneDxCbom,
  formatTelcoSarif,
  verifyTelcoBundle,
} from './index.mjs';

function runAction() {
  const bundlePath = (process.env.INPUT_BUNDLE || '').trim();
  const profile = (process.env.INPUT_PROFILE || 'all').trim() || 'all';
  const strict = (process.env.INPUT_STRICT || 'false').trim().toLowerCase() === 'true';
  const sarifOut = (process.env['INPUT_SARIF-OUT'] || process.env.INPUT_SARIF_OUT || '').trim();
  const cbomOut = (process.env['INPUT_CBOM-OUT'] || process.env.INPUT_CBOM_OUT || '').trim();
  const licenseInput = (process.env.INPUT_LICENSE || process.env.SYZYGY_LICENSE || '').trim();

  if (licenseInput) {
    const lic = resolveSyzygyLicense([], { ...process.env, SYZYGY_LICENSE: licenseInput });
    if (lic.present && lic.certificate) {
      const verdict = verifySyzygyLicenseOffline(lic.certificate, { crlObj: lic.crl, env: process.env });
      const badge = formatCiAttestationBadge(verdict);
      if (badge) process.stdout.write(`${badge}\n`);
    }
  }

  let bundle;
  let targetName = 'golden-selftest.json';
  if (bundlePath) {
    targetName = bundlePath;
    bundle = JSON.parse(fs.readFileSync(path.resolve(bundlePath), 'utf8'));
  } else {
    bundle = createGoldenTelcoBundle();
  }

  const report = verifyTelcoBundle(bundle, { profile, strict });

  if (sarifOut) {
    const p = path.resolve(sarifOut);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, `${JSON.stringify(formatTelcoSarif(report, targetName), null, 2)}\n`, 'utf8');
  }
  if (cbomOut) {
    const p = path.resolve(cbomOut);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, `${JSON.stringify(formatTelcoCycloneDxCbom(report, targetName), null, 2)}\n`, 'utf8');
  }

  if (process.env.GITHUB_OUTPUT) {
    const out = [
      `verdict=${report.verdict}`,
      `passed_count=${report.passedCount}`,
      `failed_count=${report.failedCount}`,
      `warning_count=${report.warningCount}`,
      `score_pct=${report.scorePct}`,
    ].join('\n') + '\n';
    fs.appendFileSync(process.env.GITHUB_OUTPUT, out, 'utf8');
  }

  if (process.env.GITHUB_STEP_SUMMARY) {
    const md = [
      `### SYZYGY Telco-Core Security Check — \`${PACKAGE_NAME}@${PACKAGE_VERSION}\``,
      '',
      '| Target | Verdict | Passed | Warnings | Failed | Runtime Deps |',
      '| :--- | :---: | :---: | :---: | :---: | :---: |',
      `| \`${targetName}\` | **${report.verdict}** | ${report.passedCount}/${report.totalRules} | ${report.warningCount} | ${report.failedCount} | 1 (\`@noble/post-quantum\`) |`,
      '',
      '> Strictly Defensive Telecom Routing & LI Enclave Verifier. Commercial portal: https://syzygy-pqc.eu/?telco=demo',
      '',
    ].join('\n');
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, md, 'utf8');
  }

  process.stdout.write(
    `${JSON.stringify({ ok: report.ok, verdict: report.verdict, passed: `${report.passedCount}/${report.totalRules}`, target: targetName })}\n`,
  );
  process.exitCode = report.ok ? 0 : 2;
}

runAction();
