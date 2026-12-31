/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * OASIS SARIF 2.1.0 formatter for @syzygy-pqc/telco-5g-rpki-verify v1.0.0.
 */

import crypto from 'node:crypto';
import { PACKAGE_NAME, PACKAGE_VERSION, REPO_URL, TELCO_VERIFY_RULES } from './rules.mjs';

function toSarifLevel(severity, status) {
  if (status === 'WARN') return 'warning';
  if (severity === 'CRITICAL' || severity === 'HIGH') return 'error';
  return 'warning';
}

export function formatTelcoSarif(report, targetFile = 'telco-bundle.json') {
  const idxMap = new Map();
  const rules = TELCO_VERIFY_RULES.map((r, i) => {
    idxMap.set(r.id, i);
    return {
      id: r.id,
      name: `${r.id.replace(/-/g, '')}_${r.family}`,
      shortDescription: { text: r.title },
      help: { text: `Standards/Statutory Basis: ${r.basis}` },
      defaultConfiguration: { level: toSarifLevel(r.severity, 'FAIL') },
      properties: {
        family: r.family,
        basis: r.basis,
        tags: ['telecom-security', '5g-sa-pqc', 'o-ran-wg11', 'bgp-rpki-aspa', 'salt-typhoon-defense'],
      },
    };
  });

  const uri = String(targetFile || 'telco-bundle.json').replace(/^\/+/, '');
  const results = (report?.findings || [])
    .filter((f) => f.status !== 'PASS')
    .map((f) => ({
      ruleId: f.ruleId,
      ruleIndex: idxMap.get(f.ruleId) ?? 0,
      level: toSarifLevel(f.severity, f.status),
      message: { text: `[${f.status}] ${f.title} (${f.basis}): ${f.evidence}` },
      locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: 1 } } }],
      partialFingerprints: {
        primaryLocationLineHash: crypto
          .createHash('sha256')
          .update(`${f.ruleId}:${uri}:${f.status}:${f.evidence}`)
          .digest('hex')
          .slice(0, 32),
      },
    }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: { name: PACKAGE_NAME, version: PACKAGE_VERSION, informationUri: REPO_URL, rules },
        },
        results,
      },
    ],
  };
}
