/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Dynamic OWASP CycloneDX 1.6 CBOM formatter for @syzygy-pqc/telco-5g-rpki-verify v1.0.0.
 */

import crypto from 'node:crypto';
import { PACKAGE_AUTHOR, PACKAGE_NAME, PACKAGE_VERSION } from './rules.mjs';

export function formatTelcoCycloneDxCbom(report, targetFile = 'telco-bundle.json') {
  const byId = new Map((report?.findings || []).map((f) => [f.ruleId, f]));
  const components = [
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto-sha512',
      name: 'SHA-512',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: { primitive: 'hash', parameterSetIdentifier: '512', classicalSecurityLevel: 256, nistQuantumSecurityLevel: 2 },
        oid: '2.16.840.1.101.3.4.2.3',
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto-sha3-512',
      name: 'SHA3-512',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: { primitive: 'hash', parameterSetIdentifier: '512', classicalSecurityLevel: 256, nistQuantumSecurityLevel: 2 },
        oid: '2.16.840.1.101.3.4.2.10',
      },
    },
  ];

  if (byId.get('TELCO-06')?.status === 'PASS') {
    components.push(
      {
        type: 'cryptographic-asset',
        'bom-ref': 'crypto-ml-kem-1024',
        name: 'ML-KEM-1024',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: { primitive: 'kem', parameterSetIdentifier: '1024', classicalSecurityLevel: 256, nistQuantumSecurityLevel: 5 },
          oid: '2.16.840.1.101.3.4.4.3',
        },
      },
      {
        type: 'cryptographic-asset',
        'bom-ref': 'crypto-aes-256-gcm',
        name: 'AES-256-GCM',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: { primitive: 'ae', parameterSetIdentifier: '256', classicalSecurityLevel: 256, nistQuantumSecurityLevel: 2 },
          oid: '2.16.840.1.101.3.4.1.46',
        },
      },
    );
  }
  if (byId.get('TELCO-12')?.status === 'PASS') {
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': 'crypto-ml-dsa-87',
      name: 'ML-DSA-87',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: { primitive: 'signature', parameterSetIdentifier: '87', classicalSecurityLevel: 256, nistQuantumSecurityLevel: 5 },
        oid: '2.16.840.1.101.3.4.3.19',
      },
    });
  }
  if (byId.get('TELCO-24')?.status === 'PASS') {
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': 'crypto-slh-dsa-shake-256s',
      name: 'SLH-DSA-SHAKE-256s',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: { primitive: 'signature', parameterSetIdentifier: '256s', classicalSecurityLevel: 256, nistQuantumSecurityLevel: 5 },
        oid: '2.16.840.1.101.3.4.3.30',
      },
    });
  }

  const seedHex = crypto
    .createHash('sha256')
    .update(`${PACKAGE_NAME}:${targetFile}:${report?.digests?.dualCombinerHex || 'none'}`)
    .digest('hex');
  const serialNumber = `urn:uuid:${seedHex.replace(/^(.{8})(.{4})(.{3})(.{3})(.{12}).*$/, '$1-$2-4$3-a$4-$5')}`;

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [{ type: 'application', name: PACKAGE_NAME, version: PACKAGE_VERSION, publisher: PACKAGE_AUTHOR }],
      },
      component: {
        type: 'data',
        name: String(targetFile || 'telco-bundle.json'),
        properties: [
          { name: 'syzygy:telco:verdict', value: String(report?.verdict || 'UNKNOWN') },
          { name: 'syzygy:telco:defensiveOnly', value: 'STRICTLY_DEFENSIVE_LI_AND_ROUTING_VERIFICATION' },
          { name: 'syzygy:telco:passedRules', value: `${report?.passedCount ?? 0}/${report?.totalRules ?? 24}` },
        ],
      },
    },
    components,
  };
}
