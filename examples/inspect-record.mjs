import { compileLakeKnowledgeRecord } from '../packages/knowledge-compiler/src/engine/GitHydrologyCompiler.mjs';

const now = Date.now();
const record = compileLakeKnowledgeRecord({ recordId: 'review-demo', tenantId: 'synthetic-owner', producerId: 'demo',
  visibility: 'PRIVATE', publicationMotivation: 'PRIVATE_INTERNAL_ONLY',
  finding: { title: 'Synthetic review example', reusableMechanic: 'Bind retained evidence before reuse',
    limitations: ['Synthetic example only', 'No host verifier supplied; not a verified finding'] },
  sourceVersion: { repositoryHead: 'a'.repeat(40), snapshotDigest: 'b'.repeat(64), retentionPolicy: 'PRIVATE_LOCAL_RETAINED',
    evidenceRefs: [{ evidenceId: 'synthetic-placeholder', digest: 'c'.repeat(64), byteLength: 8, storageLayer: 'PRIVATE_LOCAL_EVIDENCE' }] },
  acceptanceChecks: [{ checkId: 'synthetic-declaration', passed: true, verifierRef: 'not-an-authenticated-verifier', receiptDigest: 'd'.repeat(64) }],
  failures: [], contradictions: [], expiresAt: now + 600000 }, { now });
console.log(JSON.stringify({ example: 'SYNTHETIC_IN_MEMORY_ONLY', status: record.status,
  layer: record.layer, byteLength: record.byteLength, recordDigest: record.recordDigest,
  authorityGranted: record.authorityGranted, executionAllowed: record.executionAllowed, remoteDelivered: record.remoteDelivered }, null, 2));
