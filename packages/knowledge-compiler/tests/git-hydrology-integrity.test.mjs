import test from 'node:test';
import assert from 'node:assert/strict';
import { compileLakeKnowledgeRecord, appendRiverConsumerAcknowledgment, compileLakeManifest, hydrologyDigest } from '../src/engine/GitHydrologyCompiler.mjs';

const now = 1792467000000;
const input = () => ({ recordId: 'bounded-record', tenantId: 'test', producerId: 'ARYA', visibility: 'PRIVATE',
  finding: { title: 'Source lookup', reusableMechanic: 'Bind exact source before reuse.', limitations: ['Local structural evidence only.'] },
  sourceVersion: { repositoryHead: 'a'.repeat(40), snapshotDigest: 'b'.repeat(64), retentionPolicy: 'GIT_RETAINED_SOURCE',
    evidenceRefs: [{ evidenceId: 'receipt', digest: 'c'.repeat(64), byteLength: 12, storageLayer: 'GIT_LAKES' }] },
  acceptanceChecks: [{ checkId: 'lookup', passed: true, verifierRef: 'local-review', receiptDigest: 'd'.repeat(64) }],
  failures: [], contradictions: [], expiresAt: now + 10000 });
const record = () => compileLakeKnowledgeRecord(input(), { now, verifyAcceptance: () => true });
const manifest = r => compileLakeManifest({ tenantId: 'test', manifestId: 'bounded', records: [{ record: r, relativePath: 'lakes/bounded.json' }], now });

test('record byte budget measures the entire emitted canonical artifact, including byteLength', () => {
  const r = record();
  // Canonical key ordering changes neither JSON byte size nor integer digit count here.
  assert.equal(r.byteLength, Buffer.byteLength(JSON.stringify(r)));
  r.byteLength = 0;
  assert.throws(() => manifest(r), /BYTE|SIZE|SCHEMA/);
});
test('a resealed record cannot introduce execution authority or undeclared fields', () => {
  const r = record(); r.executionAllowed = true;
  const { recordDigest, byteLength, ...body } = r; r.recordDigest = hydrologyDigest(body);
  assert.throws(() => manifest(r), /POLICY|SCHEMA|BINDING/);
});
test('expired records and acknowledgments preceding compilation are not current circulation', () => {
  const r = record();
  assert.throws(() => compileLakeManifest({ tenantId: 'test', manifestId: 'expired', records: [{ record: r, relativePath: 'lakes/bounded.json' }], now: now + 20000 }), /EXPIRED/);
  assert.throws(() => appendRiverConsumerAcknowledgment(r, { consumerId: 'OPENBOT', acknowledgedRecordDigest: r.recordDigest,
    acknowledgedAt: now - 1, receiptDigest: 'e'.repeat(64) }, { now, verifyAcknowledgment: () => true }), /ACK.*TIME|BEFORE/);
});
test('malformed hidden values and serialization hooks are rejected without executing them', () => {
  const value = input(); let invoked = false;
  value.toJSON = () => { invoked = true; return {}; };
  assert.throws(() => compileLakeKnowledgeRecord(value, { now }));
  assert.equal(invoked, false);
});
test('truthy host responses do not authenticate acceptance and verifier errors fail closed', () => {
  assert.equal(compileLakeKnowledgeRecord(input(), { now, verifyAcceptance: () => ({ passed: true }) }).status, 'REPORTED_UNVERIFIED');
  assert.equal(compileLakeKnowledgeRecord(input(), { now, verifyAcceptance: () => { throw Error('UNAVAILABLE'); } }).status, 'REPORTED_UNVERIFIED');
});

test('private retained files are not mislabeled as a Git commit or an external object-store upload', () => {
  const value = input();
  value.sourceVersion.retentionPolicy = 'PRIVATE_LOCAL_RETAINED';
  value.sourceVersion.evidenceRefs[0].storageLayer = 'PRIVATE_LOCAL_EVIDENCE';
  assert.equal(compileLakeKnowledgeRecord(value, { now }).sourceVersion.retentionPolicy, 'PRIVATE_LOCAL_RETAINED');
});
