import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { compileLakeKnowledgeRecord, verifyLakeKnowledgeRecord, appendRiverConsumerAcknowledgment,
  compileLakeManifest, hydrologyDigest as h } from '../src/engine/GitHydrologyCompiler.mjs';
import { PortableExternalLake } from '../src/engine/PortableExternalLake.mjs';

function fixture() {
  const now = Date.now();
  const input = recordId => ({ recordId, tenantId: 'owner', producerId: 'producer', visibility: 'PRIVATE',
    finding: { title: 'Synthetic observation', reusableMechanic: 'Derived record circulation', limitations: ['Fixture only'] },
    sourceVersion: { repositoryHead: 'a'.repeat(40), snapshotDigest: h('snapshot'), retentionPolicy: 'PRIVATE_LOCAL_RETAINED',
      evidenceRefs: [{ evidenceId: 'original', digest: h('original'), byteLength: 8, storageLayer: 'PRIVATE_LOCAL_EVIDENCE' }] },
    acceptanceChecks: [{ checkId: 'fixture', passed: true, verifierRef: 'fixture-verifier', receiptDigest: h('check') }],
    failures: [], contradictions: [], expiresAt: now + 600000 });
  const parent = compileLakeKnowledgeRecord(input('parent'), { now });
  const control = { binding: parent.workEvidence, state: 'ACTIVE' };
  const resolveParent = digest => digest === parent.workEvidence.bindingDigest ? control : null;
  const child = compileLakeKnowledgeRecord({ ...input('derived'), derivationParents: [parent.workEvidence.bindingDigest] }, { now, resolveParent });
  const ack = { consumerId: 'consumer', acknowledgedRecordDigest: child.recordDigest, acknowledgedAt: now + 1, receiptDigest: h('ack') };
  return { now, parent, child, control, resolveParent, ack };
}
function lakeFixture(t) {
  const rootDir = mkdtempSync(join(tmpdir(), 'dreamnet-derived-lake-'));
  const lake = new PortableExternalLake({ rootDir, lakeId: 'derived-test' });
  lake.initialize();
  t.after(() => { lake.close(); assert.equal(dirname(rootDir), resolve(tmpdir())); rmSync(rootDir, { recursive: true, force: true }); });
  return { lake, rootDir };
}
const manifestInput = f => ({ tenantId: 'owner', manifestId: 'derived-manifest', now: f.now + 1,
  records: [{ record: f.child, relativePath: 'lakes/derived.json' }], resolveParent: f.resolveParent });
const syncInput = f => ({ syncId: 'derived-sync', tenantId: 'owner', manifestId: 'derived-manifest',
  sourceRepoHead: 'a'.repeat(40), records: [f.parent, f.child], now: f.now + 1, resolveParent: f.resolveParent });

test('valid derived record can be acknowledged with an ACTIVE parent', () => {
  const f = fixture();
  const acked = appendRiverConsumerAcknowledgment(f.child, f.ack, { now: f.now + 1,
    verifyAcknowledgment: () => true, resolveParent: f.resolveParent });
  assert.equal(acked.consumerAcknowledgments.length, 1);
  assert.equal(verifyLakeKnowledgeRecord(acked, { now: f.now + 1, resolveParent: f.resolveParent }).recordDigest, acked.recordDigest);
});

test('valid derived record can be indexed in a manifest with an ACTIVE parent', () => {
  const f = fixture(), manifest = compileLakeManifest(manifestInput(f));
  assert.equal(manifest.entries[0].recordDigest, f.child.recordDigest);
  assert.equal(manifest.authorityGranted, false);
});

test('acknowledgment still rejects missing, revoked, quarantined or substituted parents', () => {
  const f = fixture();
  for (const state of ['REVOKED', 'QUARANTINED', 'DELETED']) {
    f.control.state = state;
    assert.throws(() => appendRiverConsumerAcknowledgment(f.child, f.ack, { now: f.now + 1,
      verifyAcknowledgment: () => true, resolveParent: f.resolveParent }), /PARENT_UNAVAILABLE/);
  }
  f.control.state = 'ACTIVE';
  assert.throws(() => appendRiverConsumerAcknowledgment(f.child, f.ack, { now: f.now + 1, verifyAcknowledgment: () => true }), /PARENT_UNAVAILABLE/);
  f.control.binding = fixture().child.workEvidence;
  assert.throws(() => appendRiverConsumerAcknowledgment(f.child, f.ack, { now: f.now + 1,
    verifyAcknowledgment: () => true, resolveParent: f.resolveParent }), /PARENT_SCOPE_MISMATCH/);
});

test('revocation during acknowledgment verification blocks the final sealed record', () => {
  const f = fixture();
  assert.throws(() => appendRiverConsumerAcknowledgment(f.child, f.ack, { now: f.now + 1, resolveParent: f.resolveParent,
    verifyAcknowledgment: () => { f.control.state = 'REVOKED'; return true; } }), /PARENT_UNAVAILABLE/);
  assert.equal(f.child.consumerAcknowledgments.length, 0);
});

test('manifest inclusion still rejects missing or revoked parent controls', () => {
  const f = fixture();
  assert.throws(() => compileLakeManifest({ ...manifestInput(f), resolveParent: undefined }), /PARENT_UNAVAILABLE/);
  f.control.state = 'REVOKED';
  assert.throws(() => compileLakeManifest(manifestInput(f)), /PARENT_UNAVAILABLE/);
});

test('derived records circulate through portable storage, pool index, and reopened readback', t => {
  const f = fixture(), { lake, rootDir } = lakeFixture(t);
  const receipt = lake.syncRiverToPortableLake(syncInput(f));
  assert.equal(receipt.recordsSynced, 2);
  assert.equal(receipt.manifest.entries.length, 2);
  lake.close(); lake.initialize({ now: f.now + 2 });
  const row = lake.queryPool({ tenantId: 'owner' }).find(record => record.record_id === f.child.recordId);
  const retained = JSON.parse(readFileSync(join(rootDir, 'lake-repo', row.relative_path), 'utf8'));
  assert.equal(verifyLakeKnowledgeRecord(retained, { now: f.now + 2, resolveParent: f.resolveParent }).recordDigest, f.child.recordDigest);
  f.control.state = 'REVOKED';
  assert.throws(() => verifyLakeKnowledgeRecord(retained, { now: f.now + 2, resolveParent: f.resolveParent }), /PARENT_UNAVAILABLE/);
});

for (const mode of ['revoked', 'missing-resolver']) test(`portable batch preflight rejects ${mode} parents before any record or index writes`, t => {
  const f = fixture(), { lake } = lakeFixture(t);
  const request = syncInput(f);
  if (mode === 'revoked') f.control.state = 'REVOKED';
  else delete request.resolveParent;
  const before = readdirSync(lake.lakesDir).sort();
  assert.throws(() => lake.syncRiverToPortableLake(request), /PARENT_UNAVAILABLE/);
  assert.deepEqual(readdirSync(lake.lakesDir).sort(), before);
  assert.equal(lake.queryPool({ tenantId: 'owner' }).length, 0);
  assert.deepEqual(readdirSync(lake.riversDir), []);
});
