import test from 'node:test';
import assert from 'node:assert/strict';
import { hashPayload } from '../../public-repo-mesh/src/types.js';
import { bindWorkEvidence, verifyWorkEvidence, recordWorkReview, verifyWorkReview, workProofSummary } from '../src/engine/WorkEvidence.mjs';

const now = 1792800000000;
const h = hashPayload;
const input = (overrides = {}) => ({ tenantId: 'coastal', missionId: 'mission', taskId: 'task',
  producerId: 'worker', capability: 'research.inspect', sourceDigest: h('original'), artifactDigest: h('output'),
  requirementsDigest: h('checks'), policyDigest: h('local-only'), rightsDigest: h('private-approved'),
  recipientId: 'owner', expiresAt: now + 10000, parents: [], ...overrides });
const frame = overrides => bindWorkEvidence(input(overrides));
const review = evidence => recordWorkReview(evidence, { reviewerId: 'reviewer', decision: 'accepted',
  recordedAt: now, expiresAt: now + 1000 });

test('shared evidence and a host-scoped review verify without granting execution authority', () => {
  const evidence = frame(), receipt = review(evidence);
  assert.equal(verifyWorkEvidence(evidence, { current: evidence, now }).integrityVerified, true);
  assert.equal(verifyWorkReview(receipt, evidence, { current: evidence, reviewerId: 'reviewer', now }).reviewValid, true);
  assert.equal(receipt.authorityGranted, false);
  assert.equal(receipt.executionAllowed, false);
});

for (const [field, value] of Object.entries({ tenantId: 'other', missionId: 'other', taskId: 'other',
  producerId: 'other', capability: 'code.inspect', sourceDigest: h('new-source'), artifactDigest: h('new-output'),
  requirementsDigest: h('new-checks'), policyDigest: h('new-policy'), rightsDigest: h('revoked-rights'),
  recipientId: 'new-recipient', expiresAt: now + 20000 })) {
  test(`old review is blocked after ${field} changes`, () => {
    const evidence = frame(), current = frame({ [field]: value });
    assert.throws(() => verifyWorkReview(review(evidence), evidence, { current, reviewerId: 'reviewer', now }), /WORK_EVIDENCE_STALE/);
  });
}

test('independent reviewer scope, expiry, decision and self-review are enforced', () => {
  const evidence = frame(), receipt = review(evidence);
  assert.throws(() => verifyWorkReview(receipt, evidence, { current: evidence, reviewerId: 'stranger', now }), /WORK_REVIEW_REJECTED/);
  assert.throws(() => verifyWorkReview(receipt, evidence, { current: evidence, reviewerId: 'reviewer', now: now + 1000 }), /WORK_REVIEW_REJECTED/);
  assert.throws(() => recordWorkReview(evidence, { reviewerId: 'worker', decision: 'accepted', recordedAt: now, expiresAt: now + 1000 }), /WORK_REVIEW_REJECTED/);
  const rejected = recordWorkReview(evidence, { reviewerId: 'reviewer', decision: 'rejected', recordedAt: now, expiresAt: now + 1000 });
  assert.throws(() => verifyWorkReview(rejected, evidence, { current: evidence, reviewerId: 'reviewer', now }), /WORK_REVIEW_REJECTED/);
});

test('revocation of a grandparent blocks the derived summary; missing resolver fails closed', () => {
  const original = frame({ taskId: 'original' }), summary = frame({ taskId: 'summary', parents: [original.bindingDigest] });
  const descendant = frame({ taskId: 'descendant', parents: [summary.bindingDigest] });
  const controls = new Map([[original.bindingDigest, { binding: original, state: 'ACTIVE' }],
    [summary.bindingDigest, { binding: summary, state: 'ACTIVE' }]]);
  const options = { current: descendant, now, resolveParent: digest => controls.get(digest) };
  assert.equal(verifyWorkEvidence(descendant, options).ancestorsChecked, 2);
  assert.throws(() => verifyWorkEvidence(descendant, { current: descendant, now }), /PARENT_UNAVAILABLE/);
  for (const state of ['REVOKED', 'QUARANTINED', 'DELETED', 'EXPIRED']) {
    controls.get(original.bindingDigest).state = state;
    assert.throws(() => verifyWorkEvidence(descendant, options), /PARENT_UNAVAILABLE/);
  }
});

test('wrong-tenant, substituted, expired and malformed ancestor controls fail closed', () => {
  const parent = frame({ taskId: 'parent' }), child = frame({ parents: [parent.bindingDigest] });
  for (const resolved of [undefined, { binding: parent, state: 'ACTIVE', trusted: true },
    { binding: frame({ tenantId: 'other' }), state: 'ACTIVE' },
    { binding: frame({ artifactDigest: h('substitution') }), state: 'ACTIVE' }]) {
    assert.throws(() => verifyWorkEvidence(child, { current: child, now, resolveParent: () => resolved }));
  }
  assert.throws(() => verifyWorkEvidence(child, { current: child, now: now + 10000,
    resolveParent: () => ({ binding: parent, state: 'ACTIVE' }) }), /EXPIRED/);
});

test('tampered hashes, authority escalation and unknown fields are rejected', () => {
  const evidence = frame();
  for (const candidate of [{ ...evidence, artifactDigest: h('tampered') }, { ...evidence, authorityGranted: true },
    { ...evidence, privateBody: 'secret' }]) assert.throws(() => verifyWorkEvidence(candidate, { current: evidence, now }));
  const receipt = review(evidence);
  assert.throws(() => verifyWorkReview({ ...receipt, bindingDigest: h('tampered') }, evidence, { current: evidence, reviewerId: 'reviewer', now }));
});

test('proof summary excludes tenant, recipient, producer, task and private source bytes', () => {
  const summary = workProofSummary(frame());
  assert.deepEqual(Object.keys(summary).sort(), ['artifactDigest', 'authorityGranted', 'bindingDigest', 'parentCount', 'schema', 'sourceDigest'].sort());
  assert.ok(!JSON.stringify(summary).includes('coastal'));
  assert.equal(summary.authorityGranted, false);
});
