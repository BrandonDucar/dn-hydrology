import { z } from 'zod';
import { hashPayload } from '../../../public-repo-mesh/src/types.js';

const ref = z.string().regex(/^[A-Za-z0-9_./:-]{1,180}$/);
const hex = z.string().regex(/^[a-f0-9]{64}$/);
const clock = z.number().int().nonnegative().max(8e15);
const Input = z.object({
  tenantId: ref, missionId: ref, taskId: ref, producerId: ref, capability: ref,
  sourceDigest: hex, artifactDigest: hex, requirementsDigest: hex, policyDigest: hex,
  rightsDigest: hex, recipientId: ref, expiresAt: clock.nullable(), parents: z.array(hex).max(64),
}).strict();
export const WorkEvidenceSchema = Input.extend({ schema: z.literal('dreamnet.work-evidence.v1'),
  authorityGranted: z.literal(false), executionAllowed: z.literal(false), bindingDigest: hex }).strict();
const Review = z.object({ schema: z.literal('dreamnet.work-review.v1'), bindingDigest: hex, reviewerId: ref,
  decision: z.enum(['accepted', 'changes_requested', 'rejected']), recordedAt: clock, expiresAt: clock,
  authorityGranted: z.literal(false), executionAllowed: z.literal(false), reviewDigest: hex }).strict();
const need = (condition, code) => { if (!condition) throw new Error(code); };

// A content binding is not a signature, permission grant, or claim that its contents are true.
export function bindWorkEvidence(input) {
  hashPayload(input);
  const parsed = Input.parse(input);
  need(new Set(parsed.parents).size === parsed.parents.length, 'WORK_EVIDENCE_DUPLICATE_PARENT');
  const body = { schema: 'dreamnet.work-evidence.v1', ...parsed, authorityGranted: false, executionAllowed: false };
  return { ...body, bindingDigest: hashPayload(body) };
}

function checkedBinding(value, now) {
  hashPayload(value);
  const parsed = WorkEvidenceSchema.parse(value);
  const { bindingDigest, ...body } = parsed;
  need(hashPayload(body) === bindingDigest && new Set(body.parents).size === body.parents.length, 'WORK_EVIDENCE_INTEGRITY_FAILED');
  need(body.expiresAt === null || body.expiresAt > now, 'WORK_EVIDENCE_EXPIRED');
  return parsed;
}

export function verifyWorkEvidence(value, { current, now = Date.now(), resolveParent } = {}) {
  clock.parse(now);
  const binding = checkedBinding(value, now);
  const expected = checkedBinding(current, now);
  need(binding.bindingDigest === expected.bindingDigest, 'WORK_EVIDENCE_STALE');
  const visited = new Set(), active = new Set();
  const visit = digest => {
    need(!active.has(digest), 'WORK_EVIDENCE_PARENT_CYCLE');
    if (visited.has(digest)) return;
    need(visited.size + active.size < 128, 'WORK_EVIDENCE_PARENT_BUDGET');
    need(typeof resolveParent === 'function', 'WORK_EVIDENCE_PARENT_UNAVAILABLE');
    let parent;
    try { parent = resolveParent(digest); } catch { throw new Error('WORK_EVIDENCE_PARENT_UNAVAILABLE'); }
    need(parent && Object.keys(parent).length === 2 && parent.state === 'ACTIVE' && parent.binding,
      'WORK_EVIDENCE_PARENT_UNAVAILABLE');
    const p = checkedBinding(parent.binding, now);
    need(p.bindingDigest === digest && p.tenantId === binding.tenantId, 'WORK_EVIDENCE_PARENT_SCOPE_MISMATCH');
    active.add(digest);
    for (const ancestor of p.parents) visit(ancestor);
    active.delete(digest); visited.add(digest);
  };
  for (const parent of binding.parents) visit(parent);
  return { integrityVerified: true, currentBindingVerified: true, ancestorsChecked: visited.size,
    authenticityVerified: false, authorityGranted: false, executionAllowed: false };
}

export function recordWorkReview(binding, { reviewerId, decision, recordedAt, expiresAt }) {
  const evidence = checkedBinding(binding, clock.parse(recordedAt));
  ref.parse(reviewerId); clock.parse(expiresAt);
  need(reviewerId !== evidence.producerId && expiresAt > recordedAt
    && (evidence.expiresAt === null || expiresAt <= evidence.expiresAt), 'WORK_REVIEW_REJECTED');
  const body = { schema: 'dreamnet.work-review.v1', bindingDigest: evidence.bindingDigest,
    reviewerId, decision, recordedAt, expiresAt, authorityGranted: false, executionAllowed: false };
  return Review.parse({ ...body, reviewDigest: hashPayload(body) });
}

// The host supplies the current context, authorized reviewer and current parent controls.
export function verifyWorkReview(value, binding, options) {
  const result = verifyWorkEvidence(binding, options);
  hashPayload(value);
  const review = Review.parse(value), { reviewDigest, ...body } = review;
  const now = options.now ?? Date.now();
  need(hashPayload(body) === reviewDigest && review.bindingDigest === binding.bindingDigest
    && review.reviewerId === options.reviewerId && review.reviewerId !== binding.producerId
    && review.decision === 'accepted' && review.recordedAt <= now && review.expiresAt > now
    && review.expiresAt > review.recordedAt
    && (binding.expiresAt === null || review.expiresAt <= binding.expiresAt), 'WORK_REVIEW_REJECTED');
  return { ...result, reviewValid: true, humanPresenceVerified: false };
}

// Minimal portable metadata, not permission to publish even the hashes.
export function workProofSummary(value) {
  hashPayload(value);
  const binding = WorkEvidenceSchema.parse(value);
  const { bindingDigest, ...body } = binding;
  need(hashPayload(body) === bindingDigest, 'WORK_EVIDENCE_INTEGRITY_FAILED');
  return { schema: 'dreamnet.work-proof-summary.v1', bindingDigest,
    sourceDigest: binding.sourceDigest, artifactDigest: binding.artifactDigest,
    parentCount: binding.parents.length, authorityGranted: false };
}
