import { z } from 'zod';
import { canonicalJson } from '../adapters/SourceAdapter.ts';
import { hashPayload } from '../../../public-repo-mesh/src/types.js';
import { bindWorkEvidence, verifyWorkEvidence, WorkEvidenceSchema } from './WorkEvidence.mjs';

export const MAX_GIT_LAKE_RECORD_BYTES = 65536;

export const HYDROLOGY_PRIOR_ART = Object.freeze({
  gitObjects: 'https://git-scm.com/book/en/v2/Git-Internals-Git-Objects',
  dolt: 'https://www.dolthub.com/docs/concepts/dolt/',
  lakeFS: 'https://docs.lakefs.io/dev/understand/data-structure/',
  gitLakePaper2026: 'https://arxiv.org/abs/2607.08319',
});

export const HYDROLOGY_LAYERS = Object.freeze({
  GIT_LAKES: 'Compact, reviewed knowledge records, schemas, manifests, lessons and evidence references',
  GIT_POOLS: 'Scoped working sets and query indexes using local SQLite/file tools',
  GIT_RIVERS: 'Validated changes, batched updates, handoffs and consumer acknowledgments',
  EXTERNAL_OBJECT_STORAGE: 'Large evidence bundles, media, datasets and bulky artifacts outside Git',
});

const ref = z.string().regex(/^[A-Za-z0-9_./:-]{1,180}$/);
const safeText = z.string().min(1).max(2000);
const sha256Hex = z.string().regex(/^[a-f0-9]{64}$/);
const gitCommitHex = z.string().regex(/^[a-f0-9]{40}$/);
const clock = z.number().int().nonnegative().max(8e15);

const EvidenceReferenceSchema = z.object({
  evidenceId: ref,
  digest: sha256Hex,
  byteLength: z.number().int().nonnegative().max(1024 * 1024 * 1024),
  storageLayer: z.enum(['GIT_LAKES', 'EXTERNAL_OBJECT_STORAGE', 'PRIVATE_LOCAL_EVIDENCE']),
  objectStorageRef: ref.optional(),
}).strict();

const AcceptanceCheckSchema = z.object({
  checkId: ref,
  passed: z.boolean(),
  verifierRef: ref,
  receiptDigest: sha256Hex,
}).strict();

const ConsumerAcknowledgmentSchema = z.object({
  consumerId: ref,
  acknowledgedRecordDigest: sha256Hex,
  acknowledgedAt: clock,
  receiptDigest: sha256Hex,
}).strict();

export const LakeKnowledgeRecordInputSchema = z.object({
  recordId: ref,
  tenantId: ref,
  producerId: ref,
  visibility: z.enum(['PRIVATE', 'PUBLIC_APPROVED']),
  publicationMotivation: z.enum([
    'PRIVATE_INTERNAL_ONLY',
    'INTENTIONAL_PUBLIC_SPECIFICATION',
    'FREE_HOSTING_OR_COMPUTE',
  ]).default('PRIVATE_INTERNAL_ONLY'),
  finding: z.object({
    title: safeText,
    reusableMechanic: safeText,
    limitations: z.array(safeText).min(1).max(32),
  }).strict(),
  sourceVersion: z.object({
    repositoryHead: gitCommitHex,
    snapshotDigest: sha256Hex,
    retentionPolicy: z.enum([
      'GIT_RETAINED_SOURCE',
      'EXTERNAL_OBJECT_STORAGE_PINNED',
      'BOUNDED_WINDOW_RETENTION',
      'PRIVATE_LOCAL_RETAINED',
    ]),
    evidenceRefs: z.array(EvidenceReferenceSchema).min(1).max(64),
  }).strict(),
  acceptanceChecks: z.array(AcceptanceCheckSchema).min(1).max(64),
  failures: z.array(safeText).max(64),
  contradictions: z.array(safeText).max(64),
  expiresAt: clock,
  derivationParents: z.array(sha256Hex).max(64).optional(),
}).strict();

export const hydrologyDigest = hashPayload;
const requireThat = (condition, code) => { if (!condition) throw new Error(code); };
const unique = values => new Set(values).size === values.length;

const status = z.enum(['REPORTED_UNVERIFIED', 'CONTESTED_CONTRADICTION_PRESENT', 'REVIEWED_USABLE_MECHANIC', 'RETAINED_WITH_FAILURES']);
const RecordSchema = z.object({
  schema: z.literal('dreamnet.git-lake-record.v1'), layer: z.literal('GIT_LAKES'),
  recordId: ref, tenantId: ref, producerId: ref, visibility: z.enum(['PRIVATE', 'PUBLIC_APPROVED']),
  compiledAt: clock, expiresAt: clock, status,
  finding: LakeKnowledgeRecordInputSchema.shape.finding,
  sourceVersion: LakeKnowledgeRecordInputSchema.shape.sourceVersion,
  acceptanceChecks: z.array(AcceptanceCheckSchema.extend({ verificationState: z.enum(['HOST_VERIFIED', 'REPORTED_ONLY']) }).strict()).min(1).max(64),
  failures: z.array(safeText).max(64), contradictions: z.array(safeText).max(64),
  consumerAcknowledgments: z.array(ConsumerAcknowledgmentSchema).max(64),
  epistemicBounds: z.object({ summaryOmitsRawHistory: z.literal(true), hashProvesMatchOnlyCannotRecreateMissingBytes: z.literal(true),
    requiresRetainedSourceOrPolicy: z.literal(true), unlimitedFreeDatabaseClaimed: z.literal(false),
    priorArtRefs: z.object(Object.fromEntries(Object.entries(HYDROLOGY_PRIOR_ART).map(([k, v]) => [k, z.literal(v)]))).strict() }).strict(),
  costBoundary: z.object({ storageCategory: z.literal('GIT_OBJECT_STORE_COMPACT_ONLY'), compilationCategory: z.literal('DETERMINISTIC_CPU'),
    synchronizationCategory: z.literal('GIT_PUSH_FETCH_QUOTA'), inferenceCategory: z.literal('SEPARATE_PROVIDER_METERED') }).strict(),
  authorityGranted: z.literal(false), executionAllowed: z.literal(false), remoteDelivered: z.literal(false),
  workEvidence: WorkEvidenceSchema.optional(),
  recordDigest: sha256Hex, byteLength: z.number().int().positive().max(MAX_GIT_LAKE_RECORD_BYTES),
}).strict();

function sealRecord(body) {
  const recordDigest = hydrologyDigest(body);
  let byteLength = 0;
  for (let i = 0; i < 8; i++) {
    const record = { ...body, byteLength, recordDigest };
    const measured = Buffer.byteLength(canonicalJson(record));
    if (measured === byteLength) {
      requireThat(measured <= MAX_GIT_LAKE_RECORD_BYTES, 'LAKE_RECORD_EXCEEDS_COMPACT_GIT_BUDGET');
      return record;
    }
    byteLength = measured;
  }
  throw Error('LAKE_RECORD_SIZE_UNSTABLE');
}

/** Integrity and policy checks only. A valid hash is not authenticated admission or truth. */
export function verifyLakeKnowledgeRecord(record, { now = Date.now(), resolveParent } = {}) {
  clock.parse(now);
  hydrologyDigest(record); // Validate strict JSON without invoking accessors or serialization hooks.
  const parsed = RecordSchema.safeParse(record);
  requireThat(parsed.success, 'LAKE_RECORD_SCHEMA_OR_POLICY_INVALID');
  const { recordDigest, byteLength, ...body } = parsed.data;
  requireThat(hydrologyDigest(body) === recordDigest, 'LAKE_RECORD_DIGEST_MISMATCH');
  requireThat(byteLength === Buffer.byteLength(canonicalJson(parsed.data)), 'LAKE_RECORD_BYTE_SIZE_MISMATCH');
  requireThat(body.compiledAt <= now && body.expiresAt > now && body.expiresAt > body.compiledAt, 'LAKE_RECORD_EXPIRED_OR_FUTURE');
  const { consumerAcknowledgments, ...base } = body;
  const prefix = [];
  let priorTime = body.compiledAt;
  for (const ack of consumerAcknowledgments) {
    requireThat(ack.consumerId !== body.producerId && ack.acknowledgedRecordDigest === hydrologyDigest({ ...base, consumerAcknowledgments: prefix }) &&
      ack.acknowledgedAt >= priorTime && ack.acknowledgedAt <= now, 'LAKE_ACK_LINEAGE_OR_TIME_INVALID');
    prefix.push(ack); priorTime = ack.acknowledgedAt;
  }
  requireThat(unique(consumerAcknowledgments.map(a => a.consumerId)), 'DUPLICATE_CONSUMER_ACKNOWLEDGMENT');
  if (body.workEvidence) verifyWorkEvidence(body.workEvidence, {
    current: lakeWorkEvidence(body, body.workEvidence.parents), now, resolveParent,
  });
  return structuredClone(parsed.data);
}

function lakeWorkEvidence(record, parents = []) {
  return bindWorkEvidence({ tenantId: record.tenantId, missionId: record.recordId, taskId: record.recordId,
    producerId: record.producerId, capability: 'knowledge.review', sourceDigest: hydrologyDigest(record.sourceVersion),
    artifactDigest: hydrologyDigest({ finding: record.finding, failures: record.failures, contradictions: record.contradictions }),
    requirementsDigest: hydrologyDigest(record.acceptanceChecks.map(({ checkId, passed, verifierRef, receiptDigest }) =>
      ({ checkId, passed, verifierRef, receiptDigest }))),
    policyDigest: hydrologyDigest({ authorityGranted: false, executionAllowed: false, remoteDelivered: false }),
    rightsDigest: hydrologyDigest({ visibility: record.visibility, retentionPolicy: record.sourceVersion.retentionPolicy }),
    recipientId: record.tenantId, expiresAt: record.expiresAt, parents,
  });
}

/**
 * Compiles an investigation into a compact, independently versioned GitLake knowledge record.
 * Enforces:
 * - No inline bulk artifacts (>64KB must live in EXTERNAL_OBJECT_STORAGE with a pinned digest)
 * - No making private material public merely to obtain free GitHub hosting or Actions compute
 * - Explicit lossy-projection & hash-is-not-backup epistemic bounds
 */
export function compileLakeKnowledgeRecord(input, { now = Date.now(), verifyAcceptance, resolveParent } = {}) {
  clock.parse(now);
  hydrologyDigest(input);
  const rawBytes = Buffer.byteLength(canonicalJson(input));
  requireThat(rawBytes <= MAX_GIT_LAKE_RECORD_BYTES, 'LAKE_RECORD_EXCEEDS_COMPACT_GIT_BUDGET');
  const parsed = LakeKnowledgeRecordInputSchema.parse(input);

  // Never make DreamNet material public merely to obtain free hosting or compute.
  requireThat(
    parsed.publicationMotivation !== 'FREE_HOSTING_OR_COMPUTE',
    'PUBLIC_EXPOSURE_FOR_FREE_QUOTA_FORBIDDEN',
  );
  requireThat(
    parsed.visibility === 'PRIVATE' || parsed.publicationMotivation === 'INTENTIONAL_PUBLIC_SPECIFICATION',
    'PUBLIC_VISIBILITY_REQUIRES_INTENTIONAL_SPECIFICATION',
  );
  requireThat(parsed.expiresAt > now, 'LAKE_RECORD_ALREADY_EXPIRED');
  requireThat(
    unique(parsed.sourceVersion.evidenceRefs.map(e => e.evidenceId)) &&
    unique(parsed.acceptanceChecks.map(c => c.checkId)),
    'DUPLICATE_EVIDENCE_OR_CHECK_ID',
  );

  for (const ev of parsed.sourceVersion.evidenceRefs) {
    if (ev.byteLength > MAX_GIT_LAKE_RECORD_BYTES) {
      requireThat(
        ev.storageLayer === 'PRIVATE_LOCAL_EVIDENCE' || (ev.storageLayer === 'EXTERNAL_OBJECT_STORAGE' && Boolean(ev.objectStorageRef)),
        'BULK_EVIDENCE_MUST_USE_EXTERNAL_OBJECT_STORAGE',
      );
    }
  }

  const inputDigest = hydrologyDigest(parsed);
  let acceptanceVerifiedByHost = false;
  if (typeof verifyAcceptance === 'function') {
    try {
      acceptanceVerifiedByHost = verifyAcceptance({ inputDigest, input: structuredClone(parsed),
        acceptanceChecks: structuredClone(parsed.acceptanceChecks) }) === true;
    } catch { /* Retain the claim as unverified if its host verifier is unavailable. */ }
  }

  const allChecksPassed = parsed.acceptanceChecks.every(c => c.passed === true);
  const hasUnresolvedContradictions = parsed.contradictions.length > 0;
  const status = !acceptanceVerifiedByHost
    ? 'REPORTED_UNVERIFIED'
    : hasUnresolvedContradictions
      ? 'CONTESTED_CONTRADICTION_PRESENT'
      : allChecksPassed && parsed.failures.length === 0
        ? 'REVIEWED_USABLE_MECHANIC'
        : 'RETAINED_WITH_FAILURES';

  const body = {
    schema: 'dreamnet.git-lake-record.v1',
    layer: 'GIT_LAKES',
    recordId: parsed.recordId,
    tenantId: parsed.tenantId,
    producerId: parsed.producerId,
    visibility: parsed.visibility,
    compiledAt: now,
    expiresAt: parsed.expiresAt,
    status,
    finding: parsed.finding,
    sourceVersion: parsed.sourceVersion,
    acceptanceChecks: parsed.acceptanceChecks.map(c => ({
      ...c,
      verificationState: acceptanceVerifiedByHost ? 'HOST_VERIFIED' : 'REPORTED_ONLY',
    })),
    failures: parsed.failures,
    contradictions: parsed.contradictions,
    consumerAcknowledgments: [],
    epistemicBounds: {
      summaryOmitsRawHistory: true,
      hashProvesMatchOnlyCannotRecreateMissingBytes: true,
      requiresRetainedSourceOrPolicy: true,
      unlimitedFreeDatabaseClaimed: false,
      priorArtRefs: HYDROLOGY_PRIOR_ART,
    },
    costBoundary: {
      storageCategory: 'GIT_OBJECT_STORE_COMPACT_ONLY',
      compilationCategory: 'DETERMINISTIC_CPU',
      synchronizationCategory: 'GIT_PUSH_FETCH_QUOTA',
      inferenceCategory: 'SEPARATE_PROVIDER_METERED',
    },
    authorityGranted: false,
    executionAllowed: false,
    remoteDelivered: false,
  };

  body.workEvidence = lakeWorkEvidence(parsed, parsed.derivationParents ?? []);
  verifyWorkEvidence(body.workEvidence, { current: body.workEvidence, now, resolveParent });
  return sealRecord(body);
}

/**
 * Records a GitRiver consumer acknowledgment on a compiled GitLake record without rewriting
 * unrelated records or fabricating independent verification.
 */
export function appendRiverConsumerAcknowledgment(record, ackInput, { now = Date.now(), verifyAcknowledgment, resolveParent } = {}) {
  clock.parse(now);
  record = verifyLakeKnowledgeRecord(record, { now, resolveParent });
  const { recordDigest, byteLength, ...bodyWithoutDigest } = record;
  requireThat(hydrologyDigest(bodyWithoutDigest) === recordDigest, 'LAKE_RECORD_DIGEST_MISMATCH');
  requireThat(record.expiresAt > now, 'CANNOT_ACKNOWLEDGE_EXPIRED_RECORD');

  const ack = ConsumerAcknowledgmentSchema.parse(ackInput);
  requireThat(ack.acknowledgedRecordDigest === recordDigest, 'ACK_RECORD_DIGEST_MISMATCH');
  requireThat(ack.consumerId !== record.producerId, 'SELF_ACKNOWLEDGMENT_REJECTED');
  requireThat(ack.acknowledgedAt <= now, 'FUTURE_ACKNOWLEDGMENT_REJECTED');
  requireThat(ack.acknowledgedAt >= record.compiledAt, 'ACK_TIME_BEFORE_COMPILATION');
  requireThat(
    !record.consumerAcknowledgments.some(existing => existing.consumerId === ack.consumerId),
    'DUPLICATE_CONSUMER_ACKNOWLEDGMENT',
  );

  const verified = typeof verifyAcknowledgment === 'function' &&
    verifyAcknowledgment({ recordDigest, record: structuredClone(record), acknowledgment: structuredClone(ack) }) === true;
  requireThat(verified, 'UNVERIFIED_CONSUMER_ACKNOWLEDGMENT_REJECTED');

  const updatedBody = {
    ...bodyWithoutDigest,
    consumerAcknowledgments: [...record.consumerAcknowledgments, ack],
  };
  return verifyLakeKnowledgeRecord(sealRecord(updatedBody), { now, resolveParent });
}

/**
 * Builds a compact GitLake manifest indexing small, independently versioned records
 * instead of rewriting one giant monolithic JSON file.
 */
export function compileLakeManifest({ tenantId, manifestId, records, now = Date.now(), resolveParent }) {
  ref.parse(tenantId);
  ref.parse(manifestId);
  clock.parse(now);
  requireThat(Array.isArray(records) && records.length > 0 && records.length <= 512, 'MANIFEST_RECORD_COUNT_INVALID');

  const entries = records.map(entry => {
    const { record: supplied, relativePath } = entry ?? {};
    ref.parse(relativePath);
    requireThat(
      /^lakes\/[A-Za-z0-9_-][A-Za-z0-9_./-]*\.json$/.test(relativePath) && !relativePath.includes('..') && !relativePath.includes('//'),
      'LAKE_RECORD_PATH_INVALID',
    );
    const record = verifyLakeKnowledgeRecord(supplied, { now, resolveParent });
    requireThat(record.tenantId === tenantId, 'MANIFEST_RECORD_BINDING_INVALID');
    const { recordDigest, byteLength, ...bodyWithoutDigest } = record;
    requireThat(hydrologyDigest(bodyWithoutDigest) === recordDigest, 'MANIFEST_RECORD_DIGEST_MISMATCH');
    requireThat(byteLength <= MAX_GIT_LAKE_RECORD_BYTES, 'MANIFEST_RECORD_OVERSIZED');
    return {
      recordId: record.recordId,
      relativePath,
      recordDigest,
      byteLength,
      status: record.status,
      expiresAt: record.expiresAt,
      acknowledgedByCount: record.consumerAcknowledgments.length,
    };
  });

  requireThat(
    unique(entries.map(e => e.recordId)) && unique(entries.map(e => e.relativePath)),
    'MONOLITHIC_OR_DUPLICATE_RECORD_PATH_REJECTED',
  );

  const manifestBody = {
    schema: 'dreamnet.git-lake-manifest.v1',
    layer: 'GIT_LAKES',
    tenantId,
    manifestId,
    compiledAt: now,
    architecture: 'SMALL_INDEPENDENTLY_VERSIONED_RECORDS_PLUS_MANIFEST',
    monolithicSingleFileUsed: false,
    entries,
    authorityGranted: false,
  };
  const result = {
    ...manifestBody,
    manifestDigest: hydrologyDigest(manifestBody),
  };
  requireThat(Buffer.byteLength(canonicalJson(result)) <= MAX_GIT_LAKE_RECORD_BYTES, 'LAKE_MANIFEST_EXCEEDS_COMPACT_GIT_BUDGET');
  return result;
}

const ProcessingLeverageInputSchema = z.object({
  tenantId: ref,
  missionId: ref,
  processingInput: z.object({
    tokensProcessed: z.number().int().nonnegative().max(1e15),
    modelCalls: z.number().int().nonnegative().max(1e9),
    allowanceUnitsConsumed: z.number().nonnegative().max(1e12),
    incrementalCashUsd: z.number().nonnegative().max(1e9),
    reasoningEffortProfile: z.enum(['DETERMINISTIC_ZERO_MODEL', 'STANDARD', 'HIGH', 'EXTRA_HIGH']),
    fastModeRunSharePct: z.number().min(0).max(100).optional(),
  }).strict(),
  acceptedOutcomes: z.array(z.object({
    outcomeId: ref,
    taskId: ref,
    verifierRef: ref,
    acceptanceReceiptDigest: sha256Hex,
    obligationsPassed: z.number().int().positive().max(10000),
  }).strict()).max(256),
  retainedArtifacts: z.array(z.object({
    artifactId: ref,
    layer: z.enum(['GIT_LAKES', 'GIT_POOLS', 'GIT_RIVERS', 'EXTERNAL_OBJECT_STORAGE']),
    artifactDigest: sha256Hex,
    sourceOutcomeId: ref,
    byteLength: z.number().int().positive().max(1024 * 1024 * 1024),
  }).strict()).max(256),
  verifiedReuses: z.array(z.object({
    reuseId: ref,
    artifactId: ref,
    artifactDigest: sha256Hex,
    consumerId: ref,
    producerId: ref,
    rediscoveryModelCalls: z.number().int().nonnegative().max(1e6),
    reparsedFiles: z.number().int().nonnegative().max(1e6),
    reuseReceiptDigest: sha256Hex,
  }).strict()).max(256),
}).strict();

/**
 * Evaluates the 4-stage compounding pipeline:
 *   Tokens & allowance consumed -> independently accepted outcomes -> retained artifacts -> verified reuse.
 *
 * Enforces:
 * - Raw token totals or PR counts alone never establish retention, reuse, user percentile, or dollar value.
 * - Verified reuse requires an independent host callback confirming each stage binding,
 *   a retained artifact bound to an accepted outcome, and zero rediscovery model calls on the reuse hit.
 */
export function compileProcessingLeverageConversion(input, { now = Date.now(), verifyStageBindings } = {}) {
  clock.parse(now);
  const parsed = ProcessingLeverageInputSchema.parse(input);
  requireThat(
    unique(parsed.acceptedOutcomes.map(o => o.outcomeId)) &&
    unique(parsed.retainedArtifacts.map(a => a.artifactId)) &&
    unique(parsed.verifiedReuses.map(r => r.reuseId)),
    'LEVERAGE_DUPLICATE_STAGE_IDS',
  );

  const outcomeIds = new Set(parsed.acceptedOutcomes.map(o => o.outcomeId));
  for (const artifact of parsed.retainedArtifacts) {
    requireThat(outcomeIds.has(artifact.sourceOutcomeId), 'RETAINED_ARTIFACT_WITHOUT_ACCEPTED_OUTCOME');
    if (artifact.layer === 'GIT_LAKES') {
      requireThat(artifact.byteLength <= MAX_GIT_LAKE_RECORD_BYTES, 'LAKE_ARTIFACT_EXCEEDS_COMPACT_LIMIT');
    }
  }

  const artifactsById = new Map(parsed.retainedArtifacts.map(a => [a.artifactId, a]));
  for (const reuse of parsed.verifiedReuses) {
    const target = artifactsById.get(reuse.artifactId);
    requireThat(target && target.artifactDigest === reuse.artifactDigest, 'REUSE_ARTIFACT_BINDING_MISMATCH');
  }

  const inputDigest = hydrologyDigest(parsed);
  const hostVerified = typeof verifyStageBindings === 'function' &&
    verifyStageBindings({ inputDigest, input: structuredClone(parsed) }) === true;

  const zeroRediscoveryReuses = parsed.verifiedReuses.filter(
    r => r.rediscoveryModelCalls === 0 && r.reparsedFiles === 0,
  );
  const crossAgentReuses = zeroRediscoveryReuses.filter(r => r.consumerId !== r.producerId);

  const conversionVerdict = !hostVerified
    ? 'UNVERIFIED_REPORTED_CONVERSION'
    : parsed.acceptedOutcomes.length === 0
      ? 'RAW_PROCESSING_ONLY_NO_ACCEPTED_OUTCOMES'
      : parsed.retainedArtifacts.length === 0
        ? 'ACCEPTED_OUTCOMES_NOT_RETAINED'
        : zeroRediscoveryReuses.length === 0
          ? 'RETAINED_WITHOUT_VERIFIED_REUSE'
          : 'COMPOUNDING_LEVERAGE_VERIFIED';

  const body = {
    schema: 'dreamnet.processing-leverage-conversion.v1',
    tenantId: parsed.tenantId,
    missionId: parsed.missionId,
    compiledAt: now,
    conversionVerdict,
    compoundingLeverageDemonstrated: conversionVerdict === 'COMPOUNDING_LEVERAGE_VERIFIED',
    hostVerified,
    funnel: {
      tokensProcessed: parsed.processingInput.tokensProcessed,
      modelCalls: parsed.processingInput.modelCalls,
      allowanceUnitsConsumed: parsed.processingInput.allowanceUnitsConsumed,
      incrementalCashUsd: parsed.processingInput.incrementalCashUsd,
      reasoningEffortProfile: parsed.processingInput.reasoningEffortProfile,
      independentlyAcceptedOutcomes: parsed.acceptedOutcomes.length,
      totalObligationsPassed: parsed.acceptedOutcomes.reduce((s, o) => s + o.obligationsPassed, 0),
      retainedArtifacts: parsed.retainedArtifacts.length,
      verifiedReuses: parsed.verifiedReuses.length,
      zeroRediscoveryReuses: zeroRediscoveryReuses.length,
      crossAgentReuses: crossAgentReuses.length,
    },
    epistemicLimits: {
      rawTokensMeasureProcessingNotValue: true,
      prCountMeasuresArtifactFormatNotImprovement: true,
      userPercentileEstablished: null,
      impliedDollarValueEstablished: null,
    },
    authorityGranted: false,
    executionAllowed: false,
  };
  return {
    ...body,
    conversionDigest: hydrologyDigest(body),
  };
}

const MriFindingSchema = z.object({
  findingId: ref,
  title: safeText,
  epistemicClass: z.enum(['OBSERVED_SOURCE_AST', 'HYPOTHESIS_NAME_BASED_HEURISTIC']),
  promotedAsDiscovery: z.boolean(),
}).strict();

const MriTeardownPipelineInputSchema = z.object({
  tenantId: ref,
  targetPath: ref,
  authorizedSourceAcquired: z.boolean(),
  currentSourceHash: sha256Hex,
  previousRetainedSourceHash: sha256Hex.optional(),
  retainedLakeRecordDigest: sha256Hex.optional(),
  mriToolIdentity: z.enum([
    'DREAMNET_ALPHAEVOLVE_SOFTWARE_MRI',
    'GOOGLE_ALPHAEVOLVE_EVALUATOR_SEARCH',
  ]),
  mriFindings: z.array(MriFindingSchema).min(1).max(64),
  unresolvedQuestions: z.array(safeText).max(32),
  reasoningModelCalls: z.number().int().nonnegative().max(1000),
  adaptationTestReceiptDigest: sha256Hex.optional(),
  wikiReaEntryDrafted: z.boolean().default(false),
  swarmAdoptionScope: z.enum([
    'NONE_INSPECTION_ONLY',
    'BOUNDED_SCHEDULER_SHIFT_WITH_RESOURCE_LIMITS',
    'UNBOUNDED_WHOLE_SWARM_CLAIM',
  ]).default('NONE_INSPECTION_ONLY'),
}).strict();

/**
 * Enforces the 6-stage teardown-to-adoption workflow:
 *   Acquire authorized source -> DreamNet AlphaEvolve/MRI teardown ->
 *   targeted reasoning only for unresolved questions -> test adaptations ->
 *   WikiREA -> bounded swarm adoption.
 */
export function compileMriTeardownToWikiReaPipeline(input, { now = Date.now(), verifyAdaptationTests } = {}) {
  clock.parse(now);
  const parsed = MriTeardownPipelineInputSchema.parse(input);
  requireThat(parsed.authorizedSourceAcquired === true, 'AUTHORIZED_SOURCE_REQUIRED');
  requireThat(
    parsed.mriToolIdentity === 'DREAMNET_ALPHAEVOLVE_SOFTWARE_MRI',
    'GOOGLE_ALPHAEVOLVE_IS_DISTINCT_FROM_DREAMNET_MRI_TEARDOWN',
  );
  requireThat(
    parsed.swarmAdoptionScope !== 'UNBOUNDED_WHOLE_SWARM_CLAIM',
    'EXISTING_SCHEDULER_CODE_DOES_NOT_PROVE_WHOLE_SWARM_MANAGEMENT',
  );

  // Canned, name-based MRI "superpower" outputs must stay labeled as hypotheses, never discoveries.
  for (const finding of parsed.mriFindings) {
    if (finding.epistemicClass === 'HYPOTHESIS_NAME_BASED_HEURISTIC') {
      requireThat(
        finding.promotedAsDiscovery === false,
        'CANNED_MRI_SUPERPOWER_MUST_REMAIN_HYPOTHESIS',
      );
    }
  }

  // Targeted reasoning is allowed only when unresolved questions remain after deterministic MRI scan.
  if (parsed.unresolvedQuestions.length === 0) {
    requireThat(
      parsed.reasoningModelCalls === 0,
      'UNNECESSARY_REASONING_WITHOUT_UNRESOLVED_QUESTIONS',
    );
  }

  const unchangedSourceSkipped = Boolean(
    parsed.previousRetainedSourceHash &&
    parsed.retainedLakeRecordDigest &&
    parsed.previousRetainedSourceHash === parsed.currentSourceHash,
  );
  if (unchangedSourceSkipped) {
    requireThat(parsed.reasoningModelCalls === 0, 'UNCHANGED_SOURCE_MUST_SKIP_REPEATED_ANALYSIS');
  }

  const adaptationsVerified = Boolean(
    parsed.adaptationTestReceiptDigest &&
    typeof verifyAdaptationTests === 'function' &&
    verifyAdaptationTests({
      targetPath: parsed.targetPath,
      currentSourceHash: parsed.currentSourceHash,
      adaptationTestReceiptDigest: parsed.adaptationTestReceiptDigest,
    }) === true,
  );

  if (parsed.swarmAdoptionScope === 'BOUNDED_SCHEDULER_SHIFT_WITH_RESOURCE_LIMITS') {
    requireThat(adaptationsVerified, 'SWARM_ADOPTION_REQUIRES_VERIFIED_ADAPTATION_TESTS');
  }

  const body = {
    schema: 'dreamnet.mri-wikirea-pipeline.v1',
    tenantId: parsed.tenantId,
    targetPath: parsed.targetPath,
    compiledAt: now,
    mriToolIdentity: parsed.mriToolIdentity,
    googleAlphaEvolveConflated: false,
    unchangedSourceSkipped,
    mriScanModelCalls: 0,
    targetedReasoningModelCalls: parsed.reasoningModelCalls,
    unresolvedQuestionsCount: parsed.unresolvedQuestions.length,
    observedAstFindingsCount: parsed.mriFindings.filter(f => f.epistemicClass === 'OBSERVED_SOURCE_AST').length,
    hypothesisSuperpowersCount: parsed.mriFindings.filter(f => f.epistemicClass === 'HYPOTHESIS_NAME_BASED_HEURISTIC').length,
    adaptationsVerified,
    wikiReaEntryDrafted: parsed.wikiReaEntryDrafted,
    swarmAdoptionScope: parsed.swarmAdoptionScope,
    costAndAllowanceHonesty: {
      localMriScanModelCalls: 0,
      outerConversationConsumesAllowance: true,
      zeroInferenceScanProvesZeroConversationCost: false,
      measuredDollarSavingsEstablished: null,
    },
    authorityGranted: false,
    executionAllowed: false,
  };
  return {
    ...body,
    pipelineDigest: hydrologyDigest(body),
  };
}
