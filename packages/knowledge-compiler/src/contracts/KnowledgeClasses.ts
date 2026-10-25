/**
 * DreamNet Knowledge Compiler — Knowledge Classes & Epistemic Hierarchy
 * 
 * Enforces the 8 Knowledge Classes and Epistemic Proof Levels (P0 - P5).
 */

import { z } from 'zod';

export const KnowledgeClassSchema = z.enum([
  'RAW_SOURCE',
  'OBSERVATION',
  'INFERENCE',
  'VERIFIED_FACT',
  'INSTITUTIONAL_SYNTHESIS',
  'CURRENT_OPERATIONAL_STATE',
  'DECISION',
  'CONSTITUTIONAL_INVARIANT'
]);
export type KnowledgeClass = z.infer<typeof KnowledgeClassSchema>;

export const ProofLevelSchema = z.enum(['P0', 'P1', 'P2', 'P3', 'P4', 'P5']);
export type ProofLevel = z.infer<typeof ProofLevelSchema>;

export const PROOF_WEIGHT_VALUES: Record<ProofLevel, number> = {
  P0: 0,
  P1: 1,
  P2: 2,
  P3: 3,
  P4: 4,
  P5: 5
};

export const EpistemicStatusSchema = z.enum([
  'ACTIVE',
  'PROVISIONAL',
  'DISPUTED',
  'CONTRADICTED',
  'INVALIDATED',
  'REVOKED'
]);
export type EpistemicStatus = z.infer<typeof EpistemicStatusSchema>;

export interface ProvenanceMetadata {
  compilerAgentDid: string;
  compilerHarness: string;
  compilerModel: string;
  compiledAt: string;
  signature?: string;
}

export interface RawSourceNode {
  id: string;
  knowledgeClass: 'RAW_SOURCE';
  sourceType: string; // 'git-repo' | 'receipt' | 'telemetry' | 'agentverse' | 'spore' | 'university'
  sourceRef: string; // URI, commit hash, or receipt ID
  rawPayloadHash: string; // SHA-256 of raw data (raw data remains immutable)
  rawPayload?: any;
  ingestedAt: string;
  authority: 'EXTERNAL_DATA' | 'OPERATOR_GRANT' | 'SYSTEM_TELEMETRY';
  proofLevel: ProofLevel;
}

export interface ClaimNode {
  id: string;
  knowledgeClass: KnowledgeClass;
  subject: string;
  predicate: string;
  object: any;
  epistemicStatus: EpistemicStatus;
  proofLevel: ProofLevel;
  confidenceScore: number; // 0.0 to 1.0
  sourceIds: string[]; // Upstream root source references
  observationIds: string[]; // Upstream direct observations
  sourceDigests?: Record<string, string>; // Root source payload hashes for lifecycle evidence
  provenance: ProvenanceMetadata;
  validFrom: string;
  validUntil?: string;
  revokedAt?: string;
  revocationReason?: string;
}

export interface ContradictionRecord {
  contradictionId: string;
  existingClaimId: string;
  existingProposition: string;
  existingProofLevel: ProofLevel;
  conflictingClaimId: string;
  conflictingProposition: string;
  conflictingProofLevel: ProofLevel;
  conflictType: 'MUTUALLY_EXCLUSIVE' | 'TEMPORAL_DRIFT' | 'EPISTEMIC_DISPUTE';
  detectedAt: string;
  resolutionStatus: 'UNRESOLVED' | 'RESOLVED_BY_PROOF_WEIGHT' | 'RESOLVED_BY_HUMAN_DECISION';
  authoritativeClaimId?: string;
  resolutionRationale?: string;
}
