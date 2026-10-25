/**
 * DreamNet Knowledge Compiler — Pluggable Source Adapters
 * 
 * Cleanly interfaces external sources without hardwiring the compiler to any single source:
 * - Git repos / GitHub
 * - Agent receipts (ProofStack)
 * - ASI:One / Agentverse
 * - Spore federation
 * - Media Cortex
 * - Google / Workspace
 * - Research / Web
 * - University
 * - Business systems
 */

import crypto from 'node:crypto';
import type { RawSourceNode, ProofLevel } from '../contracts/KnowledgeClasses.ts';

export interface RawEvidencePayload {
  sourceId: string;
  sourceType: string;
  sourceRef: string;
  content: any;
  authority: 'EXTERNAL_DATA' | 'OPERATOR_GRANT' | 'SYSTEM_TELEMETRY';
  proofLevel: ProofLevel;
  timestamp?: string;
}

export interface SourceAdapter {
  readonly adapterId: string;
  readonly sourceType: string;
  fetchEvidence(): Promise<RawEvidencePayload[]>;
  normalizeToRawSourceNode(evidence: RawEvidencePayload): RawSourceNode;
}

export function canonicalJson(value: any): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalJson).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  return '{' + keys.map(k => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

export abstract class BaseSourceAdapter implements SourceAdapter {
  public readonly adapterId: string;
  public readonly sourceType: string;

  constructor(adapterId: string, sourceType: string) {
    this.adapterId = adapterId;
    this.sourceType = sourceType;
  }

  public abstract fetchEvidence(): Promise<RawEvidencePayload[]>;

  public normalizeToRawSourceNode(evidence: RawEvidencePayload): RawSourceNode {
    const rawContentStr = typeof evidence.content === 'string'
      ? evidence.content
      : canonicalJson(evidence.content);

    const rawPayloadHash = crypto
      .createHash('sha256')
      .update(rawContentStr)
      .digest('hex');

    return {
      id: evidence.sourceId,
      knowledgeClass: 'RAW_SOURCE',
      sourceType: this.sourceType,
      sourceRef: evidence.sourceRef,
      rawPayloadHash,
      rawPayload: evidence.content,
      ingestedAt: evidence.timestamp ?? new Date().toISOString(),
      authority: evidence.authority,
      proofLevel: evidence.proofLevel
    };
  }
}

// -----------------------------------------------------------------------------
// Concrete Adapters
// -----------------------------------------------------------------------------

export class GitRepoSourceAdapter extends BaseSourceAdapter {
  private readonly mockCommits: Array<{ commitSha: string; branch: string; diffSummary: string; proofLevel?: ProofLevel }>;

  constructor(mockCommits: Array<{ commitSha: string; branch: string; diffSummary: string; proofLevel?: ProofLevel }>) {
    super('adapter-git-repo', 'git-repo');
    this.mockCommits = mockCommits;
  }

  public async fetchEvidence(): Promise<RawEvidencePayload[]> {
    return this.mockCommits.map(c => ({
      sourceId: `git-${c.commitSha.slice(0, 12)}`,
      sourceType: 'git-repo',
      sourceRef: `repo:BrandonDucar/dream-net@${c.commitSha}`,
      content: { commitSha: c.commitSha, branch: c.branch, diffSummary: c.diffSummary },
      authority: 'OPERATOR_GRANT',
      proofLevel: c.proofLevel ?? 'P2'
    }));
  }
}

export class AgentReceiptSourceAdapter extends BaseSourceAdapter {
  private readonly receipts: Array<{ receiptId: string; principal: string; proofLevel: ProofLevel; data: any }>;

  constructor(receipts: Array<{ receiptId: string; principal: string; proofLevel: ProofLevel; data: any }>) {
    super('adapter-agent-receipt', 'agent-receipt');
    this.receipts = receipts;
  }

  public async fetchEvidence(): Promise<RawEvidencePayload[]> {
    return this.receipts.map(r => ({
      sourceId: r.receiptId,
      sourceType: 'agent-receipt',
      sourceRef: `proofstack:${r.receiptId}`,
      content: r.data,
      authority: 'SYSTEM_TELEMETRY',
      proofLevel: r.proofLevel
    }));
  }
}

export class FederationSourceAdapter extends BaseSourceAdapter {
  private readonly messages: Array<{ messageId: string; originDid: string; payload: any; proofLevel?: ProofLevel; signature?: string }>;

  constructor(messages: Array<{ messageId: string; originDid: string; payload: any; proofLevel?: ProofLevel; signature?: string }>) {
    super('adapter-federation', 'federation-mesh');
    this.messages = messages;
  }

  public async fetchEvidence(): Promise<RawEvidencePayload[]> {
    return this.messages.map(m => {
      // Invariant K05: Unsigned Spore/Agentverse proof claims cannot mint verified evidence (> P1)
      const isSigned = Boolean(m.signature);
      const proofLevel = isSigned ? (m.proofLevel ?? 'P1') : (m.proofLevel === 'P0' ? 'P0' : 'P1');
      return {
        sourceId: m.messageId,
        sourceType: 'federation-mesh',
        sourceRef: `spore:${m.originDid}/${m.messageId}`,
        content: m.payload,
        authority: 'EXTERNAL_DATA',
        proofLevel
      };
    });
  }
}

export class UniversitySourceAdapter extends BaseSourceAdapter {
  private readonly examReceipts: Array<{ receiptId: string; candidateDid: string; competencyId: string; score: number; passed: boolean }>;

  constructor(examReceipts: Array<{ receiptId: string; candidateDid: string; competencyId: string; score: number; passed: boolean }>) {
    super('adapter-university', 'university-receipt');
    this.examReceipts = examReceipts;
  }

  public async fetchEvidence(): Promise<RawEvidencePayload[]> {
    return this.examReceipts.map(e => ({
      sourceId: e.receiptId,
      sourceType: 'university-receipt',
      sourceRef: `university:exam:${e.receiptId}`,
      content: e,
      authority: 'SYSTEM_TELEMETRY',
      proofLevel: 'P2'
    }));
  }
}

export class GenericEvidenceSourceAdapter extends BaseSourceAdapter {
  private readonly items: RawEvidencePayload[];

  constructor(items: RawEvidencePayload[]) {
    super('adapter-generic', 'generic-evidence');
    this.items = items;
  }

  public async fetchEvidence(): Promise<RawEvidencePayload[]> {
    return this.items;
  }
}

export interface PiecesMemoryEvidenceItem {
  proposalId: string;
  claimId?: string;
  sourceAgentId: string;
  assignmentId: string;
  statement: string;
  receiptIds: string[];
  verifiedByQuorum: boolean;
  proofLevel?: ProofLevel;
}

export class PiecesMemorySourceAdapter extends BaseSourceAdapter {
  private readonly items: PiecesMemoryEvidenceItem[];

  constructor(items: PiecesMemoryEvidenceItem[]) {
    super('adapter-pieces-memory', 'pieces-memory');
    this.items = items;
  }

  public async fetchEvidence(): Promise<RawEvidencePayload[]> {
    return this.items.map(item => {
      // Epistemic Law 1: Raw data is not knowledge.
      // Unverified observations from Pieces remain EXTERNAL_DATA (P0).
      // Quorum-verified claims attested by Outside Claim Factory promote to SYSTEM_TELEMETRY (P2).
      const isVerified = Boolean(item.verifiedByQuorum);
      return {
        sourceId: item.claimId ?? `pieces-${item.proposalId}`,
        sourceType: 'pieces-memory',
        sourceRef: `pieces:proposal:${item.proposalId}`,
        content: {
          statement: item.statement,
          sourceAgentId: item.sourceAgentId,
          assignmentId: item.assignmentId,
          receiptIds: item.receiptIds,
          verifiedByQuorum: isVerified,
        },
        authority: isVerified ? 'SYSTEM_TELEMETRY' : 'EXTERNAL_DATA',
        proofLevel: isVerified ? (item.proofLevel ?? 'P2') : 'P0'
      };
    });
  }
}
