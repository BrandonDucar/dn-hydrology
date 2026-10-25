import crypto from 'node:crypto';
import { types as utilTypes } from 'node:util';

/**
 * Valid functional clusters in the DreamNet Public Satellite Mesh
 */
export const SATELLITE_CLUSTERS = [
  'financial-markets',
  'farcaster-curation',
  'culture-audio',
  'agent-os',
  'physical-iot',
  'identity'
];

/**
 * Valid satellite states
 */
export const SATELLITE_STATUSES = [
  'active',
  'active_pr_pending',
  'live_october_3',
  'prototype',
  'mainnet_protocol_27',
  'canonical_contracts',
  'active_paper_beta',
  'public_showcase',
  'mini_app_v2',
  'active_lab',
  'active_mcp',
  'phase_1_static',
  '72_manifests',
  'demo_ready'
];

export const SATELLITE_HASH_PROFILE = 'dreamnet.mesh.sha256.canonical-json.v2';

// JSON-only, recursive UTF-16 key sorting; no replacer whitelist or toJSON hooks.
// Kept in JS for this dependency-free package, which has no TypeScript build step.
function canonicalJson(value) {
  const ancestors = new Set();
  let nodes = 0;
  function visit(item, depth) {
    if (++nodes > 10000 || depth > 100) throw new Error('JSON_LIMIT_EXCEEDED');
    if (item === null) return 'null';
    if (typeof item === 'string' || typeof item === 'boolean') return JSON.stringify(item);
    if (typeof item === 'number' && Number.isFinite(item)) return JSON.stringify(item);
    if (typeof item !== 'object' || utilTypes.isProxy(item)) throw new Error('NON_JSON_VALUE');
    if (ancestors.has(item)) throw new Error('CYCLIC_JSON');
    ancestors.add(item);
    try {
      if (Object.getOwnPropertySymbols(item).length) throw new Error('NON_JSON_KEYS');
      const descriptors = Object.getOwnPropertyDescriptors(item);
      if (Array.isArray(item)) {
        const length = descriptors.length.value;
        if (length > 10000) throw new Error('JSON_LIMIT_EXCEEDED');
        if (Object.keys(descriptors).length !== length + 1) throw new Error('NON_JSON_ARRAY');
        const values = [];
        for (let i = 0; i < length; i++) {
          const descriptor = descriptors[i];
          if (!descriptor?.enumerable || !('value' in descriptor)) throw new Error('NON_JSON_ARRAY');
          values.push(visit(descriptor.value, depth + 1));
        }
        return '[' + values.join(',') + ']';
      }
      const prototype = Object.getPrototypeOf(item);
      if (prototype !== Object.prototype && prototype !== null) throw new Error('NON_JSON_OBJECT');
      return '{' + Object.keys(descriptors).sort().map(key => {
        const descriptor = descriptors[key];
        if (!descriptor.enumerable || !('value' in descriptor)) throw new Error('NON_JSON_PROPERTY');
        return JSON.stringify(key) + ':' + visit(descriptor.value, depth + 1);
      }).join(',') + '}';
    } finally {
      ancestors.delete(item);
    }
  }
  return visit(value, 0);
}

/** SHA-256 of strict canonical JSON. Not a signature or proof of provenance. */
export function hashPayload(payload) {
  const normalized = canonicalJson(payload);
  return crypto.createHash('sha256').update(normalized).digest('hex');
}

/**
 * Standard verifiable satellite receipt envelope
 * @param {Object} params
 * @param {string} params.schemaType
 * @param {string} params.satelliteRepo
 * @param {string} params.cluster
 * @param {Record<string, any>} params.details
 * @returns {Record<string, any>} Verifiable receipt
 */
export function createSatelliteReceipt({ schemaType, satelliteRepo, cluster, details }) {
  if (![schemaType, satelliteRepo, cluster].every(value => typeof value === 'string' && value.trim())) {
    throw new Error('schemaType, satelliteRepo, and cluster are required for satellite receipt');
  }
  if (!details || typeof details !== 'object' || Array.isArray(details)) {
    throw new Error('details must be a JSON object for satellite receipt');
  }

  const timestamp = new Date().toISOString();
  const receiptBody = JSON.parse(canonicalJson({
    receiptId: `rcpt_${crypto.randomUUID()}`,
    hashProfile: SATELLITE_HASH_PROFILE,
    schemaType,
    satelliteRepo,
    cluster,
    details,
    timestamp,
  }));
  const receiptHash = hashPayload(receiptBody);

  return {
    receiptHash,
    ...receiptBody,
  };
}

/** Checks content consistency only. Legacy receipts cannot establish nested integrity. */
export function verifySatelliteReceipt(receipt) {
  const result = status => ({
    status,
    integrityVerified: status === 'HASH_MATCH',
    authenticityVerified: false,
    authorityGranted: false,
  });
  try {
    const snapshot = JSON.parse(canonicalJson(receipt));
    if (!snapshot || typeof snapshot !== 'object' || Array.isArray(snapshot)) return result('INVALID_RECEIPT');
    const requiredStrings = ['receiptId', 'receiptHash', 'schemaType', 'satelliteRepo', 'cluster', 'timestamp'];
    if (!requiredStrings.every(key => Object.hasOwn(snapshot, key) && typeof snapshot[key] === 'string' && snapshot[key].trim())) {
      return result('INVALID_RECEIPT');
    }
    if (!/^[a-f0-9]{64}$/.test(snapshot.receiptHash) || !Object.hasOwn(snapshot, 'details') ||
        !snapshot.details || typeof snapshot.details !== 'object' || Array.isArray(snapshot.details)) {
      return result('INVALID_RECEIPT');
    }
    if (!Object.hasOwn(snapshot, 'hashProfile')) return result('LEGACY_UNVERIFIED');
    if (snapshot.hashProfile !== SATELLITE_HASH_PROFILE) return result('UNSUPPORTED_HASH_PROFILE');
    const { receiptHash, ...body } = snapshot;
    return result(hashPayload(body) === receiptHash ? 'HASH_MATCH' : 'HASH_MISMATCH');
  } catch {
    return result('INVALID_RECEIPT');
  }
}
