/**
 * ProofOf2026 — Isomorphic RFC 6962 Domain-Separated SHA-256 Merkle Engine
 * Zero external dependencies. Runs identically in Node.js 22+/24 and browsers
 * via Web Crypto API (`globalThis.crypto.subtle`).
 */

const encoder = new TextEncoder();

/**
 * Deterministically serialize any JSON-compatible value with lexicographically
 * sorted object keys so SHA-256 digests are identical across runtimes.
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalize(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalize(item === undefined ? null : item)).join(',') + ']';
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalize(value[k])).join(',') + '}';
}

/**
 * Convert Uint8Array to lowercase hexadecimal string.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

/**
 * Convert lowercase/uppercase hexadecimal string to Uint8Array.
 * @param {string} hex
 * @returns {Uint8Array}
 */
export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Compute raw SHA-256 digest of a Uint8Array.
 * @param {Uint8Array} data
 * @returns {Promise<Uint8Array>}
 */
export async function sha256Bytes(data) {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', data);
  return new Uint8Array(digest);
}

/**
 * RFC 6962 domain-separated leaf hash: SHA-256(0x00 || utf8(canonicalJson)).
 * Prevents second-preimage attacks between leaf and internal Merkle nodes.
 * @param {unknown} payload
 * @returns {Promise<{ canonical: string, hashBytes: Uint8Array, hashHex: string }>}
 */
export async function hashLeaf(payload) {
  const canonical = canonicalize(payload);
  const raw = encoder.encode(canonical);
  const prefixed = new Uint8Array(1 + raw.length);
  prefixed[0] = 0x00;
  prefixed.set(raw, 1);
  const hashBytes = await sha256Bytes(prefixed);
  return { canonical, hashBytes, hashHex: bytesToHex(hashBytes) };
}

/**
 * RFC 6962 domain-separated internal node hash: SHA-256(0x01 || left || right).
 * @param {Uint8Array} left
 * @param {Uint8Array} right
 * @returns {Promise<Uint8Array>}
 */
export async function hashNode(left, right) {
  const combined = new Uint8Array(1 + left.length + right.length);
  combined[0] = 0x01;
  combined.set(left, 1);
  combined.set(right, 1 + left.length);
  return sha256Bytes(combined);
}

/**
 * Extract canonical deterministic Merkle leaves from a ProofOf2026 archive object.
 * @param {object} archive
 * @returns {Array<{ id: string, kind: string, label: string, payload: object }>}
 */
export function buildArchiveLeaves(archive) {
  if (!archive || typeof archive !== 'object') {
    throw new Error('Archive object is required');
  }
  const leaves = [];

  leaves.push({
    id: `profile:${archive.handle}:${archive.year}`,
    kind: 'profile',
    label: `${archive.handle} (${archive.year} Summary)`,
    payload: {
      kind: 'profile',
      schemaVersion: archive.schemaVersion || '1.0.0',
      year: archive.year,
      handle: archive.handle,
      displayName: archive.displayName,
      location: archive.location || '',
      stats: archive.stats,
      languages: archive.languages || {}
    }
  });

  leaves.push({
    id: `cadence:${archive.handle}:${archive.year}`,
    kind: 'cadence',
    label: `${archive.year} Monthly Contribution Cadence`,
    payload: {
      kind: 'cadence',
      year: archive.year,
      handle: archive.handle,
      monthly: archive.monthly || {}
    }
  });

  const milestones = Array.isArray(archive.milestones) ? archive.milestones : [];
  for (const m of milestones) {
    leaves.push({
      id: `milestone:${m.id}`,
      kind: 'milestone',
      label: m.title,
      payload: {
        kind: 'milestone',
        id: m.id,
        title: m.title,
        category: m.category,
        date: m.date,
        language: m.language || 'TypeScript',
        repo: m.repo || '',
        summary: m.summary || '',
        impact: m.impact || ''
      }
    });
  }

  return leaves;
}

/**
 * Build a complete SHA-256 binary Merkle tree for a ProofOf2026 archive.
 * Odd layers duplicate the final node to remain balanced and deterministic.
 * @param {object} archive
 */
export async function computeArchiveMerkleTree(archive) {
  const leafSpecs = buildArchiveLeaves(archive);
  if (leafSpecs.length === 0) {
    throw new Error('Cannot compute Merkle tree with zero leaves');
  }

  const leaves = [];
  for (let i = 0; i < leafSpecs.length; i++) {
    const spec = leafSpecs[i];
    const hashed = await hashLeaf(spec.payload);
    leaves.push({
      index: i,
      id: spec.id,
      kind: spec.kind,
      label: spec.label,
      canonical: hashed.canonical,
      hashHex: hashed.hashHex,
      hashBytes: hashed.hashBytes
    });
  }

  const layers = [leaves.map((l) => l.hashBytes)];
  let current = layers[0];

  while (current.length > 1) {
    const next = [];
    for (let i = 0; i < current.length; i += 2) {
      const left = current[i];
      const right = i + 1 < current.length ? current[i + 1] : current[i];
      next.push(await hashNode(left, right));
    }
    layers.push(next);
    current = next;
  }

  const rootBytes = layers[layers.length - 1][0];
  const root = bytesToHex(rootBytes);

  return {
    root,
    leafCount: leaves.length,
    depth: layers.length - 1,
    leaves: leaves.map(({ hashBytes, ...rest }) => rest),
    layersHex: layers.map((layer) => layer.map(bytesToHex)),
    _layers: layers
  };
}

/**
 * Generate a Merkle inclusion proof for leaf at `leafIndex`.
 * @param {Awaited<ReturnType<typeof computeArchiveMerkleTree>>} tree
 * @param {number} leafIndex
 * @returns {Array<{ position: 'left' | 'right', hash: string }>}
 */
export function getInclusionProof(tree, leafIndex) {
  if (!tree || !Array.isArray(tree.layersHex)) {
    throw new Error('Valid Merkle tree required');
  }
  if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= tree.leafCount) {
    throw new RangeError(`Leaf index ${leafIndex} out of bounds (0..${tree.leafCount - 1})`);
  }
  const proof = [];
  let idx = leafIndex;
  for (let level = 0; level < tree.layersHex.length - 1; level++) {
    const layer = tree.layersHex[level];
    const isRight = idx % 2 === 1;
    const siblingIndex = isRight ? idx - 1 : idx + 1 < layer.length ? idx + 1 : idx;
    proof.push({
      position: isRight ? 'left' : 'right',
      hash: layer[siblingIndex]
    });
    idx = Math.floor(idx / 2);
  }
  return proof;
}

/**
 * Independently verify a leaf hash against a Merkle root using its inclusion proof.
 * @param {string} leafHashHex
 * @param {Array<{ position: 'left' | 'right', hash: string }>} proof
 * @param {string} expectedRootHex
 * @returns {Promise<{ valid: boolean, computedRoot: string }>}
 */
export async function verifyInclusionProof(leafHashHex, proof, expectedRootHex) {
  let acc = hexToBytes(leafHashHex);
  for (const step of proof) {
    const sibling = hexToBytes(step.hash);
    acc = step.position === 'left' ? await hashNode(sibling, acc) : await hashNode(acc, sibling);
  }
  const computedRoot = bytesToHex(acc);
  return {
    valid: computedRoot.toLowerCase() === String(expectedRootHex || '').toLowerCase(),
    computedRoot
  };
}

/**
 * Escape untrusted strings for safe text interpolation (defense-in-depth helper).
 * @param {unknown} value
 * @returns {string}
 */
export function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Validate external URLs to strictly allow only http(s) schemes.
 * @param {unknown} url
 * @returns {string | null}
 */
export function sanitizeHttpUrl(url) {
  if (typeof url !== 'string' || !url.trim()) return null;
  try {
    const parsed = new URL(url.trim());
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.href;
    }
    return null;
  } catch {
    return null;
  }
}
