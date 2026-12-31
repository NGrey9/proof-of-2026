/**
 * ProofOf2026 — Isomorphic Zero-Dependency Solana Wire Codec & Devnet RPC Client
 * Implements Base58, Compact-u16, Legacy Transaction Message serialization,
 * SPL Memo Program v2 instruction encoding/extraction, and live Devnet JSON-RPC.
 */

export const SOLANA_DEVNET_RPC = 'https://api.devnet.solana.com';
export const SPL_MEMO_PROGRAM_ID = 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr';
export const SOLANA_EXPLORER_BASE = 'https://explorer.solana.com';

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_MAP = new Map(
  Array.from(BASE58_ALPHABET).map((ch, idx) => [ch, BigInt(idx)])
);

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: false });

/**
 * Encode Uint8Array to Bitcoin/Solana Base58 string.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function base58Encode(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError('Expected Uint8Array for base58Encode');
  }
  if (bytes.length === 0) return '';

  let leadingZeros = 0;
  while (leadingZeros < bytes.length && bytes[leadingZeros] === 0) {
    leadingZeros++;
  }

  let value = 0n;
  for (let i = leadingZeros; i < bytes.length; i++) {
    value = (value << 8n) | BigInt(bytes[i]);
  }

  const chars = [];
  while (value > 0n) {
    const rem = Number(value % 58n);
    chars.push(BASE58_ALPHABET[rem]);
    value = value / 58n;
  }

  return '1'.repeat(leadingZeros) + chars.reverse().join('');
}

/**
 * Decode Solana Base58 string to Uint8Array.
 * @param {string} input
 * @returns {Uint8Array}
 */
export function base58Decode(input) {
  if (typeof input !== 'string') {
    throw new TypeError('Expected string for base58Decode');
  }
  if (input.length === 0) return new Uint8Array(0);

  let leadingOnes = 0;
  while (leadingOnes < input.length && input[leadingOnes] === '1') {
    leadingOnes++;
  }

  let value = 0n;
  for (let i = leadingOnes; i < input.length; i++) {
    const digit = BASE58_MAP.get(input[i]);
    if (digit === undefined) {
      throw new Error(`Invalid Base58 character "${input[i]}" at position ${i}`);
    }
    value = value * 58n + digit;
  }

  const body = [];
  while (value > 0n) {
    body.push(Number(value & 0xffn));
    value >>= 8n;
  }
  body.reverse();

  const out = new Uint8Array(leadingOnes + body.length);
  out.set(body, leadingOnes);
  return out;
}

/**
 * Encode a non-negative integer (< 65536) in Solana's compact-u16 format.
 * @param {number} value
 * @returns {Uint8Array}
 */
export function encodeCompactU16(value) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff) {
    throw new RangeError(`compact-u16 value out of range: ${value}`);
  }
  const bytes = [];
  let rem = value;
  while (true) {
    let elem = rem & 0x7f;
    rem >>= 7;
    if (rem === 0) {
      bytes.push(elem);
      break;
    }
    elem |= 0x80;
    bytes.push(elem);
  }
  return new Uint8Array(bytes);
}

/**
 * Decode compact-u16 starting at offset.
 * @param {Uint8Array} bytes
 * @param {number} offset
 * @returns {{ value: number, nextOffset: number }}
 */
export function decodeCompactU16(bytes, offset = 0) {
  let value = 0;
  let shift = 0;
  let pos = offset;
  while (pos < bytes.length) {
    const byte = bytes[pos++];
    value |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value, nextOffset: pos };
    }
    shift += 7;
    if (shift > 14) {
      throw new Error('Malformed compact-u16 encoding');
    }
  }
  throw new Error('Unexpected end of buffer decoding compact-u16');
}

/**
 * Concatenate multiple Uint8Array chunks into one contiguous buffer.
 * @param {Uint8Array[]} chunks
 * @returns {Uint8Array}
 */
export function concatBytes(chunks) {
  const total = chunks.reduce((sum, c) => sum + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

/**
 * Encode Uint8Array to Base64 (isomorphic Node.js + Browser).
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToBase64(bytes) {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

/**
 * Decode Base64 to Uint8Array (isomorphic Node.js + Browser).
 * @param {string} b64
 * @returns {Uint8Array}
 */
export function base64ToBytes(b64) {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(b64, 'base64'));
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

/**
 * Format canonical ProofOf2026 SPL Memo payload.
 * Spec: PROOFOF2026|<handle>|merkle:<root>|repos:<n>|prs:<n>
 * @param {{ handle: string, merkleRoot: string, repos: number, prs: number }} params
 * @returns {string}
 */
export function formatProofMemo({ handle, merkleRoot, repos, prs }) {
  const cleanHandle = String(handle || '').trim().replace(/[|\r\n]/g, '');
  const cleanRoot = String(merkleRoot || '').trim().toLowerCase();
  if (!cleanHandle) throw new Error('Handle is required for SPL Memo');
  if (!/^[0-9a-f]{64}$/.test(cleanRoot)) {
    throw new Error('Merkle root must be a 64-char lowercase hex SHA-256 digest');
  }
  const repoCount = Math.max(0, Math.floor(Number(repos) || 0));
  const prCount = Math.max(0, Math.floor(Number(prs) || 0));
  return `PROOFOF2026|${cleanHandle}|merkle:${cleanRoot}|repos:${repoCount}|prs:${prCount}`;
}

/**
 * Strictly parse a ProofOf2026 SPL Memo payload.
 * @param {string} memoText
 * @returns {{ valid: boolean, prefix?: string, handle?: string, merkleRoot?: string, repos?: number, prs?: number, raw: string }}
 */
export function parseProofMemo(memoText) {
  const raw = String(memoText ?? '').trim();
  const match = raw.match(
    /^PROOFOF2026\|([A-Za-z0-9._-]+)\|merkle:([0-9a-fA-F]{64})\|repos:(\d+)\|prs:(\d+)$/
  );
  if (!match) {
    return { valid: false, raw };
  }
  return {
    valid: true,
    prefix: 'PROOFOF2026',
    handle: match[1],
    merkleRoot: match[2].toLowerCase(),
    repos: Number(match[3]),
    prs: Number(match[4]),
    raw
  };
}

/**
 * Build a Solana Legacy Message (v0-compatible legacy wire format) containing
 * a single SPL Memo v2 instruction signed by `feePayerPubkey`.
 *
 * Account keys:
 *   [0] feePayerPubkey (writable, signer)
 *   [1] SPL_MEMO_PROGRAM_ID (read-only, unsigned)
 *
 * Header: [1 required sig, 0 read-only signed, 1 read-only unsigned]
 *
 * @param {{ feePayerPubkey: string | Uint8Array, recentBlockhash: string, memoText: string }} params
 * @returns {{ messageBytes: Uint8Array, memoBytes: Uint8Array, programId: string }}
 */
export function buildMemoTransactionMessage({ feePayerPubkey, recentBlockhash, memoText }) {
  const payerBytes =
    typeof feePayerPubkey === 'string' ? base58Decode(feePayerPubkey) : feePayerPubkey;
  if (!(payerBytes instanceof Uint8Array) || payerBytes.length !== 32) {
    throw new Error('feePayerPubkey must decode to 32 bytes');
  }

  const programBytes = base58Decode(SPL_MEMO_PROGRAM_ID);
  if (programBytes.length !== 32) {
    throw new Error('Invalid SPL Memo program ID length');
  }

  const blockhashBytes = base58Decode(recentBlockhash);
  if (blockhashBytes.length !== 32) {
    throw new Error('recentBlockhash must decode to 32 bytes');
  }

  const memoBytes = utf8Encoder.encode(memoText);
  if (memoBytes.length === 0 || memoBytes.length > 566) {
    throw new RangeError(`SPL Memo payload must be 1..566 bytes (got ${memoBytes.length})`);
  }

  // Header: numRequiredSignatures=1, numReadonlySignedAccounts=0, numReadonlyUnsignedAccounts=1
  const header = new Uint8Array([1, 0, 1]);
  const accountKeysCount = encodeCompactU16(2);

  // Single instruction referencing programIdIndex=1, accounts=[0] (feePayer as memo signer), data=memoBytes
  const instructionCount = encodeCompactU16(1);
  const programIdIndex = new Uint8Array([1]);
  const accountIndicesLen = encodeCompactU16(1);
  const accountIndices = new Uint8Array([0]);
  const dataLen = encodeCompactU16(memoBytes.length);

  const messageBytes = concatBytes([
    header,
    accountKeysCount,
    payerBytes,
    programBytes,
    blockhashBytes,
    instructionCount,
    programIdIndex,
    accountIndicesLen,
    accountIndices,
    dataLen,
    memoBytes
  ]);

  return {
    messageBytes,
    memoBytes,
    programId: SPL_MEMO_PROGRAM_ID
  };
}

/**
 * Assemble a complete Solana wire transaction from signatures + compiled message bytes.
 * For unsigned transaction inspection, pass `[new Uint8Array(64)]`.
 * @param {{ signatures: Uint8Array[], messageBytes: Uint8Array }} params
 * @returns {Uint8Array}
 */
export function serializeSolanaTransaction({ signatures, messageBytes }) {
  if (!Array.isArray(signatures) || signatures.length === 0) {
    throw new Error('At least one 64-byte signature slot is required');
  }
  for (const sig of signatures) {
    if (!(sig instanceof Uint8Array) || sig.length !== 64) {
      throw new Error('Each Solana signature must be exactly 64 bytes');
    }
  }
  return concatBytes([encodeCompactU16(signatures.length), ...signatures, messageBytes]);
}

/**
 * Extract the SPL Memo UTF-8 payload from a Solana `getTransaction` JSON-RPC result.
 * Supports `jsonParsed`, `json` (Base58 instruction data), and `meta.logMessages`.
 * Verifies the instruction actually invokes `MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`.
 *
 * @param {object} txResult
 * @returns {{ found: boolean, memo?: string, programId?: string, source?: string, signer?: string }}
 */
export function extractMemoFromTransaction(txResult) {
  if (!txResult || typeof txResult !== 'object') {
    return { found: false };
  }

  const message = txResult.transaction?.message;
  const accountKeys = Array.isArray(message?.accountKeys)
    ? message.accountKeys.map((k) => (typeof k === 'string' ? k : k?.pubkey || ''))
    : [];
  const signer = accountKeys[0] || undefined;

  const instructions = Array.isArray(message?.instructions) ? message.instructions : [];
  for (const ix of instructions) {
    const resolvedProgramId =
      ix.programId ||
      (typeof ix.programIdIndex === 'number' ? accountKeys[ix.programIdIndex] : '');

    if (resolvedProgramId !== SPL_MEMO_PROGRAM_ID) continue;

    // 1. jsonParsed format: parsed string directly
    if (typeof ix.parsed === 'string' && ix.parsed.length > 0) {
      return {
        found: true,
        memo: ix.parsed,
        programId: SPL_MEMO_PROGRAM_ID,
        source: 'instruction.parsed',
        signer
      };
    }

    // 2. json format: Base58-encoded raw UTF-8 bytes in ix.data
    if (typeof ix.data === 'string' && ix.data.length > 0) {
      try {
        const decoded = utf8Decoder.decode(base58Decode(ix.data));
        if (decoded) {
          return {
            found: true,
            memo: decoded,
            programId: SPL_MEMO_PROGRAM_ID,
            source: 'instruction.data.base58',
            signer
          };
        }
      } catch {
        // Fallback to logMessages below
      }
    }
  }

  // 3. Fallback: Program log line emitted by SPL Memo v2 when program was invoked
  const logs = Array.isArray(txResult.meta?.logMessages) ? txResult.meta.logMessages : [];
  const invokedMemoProgram = logs.some((line) =>
    String(line).includes(`Program ${SPL_MEMO_PROGRAM_ID} invoke`)
  );
  if (invokedMemoProgram) {
    for (const line of logs) {
      const m = String(line).match(/^Program log: Memo \(len \d+\): "(.+)"$/);
      if (m) {
        return {
          found: true,
          memo: m[1],
          programId: SPL_MEMO_PROGRAM_ID,
          source: 'meta.logMessages',
          signer
        };
      }
    }
  }

  return { found: false, signer };
}

/**
 * Perform a JSON-RPC 2.0 POST call against Solana Devnet RPC.
 * @param {string} method
 * @param {unknown[]} params
 * @param {{ rpcUrl?: string, fetchImpl?: typeof fetch, timeoutMs?: number }} [options]
 */
export async function solanaRpc(method, params = [], options = {}) {
  const rpcUrl = options.rpcUrl || SOLANA_DEVNET_RPC;
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? 15000;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(rpcUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      signal: controller.signal
    });
    if (!response.ok) {
      throw new Error(`Solana RPC HTTP ${response.status} on ${method}`);
    }
    const payload = await response.json();
    if (payload.error) {
      const msg = payload.error.message || JSON.stringify(payload.error);
      const err = new Error(`Solana RPC error (${payload.error.code ?? 'unknown'}): ${msg}`);
      err.rpcCode = payload.error.code;
      throw err;
    }
    return payload.result;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Fetch a confirmed/finalized Solana transaction via `getTransaction`.
 * @param {string} signature
 * @param {{ rpcUrl?: string, fetchImpl?: typeof fetch }} [options]
 */
export async function fetchDevnetTransaction(signature, options = {}) {
  return solanaRpc(
    'getTransaction',
    [
      signature,
      {
        encoding: 'jsonParsed',
        commitment: 'confirmed',
        maxSupportedTransactionVersion: 0
      }
    ],
    options
  );
}

/**
 * Build Solana Explorer Devnet transaction URL.
 * @param {string} signature
 * @returns {string}
 */
export function getExplorerTxUrl(signature) {
  return `${SOLANA_EXPLORER_BASE}/tx/${encodeURIComponent(signature)}?cluster=devnet`;
}

/**
 * Build Solana Explorer Devnet address URL.
 * @param {string} address
 * @returns {string}
 */
export function getExplorerAddressUrl(address) {
  return `${SOLANA_EXPLORER_BASE}/address/${encodeURIComponent(address)}?cluster=devnet`;
}
