import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  bytesToHex,
  canonicalize,
  computeArchiveMerkleTree,
  escapeHtml,
  getInclusionProof,
  hashLeaf,
  hashNode,
  hexToBytes,
  sanitizeHttpUrl,
  verifyInclusionProof
} from '../src/merkle.mjs';
import {
  SPL_MEMO_PROGRAM_ID,
  base58Decode,
  base58Encode,
  base64ToBytes,
  buildMemoTransactionMessage,
  bytesToBase64,
  decodeCompactU16,
  encodeCompactU16,
  extractMemoFromTransaction,
  formatProofMemo,
  getExplorerTxUrl,
  parseProofMemo,
  serializeSolanaTransaction
} from '../src/solana.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');

test('canonicalize produces identical JSON regardless of object key order', () => {
  const a = { z: 1, a: { c: true, b: [3, { y: 'hi', x: 'lo' }] } };
  const b = { a: { b: [3, { x: 'lo', y: 'hi' }], c: true }, z: 1 };
  assert.equal(canonicalize(a), canonicalize(b));
  assert.equal(canonicalize(a), '{"a":{"b":[3,{"x":"lo","y":"hi"}],"c":true},"z":1}');
});

test('RFC 6962 domain separation distinguishes leaf (0x00) from internal node (0x01)', async () => {
  const a = await hashLeaf({ v: 'alpha' });
  const b = await hashLeaf({ v: 'beta' });
  const internal = await hashNode(a.hashBytes, b.hashBytes);

  // Hashing raw concatenated bytes as a leaf must differ from internal node digest
  const forgedLeafPayload = new Uint8Array(1 + a.hashBytes.length + b.hashBytes.length);
  forgedLeafPayload[0] = 0x00;
  forgedLeafPayload.set(a.hashBytes, 1);
  forgedLeafPayload.set(b.hashBytes, 1 + a.hashBytes.length);
  const forgedDigest = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', forgedLeafPayload));

  assert.notEqual(bytesToHex(internal), bytesToHex(forgedDigest));
});

test('Merkle tree determinism, inclusion proofs, and tamper detection on archive-2026.json', async () => {
  const archive = JSON.parse(await fs.readFile(path.join(ROOT_DIR, 'proofs', 'archive-2026.json'), 'utf8'));
  const tree1 = await computeArchiveMerkleTree(archive);
  const tree2 = await computeArchiveMerkleTree(structuredClone(archive));

  assert.equal(tree1.root, tree2.root);
  assert.match(tree1.root, /^[0-9a-f]{64}$/);
  assert.equal(tree1.leafCount, 2 + archive.milestones.length);

  // Verify inclusion proof for EVERY single leaf
  for (let i = 0; i < tree1.leafCount; i++) {
    const proof = getInclusionProof(tree1, i);
    const verified = await verifyInclusionProof(tree1.leaves[i].hashHex, proof, tree1.root);
    assert.equal(verified.valid, true, `Inclusion proof failed for leaf #${i}`);
    assert.equal(verified.computedRoot, tree1.root);
  }

  // Tampering with a single milestone flips the Merkle root and invalidates proof
  const tampered = structuredClone(archive);
  tampered.milestones[0].impact += '!';
  const tamperedTree = await computeArchiveMerkleTree(tampered);
  assert.notEqual(tamperedTree.root, tree1.root);

  const staleProof = getInclusionProof(tree1, 2);
  const staleCheck = await verifyInclusionProof(tamperedTree.leaves[2].hashHex, staleProof, tree1.root);
  assert.equal(staleCheck.valid, false);
});

test('Base58 encode/decode handles leading zeros, 32-byte keys, and rejects invalid chars', () => {
  const memoBytes = base58Decode(SPL_MEMO_PROGRAM_ID);
  assert.equal(memoBytes.length, 32);
  assert.equal(base58Encode(memoBytes), SPL_MEMO_PROGRAM_ID);

  // Leading zero preservation
  const zeroPrefixed = new Uint8Array([0, 0, 0, 1, 2, 3, 255]);
  const encoded = base58Encode(zeroPrefixed);
  assert.ok(encoded.startsWith('111'));
  assert.deepEqual(base58Decode(encoded), zeroPrefixed);

  // Random 64-byte signature roundtrip
  const sig = crypto.randomBytes(64);
  assert.deepEqual(base58Decode(base58Encode(new Uint8Array(sig))), new Uint8Array(sig));

  assert.throws(() => base58Decode('0OIl'), /Invalid Base58/);
});

test('Compact-u16 wire codec roundtrips boundary integers', () => {
  for (const val of [0, 1, 64, 127, 128, 255, 16383, 16384, 65535]) {
    const enc = encodeCompactU16(val);
    const dec = decodeCompactU16(enc, 0);
    assert.equal(dec.value, val);
    assert.equal(dec.nextOffset, enc.length);
  }
  assert.throws(() => encodeCompactU16(-1), RangeError);
  assert.throws(() => encodeCompactU16(70000), RangeError);
});

test('Solana SPL Memo v2 transaction message serialization & Ed25519 signature verification', () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const rawPubkey = new Uint8Array(spki.subarray(spki.length - 32));
  const blockhash = base58Encode(new Uint8Array(32).fill(7));
  const memoText = formatProofMemo({
    handle: 'NGrey9',
    merkleRoot: 'a'.repeat(64),
    repos: 66,
    prs: 134
  });

  const { messageBytes, memoBytes, programId } = buildMemoTransactionMessage({
    feePayerPubkey: rawPubkey,
    recentBlockhash: blockhash,
    memoText
  });

  assert.equal(programId, SPL_MEMO_PROGRAM_ID);
  assert.equal(messageBytes[0], 1); // 1 required signature
  assert.equal(messageBytes[1], 0); // 0 readonly signed
  assert.equal(messageBytes[2], 1); // 1 readonly unsigned (SPL Memo program)
  assert.equal(messageBytes[3], 2); // 2 account keys

  const signature = new Uint8Array(crypto.sign(null, Buffer.from(messageBytes), privateKey));
  assert.equal(crypto.verify(null, Buffer.from(messageBytes), publicKey, Buffer.from(signature)), true);

  const wireTx = serializeSolanaTransaction({ signatures: [signature], messageBytes });
  assert.equal(wireTx[0], 1); // 1 signature count
  assert.equal(wireTx.length, 1 + 64 + messageBytes.length);
  assert.deepEqual(base64ToBytes(bytesToBase64(wireTx)), wireTx);
  assert.equal(memoBytes.length, Buffer.byteLength(memoText, 'utf8'));
});

test('SPL Memo formatter and strict parser validate canonical format and reject malformed inputs', () => {
  const root = '4fc6489716404712c6312ac08e5709a23cf6a85b3ad1c9174c41ba6d1dbe9880';
  const formatted = formatProofMemo({ handle: 'NGrey9', merkleRoot: root, repos: 66, prs: 134 });
  assert.equal(formatted, `PROOFOF2026|NGrey9|merkle:${root}|repos:66|prs:134`);

  const parsed = parseProofMemo(formatted);
  assert.equal(parsed.valid, true);
  assert.equal(parsed.handle, 'NGrey9');
  assert.equal(parsed.merkleRoot, root);
  assert.equal(parsed.repos, 66);
  assert.equal(parsed.prs, 134);

  assert.equal(parseProofMemo('PROOFOF2026|NGrey9|merkle:short|repos:1|prs:1').valid, false);
  assert.equal(parseProofMemo('UNRELATED_MEMO').valid, false);
  assert.throws(() => formatProofMemo({ handle: 'NGrey9', merkleRoot: 'not-hex', repos: 1, prs: 1 }));
});

test('extractMemoFromTransaction parses jsonParsed, base58 instruction data, and logMessages securely', () => {
  const sampleMemo = `PROOFOF2026|NGrey9|merkle:${'b'.repeat(64)}|repos:66|prs:134`;
  const signer = '3bJiVAAhUNZTw4WnDqXwvzs5gcDrtjCxGo7BoSg95Bqb';

  // 1. jsonParsed format
  const txParsed = {
    transaction: {
      message: {
        accountKeys: [{ pubkey: signer, signer: true }, { pubkey: SPL_MEMO_PROGRAM_ID, signer: false }],
        instructions: [{ programId: SPL_MEMO_PROGRAM_ID, parsed: sampleMemo }]
      }
    }
  };
  const r1 = extractMemoFromTransaction(txParsed);
  assert.equal(r1.found, true);
  assert.equal(r1.memo, sampleMemo);
  assert.equal(r1.source, 'instruction.parsed');
  assert.equal(r1.signer, signer);

  // 2. Base58 raw instruction data format
  const txBase58 = {
    transaction: {
      message: {
        accountKeys: [signer, SPL_MEMO_PROGRAM_ID],
        instructions: [
          {
            programIdIndex: 1,
            data: base58Encode(new TextEncoder().encode(sampleMemo))
          }
        ]
      }
    }
  };
  const r2 = extractMemoFromTransaction(txBase58);
  assert.equal(r2.found, true);
  assert.equal(r2.memo, sampleMemo);
  assert.equal(r2.source, 'instruction.data.base58');

  // 3. Log fallback when Memo program was actually invoked
  const txLogs = {
    transaction: { message: { accountKeys: [signer], instructions: [] } },
    meta: {
      logMessages: [
        `Program ${SPL_MEMO_PROGRAM_ID} invoke [1]`,
        `Program log: Memo (len ${sampleMemo.length}): "${sampleMemo}"`,
        `Program ${SPL_MEMO_PROGRAM_ID} success`
      ]
    }
  };
  const r3 = extractMemoFromTransaction(txLogs);
  assert.equal(r3.found, true);
  assert.equal(r3.memo, sampleMemo);
  assert.equal(r3.source, 'meta.logMessages');

  // 4. Reject spoofed log without Memo program invocation
  const txSpoof = {
    transaction: { message: { accountKeys: [signer], instructions: [] } },
    meta: {
      logMessages: [
        'Program 11111111111111111111111111111111 invoke [1]',
        `Program log: Memo (len ${sampleMemo.length}): "${sampleMemo}"`
      ]
    }
  };
  assert.equal(extractMemoFromTransaction(txSpoof).found, false);
});

test('Recorded proofs/solana-devnet-proof.json matches archive Merkle root & contains zero secrets', async () => {
  const archive = JSON.parse(await fs.readFile(path.join(ROOT_DIR, 'proofs', 'archive-2026.json'), 'utf8'));
  const proofRaw = await fs.readFile(path.join(ROOT_DIR, 'proofs', 'solana-devnet-proof.json'), 'utf8');
  const proof = JSON.parse(proofRaw);

  assert.doesNotMatch(proofRaw, /(privateKey|secretKey|mnemonic|seedPhrase|BEGIN PRIVATE KEY)/i);
  assert.equal(proof.network, 'solana-devnet');
  assert.equal(proof.programId, SPL_MEMO_PROGRAM_ID);
  assert.equal(proof.explorerUrl, getExplorerTxUrl(proof.signature));
  assert.equal(base58Decode(proof.attesterPublicKey).length, 32);
  assert.equal(base58Decode(proof.signature).length, 64);

  const tree = await computeArchiveMerkleTree(archive);
  assert.equal(proof.merkle.root, tree.root);
  assert.equal(proof.merkle.leafCount, tree.leafCount);
  assert.equal(
    proof.memo,
    formatProofMemo({
      handle: archive.handle,
      merkleRoot: tree.root,
      repos: archive.stats.activeOwnedRepos,
      prs: archive.stats.pullRequestsAuthored
    })
  );
});

test('XSS escaping, hex validation, and URL scheme allowlisting', () => {
  assert.equal(
    escapeHtml(`<img src=x onerror="alert('xss')">&`),
    '&lt;img src=x onerror=&quot;alert(&#39;xss&#39;)&quot;&gt;&amp;'
  );
  assert.equal(sanitizeHttpUrl('https://github.com/NGrey9/proof-of-2026'), 'https://github.com/NGrey9/proof-of-2026');
  assert.equal(sanitizeHttpUrl('javascript:alert(1)'), null);
  assert.equal(sanitizeHttpUrl('data:text/html,<script>alert(1)</script>'), null);
  assert.equal(sanitizeHttpUrl('vbscript:msgbox(1)'), null);
  assert.throws(() => hexToBytes('xyz'), /Invalid hex/);
});
