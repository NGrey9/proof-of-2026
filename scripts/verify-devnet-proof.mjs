#!/usr/bin/env node
/**
 * ProofOf2026 — Independent On-Chain Solana Devnet Proof Verifier
 * Recomputes local RFC 6962 SHA-256 Merkle root from `proofs/archive-2026.json`,
 * queries live Solana Devnet `getTransaction` for `proofs/solana-devnet-proof.json`,
 * and checks byte-for-byte SPL Memo parity and zero-secret hygiene.
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { computeArchiveMerkleTree } from '../src/merkle.mjs';
import {
  SOLANA_DEVNET_RPC,
  SPL_MEMO_PROGRAM_ID,
  extractMemoFromTransaction,
  fetchDevnetTransaction,
  formatProofMemo,
  parseProofMemo
} from '../src/solana.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');

async function main() {
  const offline = process.argv.includes('--offline');
  const archive = JSON.parse(await fs.readFile(path.join(ROOT_DIR, 'proofs', 'archive-2026.json'), 'utf8'));
  const proofRaw = await fs.readFile(path.join(ROOT_DIR, 'proofs', 'solana-devnet-proof.json'), 'utf8');
  const proof = JSON.parse(proofRaw);

  // Zero-secret hygiene check
  const forbidden = /(privateKey|secretKey|mnemonic|seedPhrase|BEGIN PRIVATE KEY|PKCS8)/i;
  if (forbidden.test(proofRaw)) {
    throw new Error('Secret material keyword detected inside solana-devnet-proof.json!');
  }

  const tree = await computeArchiveMerkleTree(archive);
  const expectedMemo = formatProofMemo({
    handle: archive.handle,
    merkleRoot: tree.root,
    repos: archive.stats.activeOwnedRepos,
    prs: archive.stats.pullRequestsAuthored
  });

  if (proof.merkle?.root !== tree.root) {
    throw new Error(`Proof artifact root mismatch: proof=${proof.merkle?.root}, local=${tree.root}`);
  }
  if (proof.memo !== expectedMemo) {
    throw new Error(`Proof artifact memo mismatch: proof=${proof.memo}, expected=${expectedMemo}`);
  }
  if (proof.programId !== SPL_MEMO_PROGRAM_ID) {
    throw new Error(`Unexpected programId: ${proof.programId}`);
  }

  console.log(`[local]   PASS — Merkle root matches (${tree.root}) across ${tree.leafCount} leaves.`);

  if (offline) {
    console.log('[offline] Skipping live Devnet RPC fetch (--offline).');
    return;
  }

  const tx = await fetchDevnetTransaction(proof.signature, { rpcUrl: SOLANA_DEVNET_RPC });
  if (!tx) {
    throw new Error(`Solana Devnet returned null for signature ${proof.signature}`);
  }
  if (tx.meta?.err) {
    throw new Error(`On-chain transaction has error: ${JSON.stringify(tx.meta.err)}`);
  }

  const extracted = extractMemoFromTransaction(tx);
  if (!extracted.found) {
    throw new Error('Could not extract SPL Memo payload from on-chain transaction');
  }
  if (extracted.programId !== SPL_MEMO_PROGRAM_ID) {
    throw new Error(`On-chain program mismatch: ${extracted.programId}`);
  }

  const parsed = parseProofMemo(extracted.memo);
  if (!parsed.valid) {
    throw new Error(`On-chain memo failed strict schema validation: ${extracted.memo}`);
  }
  if (parsed.merkleRoot !== tree.root) {
    throw new Error(`ON-CHAIN ROOT MISMATCH: chain=${parsed.merkleRoot} vs local=${tree.root}`);
  }
  if (extracted.signer !== proof.attesterPublicKey) {
    throw new Error(`Signer mismatch: chain=${extracted.signer} vs proof=${proof.attesterPublicKey}`);
  }

  console.log(
    `[devnet]  PASS — Live on-chain SPL Memo verified at slot #${tx.slot} (${extracted.source}).`
  );
  console.log(`[devnet]  Explorer: ${proof.explorerUrl}`);
}

main().catch((err) => {
  console.error('[VERIFY FAIL]', err.message || err);
  process.exit(1);
});
