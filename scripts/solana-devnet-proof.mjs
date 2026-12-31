#!/usr/bin/env node
/**
 * ProofOf2026 — Real Solana Devnet On-Chain Attestation Engine (Zero Dependencies)
 *
 * Uses Node.js 24 native `crypto.generateKeyPairSync('ed25519')` + pure-JS Base58
 * + Solana Devnet JSON-RPC (`https://api.devnet.solana.com`) to:
 *   1. Compute the canonical RFC 6962 SHA-256 Merkle root of `proofs/archive-2026.json`
 *   2. Fund an ephemeral Devnet Ed25519 attester via `requestAirdrop`
 *   3. Submit a REAL confirmed Solana Devnet transaction invoking SPL Memo v2
 *      (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`) with:
 *      `PROOFOF2026|NGrey9|merkle:<root>|repos:<n>|prs:<n>`
 *   4. Verify the confirmed transaction via `getTransaction` and write ONLY public
 *      proof metadata (NEVER private keys) to `proofs/solana-devnet-proof.json`
 *      and `docs/data/`.
 */

import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { computeArchiveMerkleTree } from '../src/merkle.mjs';
import {
  SOLANA_DEVNET_RPC,
  SPL_MEMO_PROGRAM_ID,
  base58Encode,
  buildMemoTransactionMessage,
  bytesToBase64,
  extractMemoFromTransaction,
  fetchDevnetTransaction,
  formatProofMemo,
  getExplorerAddressUrl,
  getExplorerTxUrl,
  parseProofMemo,
  serializeSolanaTransaction,
  solanaRpc
} from '../src/solana.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const ARCHIVE_PATH = path.join(ROOT_DIR, 'proofs', 'archive-2026.json');
const PROOF_PATH = path.join(ROOT_DIR, 'proofs', 'solana-devnet-proof.json');

const DEVNET_ENDPOINTS = [
  process.env.SOLANA_DEVNET_RPC || SOLANA_DEVNET_RPC,
  'https://devnet.solana.com'
].filter((v, i, arr) => v && arr.indexOf(v) === i);

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function getAttesterKeypair() {
  if (process.env.SOLANA_ATTESTER_PKCS8_B64) {
    const privateKey = crypto.createPrivateKey({
      key: Buffer.from(process.env.SOLANA_ATTESTER_PKCS8_B64, 'base64'),
      format: 'der',
      type: 'pkcs8'
    });
    const publicKey = crypto.createPublicKey(privateKey);
    const spki = publicKey.export({ format: 'der', type: 'spki' });
    const rawPubkey = new Uint8Array(spki.subarray(spki.length - 32));
    return { privateKey, rawPubkey, pubkeyBase58: base58Encode(rawPubkey) };
  }

  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const rawPubkey = new Uint8Array(spki.subarray(spki.length - 32));
  return { privateKey, rawPubkey, pubkeyBase58: base58Encode(rawPubkey) };
}

async function waitForBalance(pubkeyBase58, rpcUrl, minLamports = 10_000, maxWaitMs = 45_000) {
  const started = Date.now();
  while (Date.now() - started < maxWaitMs) {
    const res = await solanaRpc('getBalance', [pubkeyBase58, { commitment: 'confirmed' }], { rpcUrl });
    const balance = Number(res?.value ?? 0);
    if (balance >= minLamports) return balance;
    await sleep(1500);
  }
  return 0;
}

async function requestZeroTxDrip(pubkeyBase58) {
  const res = await fetch('https://0tx.io/drip/v1/sol', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'User-Agent': 'proof-of-2026' },
    body: JSON.stringify({ devnet_address: pubkeyBase58 })
  });
  const text = await res.text();
  let parsed = null;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = { raw: text };
  }
  if (!res.ok) {
    throw new Error(`0tx.io drip HTTP ${res.status}: ${text.slice(0, 240)}`);
  }
  return parsed;
}

async function fundAttester(pubkeyBase58) {
  const initial = await solanaRpc('getBalance', [pubkeyBase58, { commitment: 'confirmed' }], {
    rpcUrl: SOLANA_DEVNET_RPC
  });
  if (Number(initial?.value ?? 0) >= 10_000) {
    console.log(`[fund] Attester already funded: ${initial.value} lamports`);
    return { rpcUrl: SOLANA_DEVNET_RPC, airdropSignature: null, lamports: Number(initial.value) };
  }

  let lastError = null;

  // Step 1: Try standard Solana JSON-RPC requestAirdrop (works on custom Devnet RPCs / localnet)
  for (const rpcUrl of DEVNET_ENDPOINTS) {
    try {
      console.log(`[airdrop] Requesting 0.1 Devnet SOL via RPC requestAirdrop on ${rpcUrl}...`);
      const airdropSig = await solanaRpc('requestAirdrop', [pubkeyBase58, 100_000_000], {
        rpcUrl,
        timeoutMs: 15_000
      });
      console.log(`[airdrop] Accepted signature: ${airdropSig} — waiting for confirmed balance...`);
      const bal = await waitForBalance(pubkeyBase58, SOLANA_DEVNET_RPC, 10_000, 45_000);
      if (bal >= 10_000) {
        console.log(`[airdrop] Confirmed Devnet balance: ${bal} lamports`);
        return { rpcUrl: SOLANA_DEVNET_RPC, airdropSignature: airdropSig, lamports: bal };
      }
    } catch (err) {
      lastError = err;
      console.warn(`[airdrop] RPC requestAirdrop on ${rpcUrl} unavailable: ${err.message}`);
    }
  }

  // Step 2: Public Solana Devnet programmatic drip faucet (0tx.io/drip/v1/sol)
  try {
    console.log(`[airdrop] Requesting Devnet SOL via public programmatic faucet (0tx.io/drip/v1/sol)...`);
    const drip = await requestZeroTxDrip(pubkeyBase58);
    console.log(`[airdrop] Faucet response:`, JSON.stringify(drip));
    const bal = await waitForBalance(pubkeyBase58, SOLANA_DEVNET_RPC, 10_000, 45_000);
    if (bal >= 10_000) {
      console.log(`[airdrop] Confirmed Devnet balance: ${bal} lamports`);
      return {
        rpcUrl: SOLANA_DEVNET_RPC,
        airdropSignature: drip?.signature || drip?.tx || null,
        lamports: bal
      };
    }
    lastError = new Error('0tx.io drip accepted but balance did not appear on Devnet within 45s');
  } catch (err) {
    lastError = err;
    console.warn(`[airdrop] 0tx.io drip failed: ${err.message}`);
  }

  throw new Error(
    `Unable to obtain Devnet SOL automatically (${lastError?.message || 'unknown'}). ` +
      `You can fund ${pubkeyBase58} at https://faucet.solana.com and pass SOLANA_ATTESTER_PKCS8_B64.`
  );
}

async function waitForConfirmation(signature, rpcUrl, maxWaitMs = 60_000) {
  const started = Date.now();
  while (Date.now() - started < maxWaitMs) {
    const statuses = await solanaRpc(
      'getSignatureStatuses',
      [[signature], { searchTransactionHistory: true }],
      { rpcUrl }
    );
    const status = statuses?.value?.[0];
    if (status) {
      if (status.err) {
        throw new Error(`Transaction failed on-chain: ${JSON.stringify(status.err)}`);
      }
      if (status.confirmationStatus === 'confirmed' || status.confirmationStatus === 'finalized') {
        return status;
      }
    }
    await sleep(1500);
  }
  throw new Error(`Transaction ${signature} did not confirm within ${maxWaitMs}ms`);
}

async function fetchConfirmedTxWithRetry(signature, rpcUrl, maxAttempts = 12) {
  for (let i = 0; i < maxAttempts; i++) {
    const tx = await fetchDevnetTransaction(signature, { rpcUrl });
    if (tx) return tx;
    await sleep(1500);
  }
  throw new Error(`getTransaction returned null for ${signature} after ${maxAttempts} attempts`);
}

async function syncStaticAssets(archiveRaw, proofRaw) {
  const docsDataDir = path.join(ROOT_DIR, 'docs', 'data');
  const docsLibDir = path.join(ROOT_DIR, 'docs', 'lib');
  await fs.mkdir(docsDataDir, { recursive: true });
  await fs.mkdir(docsLibDir, { recursive: true });

  await fs.writeFile(path.join(docsDataDir, 'archive-2026.json'), archiveRaw, 'utf8');
  await fs.writeFile(path.join(docsDataDir, 'solana-devnet-proof.json'), proofRaw, 'utf8');
  await fs.copyFile(path.join(ROOT_DIR, 'src', 'merkle.mjs'), path.join(docsLibDir, 'merkle.mjs'));
  await fs.copyFile(path.join(ROOT_DIR, 'src', 'solana.mjs'), path.join(docsLibDir, 'solana.mjs'));
}

async function main() {
  const archiveRaw = await fs.readFile(ARCHIVE_PATH, 'utf8');
  const archive = JSON.parse(archiveRaw);

  console.log(`[merkle] Computing canonical RFC 6962 SHA-256 Merkle tree for @${archive.handle}...`);
  const tree = await computeArchiveMerkleTree(archive);
  const memoText = formatProofMemo({
    handle: archive.handle,
    merkleRoot: tree.root,
    repos: archive.stats.activeOwnedRepos,
    prs: archive.stats.pullRequestsAuthored
  });

  console.log(`[merkle] Leaves: ${tree.leafCount} | Depth: ${tree.depth} | Root: ${tree.root}`);
  console.log(`[memo]   Payload (${Buffer.byteLength(memoText, 'utf8')} bytes): ${memoText}`);

  const { privateKey, rawPubkey, pubkeyBase58 } = getAttesterKeypair();
  console.log(`[keys]   Ephemeral Devnet Ed25519 attester public key: ${pubkeyBase58}`);

  const funding = await fundAttester(pubkeyBase58);
  const rpcUrl = funding.rpcUrl;

  const blockhashRes = await solanaRpc('getLatestBlockhash', [{ commitment: 'confirmed' }], { rpcUrl });
  const recentBlockhash = blockhashRes.value.blockhash;
  console.log(`[rpc]    Recent Devnet blockhash: ${recentBlockhash}`);

  const { messageBytes } = buildMemoTransactionMessage({
    feePayerPubkey: rawPubkey,
    recentBlockhash,
    memoText
  });

  const sigBuffer = crypto.sign(null, Buffer.from(messageBytes), privateKey);
  const sigBytes = new Uint8Array(sigBuffer);
  const expectedSigBase58 = base58Encode(sigBytes);

  const txBytes = serializeSolanaTransaction({
    signatures: [sigBytes],
    messageBytes
  });
  const txBase64 = bytesToBase64(txBytes);

  console.log(`[tx]     Broadcasting SPL Memo v2 tx (${txBytes.length} bytes) to ${rpcUrl}...`);
  const submittedSig = await solanaRpc(
    'sendTransaction',
    [txBase64, { encoding: 'base64', preflightCommitment: 'confirmed', maxRetries: 5 }],
    { rpcUrl, timeoutMs: 25_000 }
  );

  if (submittedSig !== expectedSigBase58) {
    throw new Error(`Signature mismatch: expected ${expectedSigBase58}, got ${submittedSig}`);
  }
  console.log(`[tx]     Submitted signature: ${submittedSig}`);

  const status = await waitForConfirmation(submittedSig, rpcUrl);
  console.log(`[tx]     Status: ${status.confirmationStatus} at slot ${status.slot}`);

  const txDetail = await fetchConfirmedTxWithRetry(submittedSig, rpcUrl);
  const extracted = extractMemoFromTransaction(txDetail);
  if (!extracted.found || extracted.memo !== memoText) {
    throw new Error(
      `On-chain memo verification failed! Expected "${memoText}", extracted "${extracted.memo}"`
    );
  }
  const parsed = parseProofMemo(extracted.memo);
  if (!parsed.valid || parsed.merkleRoot !== tree.root) {
    throw new Error('Parsed on-chain memo did not match local Merkle root');
  }

  const blockTime = txDetail.blockTime ?? null;
  const blockTimeIso = blockTime ? new Date(blockTime * 1000).toISOString() : null;

  // Strictly public proof artifact — ZERO private keys or secret material!
  const proofArtifact = {
    schemaVersion: '1.0.0',
    network: 'solana-devnet',
    rpcEndpoint: SOLANA_DEVNET_RPC,
    programId: SPL_MEMO_PROGRAM_ID,
    attesterPublicKey: pubkeyBase58,
    attesterExplorerUrl: getExplorerAddressUrl(pubkeyBase58),
    signature: submittedSig,
    explorerUrl: getExplorerTxUrl(submittedSig),
    slot: txDetail.slot,
    blockTime,
    blockTimeIso,
    confirmationStatus: status.confirmationStatus,
    feeLamports: txDetail.meta?.fee ?? 5000,
    memo: memoText,
    merkle: {
      algorithm: 'RFC6962-SHA256',
      root: tree.root,
      leafCount: tree.leafCount,
      depth: tree.depth
    },
    archiveHandle: archive.handle,
    archiveYear: archive.year,
    reposCount: archive.stats.activeOwnedRepos,
    prsCount: archive.stats.pullRequestsAuthored,
    verifiedAt: new Date().toISOString()
  };

  const proofRaw = JSON.stringify(proofArtifact, null, 2) + '\n';
  await fs.writeFile(PROOF_PATH, proofRaw, 'utf8');
  await syncStaticAssets(archiveRaw, proofRaw);

  console.log('\n=== SOLANA DEVNET ATTESTATION CONFIRMED & VERIFIED ===');
  console.log(`Public Key : ${proofArtifact.attesterPublicKey}`);
  console.log(`Signature  : ${proofArtifact.signature}`);
  console.log(`Slot       : ${proofArtifact.slot}`);
  console.log(`Block Time : ${proofArtifact.blockTimeIso}`);
  console.log(`Merkle Root: ${proofArtifact.merkle.root}`);
  console.log(`Explorer   : ${proofArtifact.explorerUrl}`);
  console.log(`Saved      : ${PROOF_PATH}`);
}

main().catch((err) => {
  console.error('[FATAL]', err.message || err);
  process.exit(1);
});
