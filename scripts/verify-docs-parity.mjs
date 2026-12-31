#!/usr/bin/env node
/**
 * ProofOf2026 — CI Parity & Security Hygiene Gate
 * Ensures `docs/` static bundle modules and proof data stay byte-identical
 * to `src/` and `proofs/`, and checks zero secret leakage or unsafe CSP.
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');

const PAIRS = [
  ['src/merkle.mjs', 'docs/lib/merkle.mjs'],
  ['src/solana.mjs', 'docs/lib/solana.mjs'],
  ['proofs/archive-2026.json', 'docs/data/archive-2026.json'],
  ['proofs/solana-devnet-proof.json', 'docs/data/solana-devnet-proof.json']
];

async function main() {
  for (const [srcRel, dstRel] of PAIRS) {
    const srcText = await fs.readFile(path.join(ROOT_DIR, srcRel), 'utf8');
    const dstText = await fs.readFile(path.join(ROOT_DIR, dstRel), 'utf8');
    if (srcText !== dstText) {
      throw new Error(`Parity mismatch between ${srcRel} and ${dstRel}`);
    }
    console.log(`[parity] OK: ${srcRel} === ${dstRel}`);
  }

  const indexHtml = await fs.readFile(path.join(ROOT_DIR, 'docs', 'index.html'), 'utf8');
  if (!indexHtml.includes("connect-src 'self' https://api.devnet.solana.com https://api.github.com")) {
    throw new Error('Strict allowlisted CSP connect-src directive missing in docs/index.html');
  }
  if (/unsafe-inline|unsafe-eval|cdn\.jsdelivr|unpkg\.com|fonts\.googleapis/i.test(indexHtml)) {
    throw new Error('Forbidden unsafe CSP directive or external CDN detected in docs/index.html');
  }

  const proofText = await fs.readFile(path.join(ROOT_DIR, 'proofs', 'solana-devnet-proof.json'), 'utf8');
  if (/(privateKey|secretKey|mnemonic|BEGIN PRIVATE KEY)/i.test(proofText)) {
    throw new Error('Private key material detected in proofs/solana-devnet-proof.json');
  }

  console.log('[parity] All bundle parity, strict CSP, and zero-secret checks PASSED.');
}

main().catch((err) => {
  console.error('[PARITY FAIL]', err.message || err);
  process.exit(1);
});
