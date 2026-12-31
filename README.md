# ProofOf2026

**Cryptographically verifiable 2026 engineering archive anchored on Solana Devnet with RFC 6962 SHA-256 Merkle proofs, zero external runtime dependencies, and `$0/mo` static hosting.**

- **Live App:** [https://ngrey9.github.io/proof-of-2026/](https://ngrey9.github.io/proof-of-2026/)
- **Live Solana Devnet Attestation:** [Slot `#538932381` on Solana Explorer](https://explorer.solana.com/tx/zRknUGhtDqACKDriLtqp1hoaHGonCWdiaASXEvhgGzRXMHu7CUZPv7kSQWYiPzs34EitD1kn4bNSEWJXPGnnGdD?cluster=devnet)
- **Built For:** DEV New Year Challenge — *Build Your 2026 Archive* (Category: **Best Use of Solana**)

![ProofOf2026 Live Solana Devnet Verification Screenshot](./docs/screenshot-archive.png)

---

## Verified On-Chain Attestation (Solana Devnet)

| Field | Value |
| :--- | :--- |
| **Network** | Solana Devnet (`https://api.devnet.solana.com`) |
| **Program** | Official SPL Memo v2 (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`) |
| **Transaction Signature** | `zRknUGhtDqACKDriLtqp1hoaHGonCWdiaASXEvhgGzRXMHu7CUZPv7kSQWYiPzs34EitD1kn4bNSEWJXPGnnGdD` |
| **Finalized Slot** | `538932381` (`2026-12-31T00:41:31.000Z`) |
| **Attester Public Key** | `3bJiVAAhUNZTw4WnDqXwvzs5gcDrtjCxGo7BoSg95Bqb` *(ephemeral Ed25519; zero private keys stored)* |
| **RFC 6962 Merkle Root** | `4fc6489716404712c6312ac08e5709a23cf6a85b3ad1c9174c41ba6d1dbe9880` (`14` leaves, depth `4`) |
| **On-Chain SPL Memo** | `PROOFOF2026\|NGrey9\|merkle:4fc6489716404712c6312ac08e5709a23cf6a85b3ad1c9174c41ba6d1dbe9880\|repos:66\|prs:134` |

---

## Architecture

```mermaid
flowchart LR
  A["proofs/archive-2026.json<br/>(Verified 2026 GitHub Data)"] --> B["src/merkle.mjs<br/>(RFC 6962 SHA-256 Merkle Tree)"]
  B --> C["src/solana.mjs<br/>(Pure-JS Base58 + Compact-u16 + Legacy Tx)"]
  C --> D["Solana Devnet RPC<br/>SPL Memo v2 Finalized at Slot #538932381"]
  D --> E["docs/app.js (Strict CSP Browser App)<br/>Live getTransaction + Web Crypto Re-Verification"]
  A --> E
```

### Key Engineering Highlights
1. **Zero External Dependencies (`"dependencies": {}`):** Pure isomorphic ESM (`src/merkle.mjs` & `src/solana.mjs`) runs identically in Node.js 24 and modern browsers using Web Crypto `crypto.subtle`, native `Ed25519`, pure-JS `BigInt` Base58, Compact-u16, and Solana Legacy Transaction wire framing.
2. **Real Live Zero-Trust Verification:** On page load, the browser calls `getTransaction` directly against `https://api.devnet.solana.com`, extracts the on-chain SPL Memo v2 payload, recomputes the RFC 6962 domain-separated (`0x00` leaf / `0x01` internal node) SHA-256 Merkle root locally, and verifies every milestone's individual Merkle inclusion branch.
3. **Interactive Constellation, Custom GitHub Forger & Poster Studio:**
   - Click or keyboard-navigate (`Tab` + `Enter`) any star node in the SVG Constellation to inspect its exact leaf hash and sibling inclusion proof path.
   - Enter **any GitHub username** to fetch live 2026 public repos from GitHub REST API, add custom milestones, watch the Merkle root & unsigned Solana wire bytes update live, optionally sign with Phantom (or use zero-wallet mode), and export a downloadable **SVG / 2× PNG archival broadsheet poster**.
4. **Strict Content Security Policy:** Allowlists only `'self'`, `https://api.devnet.solana.com`, and `https://api.github.com` with zero third-party CDNs, zero inline scripts, and zero wallets or API keys required for judges.

---

## Local Verification (Node.js 22+/24, Zero `npm install`)

```bash
# Run all unit & cryptographic integrity tests
npm test

# Verify static docs bundle parity, strict CSP, and zero-secret hygiene
npm run verify:docs

# Independently verify the finalized Solana Devnet transaction against local archive JSON
npm run verify:proof
```

To anchor a new archive on Solana Devnet:
```bash
npm run attest:devnet
```

## License

MIT — Nguyen Thanh Nhan ([@NGrey9](https://github.com/NGrey9))
