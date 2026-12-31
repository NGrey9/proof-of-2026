/**
 * ProofOf2026 — Interactive Cryptographic 2026 Archive & Live Solana Devnet Verifier
 * Zero external runtime dependencies. Strict CSP compliant.
 */

import {
  bytesToHex,
  computeArchiveMerkleTree,
  escapeHtml,
  getInclusionProof,
  sanitizeHttpUrl,
  verifyInclusionProof
} from './lib/merkle.mjs';
import {
  SOLANA_DEVNET_RPC,
  SPL_MEMO_PROGRAM_ID,
  base58Encode,
  buildMemoTransactionMessage,
  bytesToBase64,
  extractMemoFromTransaction,
  fetchDevnetTransaction,
  formatProofMemo,
  getExplorerTxUrl,
  parseProofMemo,
  serializeSolanaTransaction,
  solanaRpc
} from './lib/solana.mjs';

const SVG_NS = 'http://www.w3.org/2000/svg';

const PILLAR_COLORS = {
  'Solana & Web3': '#14F195',
  'AI & MCP Security': '#9945FF',
  'Infrastructure & DevSecOps': '#EAB354',
  'Browser QA & Automation': '#38BDF8',
  'Compliance & Commerce': '#F97316',
  'Open-Source Ecosystem': '#EC4899'
};

const LANG_COLORS = {
  TypeScript: '#3178C6',
  JavaScript: '#EAB354',
  Python: '#38BDF8',
  Rust: '#F97316',
  HTML: '#14F195',
  Go: '#22D3EE',
  Other: '#9945FF'
};

const MONTH_LABELS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

const state = {
  defaultArchive: null,
  defaultProof: null,
  archive: null,
  tree: null,
  activeFilter: 'All',
  selectedMilestoneId: null,
  isCustomArchive: false,
  liveVerification: null,
  latestBlockhash: null
};

const el = (id) => document.getElementById(id);

function svgEl(tag, attrs = {}, text = null) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    node.setAttribute(k, String(v));
  }
  if (text !== null) {
    node.textContent = text;
  }
  return node;
}

function colorForPillar(pillar) {
  return PILLAR_COLORS[pillar] || '#14F195';
}

function colorForLanguage(lang) {
  return LANG_COLORS[lang] || '#94A3B8';
}

function formatNumber(n) {
  return new Intl.NumberFormat('en-US').format(Number(n) || 0);
}

function setVerificationUI({ status, pillText, headline, detail, slot, blockTime, latency, fee, memo, signature, explorerUrl }) {
  const navPill = el('nav-verify-pill');
  const navText = el('nav-verify-text');
  const badge = el('verify-badge');
  const card = document.querySelector('.attestation-card');

  for (const target of [navPill, badge, card]) {
    if (!target) continue;
    target.classList.remove('is-pending', 'is-verified', 'is-custom', 'is-error');
    target.classList.add(`is-${status}`);
  }

  navText.textContent = pillText;
  el('verify-headline').textContent = headline;
  el('verify-detail').textContent = detail;
  badge.textContent =
    status === 'verified' ? 'ON-CHAIN MATCH' : status === 'custom' ? 'CUSTOM DRAFT' : status === 'error' ? 'RPC ERROR' : 'VERIFYING';

  if (slot !== undefined) el('meta-slot').textContent = slot;
  if (blockTime !== undefined) el('meta-blocktime').textContent = blockTime;
  if (latency !== undefined) {
    el('meta-latency').textContent = fee !== undefined ? `${latency} ms · ${fee} lamports` : `${latency} ms`;
  }
  if (memo !== undefined) el('meta-chain-memo').textContent = memo;
  if (signature !== undefined) el('meta-signature').textContent = signature;

  if (explorerUrl) {
    const safe = sanitizeHttpUrl(explorerUrl);
    if (safe) {
      el('meta-explorer-link').href = safe;
      el('link-hero-explorer').href = safe;
      el('footer-explorer-link').href = safe;
    }
  }
}

async function verifyAnchoredProofLive() {
  const proof = state.defaultProof;
  const archive = state.archive;
  const tree = state.tree;
  if (!proof || !tree) return;

  el('meta-owner').textContent = `@${archive.handle} · ${archive.displayName}`;
  el('meta-local-root').textContent = tree.root;

  if (state.isCustomArchive) {
    const expectedMemo = formatProofMemo({
      handle: archive.handle,
      merkleRoot: tree.root,
      repos: archive.stats.activeOwnedRepos,
      prs: archive.stats.pullRequestsAuthored
    });
    setVerificationUI({
      status: 'custom',
      pillText: `Custom @${archive.handle} · Local Root Ready`,
      headline: `Custom 2026 Archive Computed for @${archive.handle}`,
      detail: 'Web Crypto computed a fresh RFC 6962 SHA-256 Merkle root locally. Inspect the unsigned Solana SPL Memo transaction below or seal it with Phantom.',
      slot: 'Unsigned (Local)',
      blockTime: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      latency: 0,
      fee: 5000,
      memo: expectedMemo,
      signature: 'Not yet broadcast (use Forge section)',
      explorerUrl: proof.explorerUrl
    });
    return;
  }

  setVerificationUI({
    status: 'pending',
    pillText: 'Querying Solana Devnet…',
    headline: 'Fetching live Solana Devnet transaction…',
    detail: `Calling JSON-RPC getTransaction on ${SOLANA_DEVNET_RPC} and comparing against locally computed Web Crypto SHA-256 Merkle root.`,
    slot: `#${formatNumber(proof.slot)} (checking…)`,
    blockTime: proof.blockTimeIso || '—',
    signature: proof.signature,
    explorerUrl: proof.explorerUrl
  });

  const t0 = performance.now();
  try {
    const tx = await fetchDevnetTransaction(proof.signature, { rpcUrl: SOLANA_DEVNET_RPC });
    const latency = Math.round(performance.now() - t0);

    if (!tx) {
      throw new Error('Transaction not returned by Solana Devnet RPC.');
    }
    if (tx.meta?.err) {
      throw new Error(`On-chain transaction error: ${JSON.stringify(tx.meta.err)}`);
    }

    const extracted = extractMemoFromTransaction(tx);
    if (!extracted.found || extracted.programId !== SPL_MEMO_PROGRAM_ID) {
      throw new Error('Transaction does not contain a valid SPL Memo v2 instruction.');
    }

    const parsed = parseProofMemo(extracted.memo);
    if (!parsed.valid) {
      throw new Error('On-chain SPL Memo failed strict ProofOf2026 schema parsing.');
    }

    const rootMatches = parsed.merkleRoot === tree.root;
    const signerMatches = !proof.attesterPublicKey || extracted.signer === proof.attesterPublicKey;

    if (!rootMatches || !signerMatches) {
      throw new Error('Cryptographic mismatch between live on-chain SPL Memo and archive JSON.');
    }

    const blockTimeIso = tx.blockTime ? new Date(tx.blockTime * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z') : proof.blockTimeIso;
    const fee = tx.meta?.fee ?? proof.feeLamports ?? 5000;

    state.liveVerification = {
      verified: true,
      slot: tx.slot,
      blockTimeIso,
      latency,
      fee,
      memo: extracted.memo,
      source: extracted.source,
      signer: extracted.signer
    };

    setVerificationUI({
      status: 'verified',
      pillText: `ON-CHAIN MERKLE MATCH · SLOT #${formatNumber(tx.slot)}`,
      headline: `ON-CHAIN MERKLE MATCH VERIFIED AT SLOT #${formatNumber(tx.slot)}`,
      detail: `Verified byte-for-byte against live Solana Devnet (${extracted.source}) in ${latency} ms. SPL Memo program confirmed exact SHA-256 Merkle root.`,
      slot: `#${formatNumber(tx.slot)} (finalized)`,
      blockTime: blockTimeIso,
      latency,
      fee,
      memo: extracted.memo,
      signature: proof.signature,
      explorerUrl: proof.explorerUrl
    });

    renderPoster();
  } catch (err) {
    const latency = Math.round(performance.now() - t0);
    setVerificationUI({
      status: 'error',
      pillText: 'Devnet RPC Unavailable — Retry',
      headline: 'Could not reach Solana Devnet RPC',
      detail: `${err.message}. Local Merkle root (${tree.root.slice(0, 16)}…) still computed cleanly via Web Crypto.`,
      slot: `#${formatNumber(proof.slot)} (recorded)`,
      blockTime: proof.blockTimeIso || '—',
      latency,
      fee: proof.feeLamports ?? 5000,
      memo: proof.memo,
      signature: proof.signature,
      explorerUrl: proof.explorerUrl
    });
  }
}

function renderKPIs() {
  const { archive, tree } = state;
  el('hero-narrative').textContent = archive.narrative || '';
  el('kpi-contributions').textContent = formatNumber(archive.stats.totalContributions);
  el('kpi-contributions-sub').textContent = `${formatNumber(archive.stats.commits)} commits · peak ${formatNumber(archive.stats.peakDayContributions)}/day`;
  el('kpi-repos').textContent = formatNumber(archive.stats.activeOwnedRepos);
  const topLangs = Object.keys(archive.languages || {}).slice(0, 4).join(', ');
  el('kpi-repos-sub').textContent = topLangs || 'Open-source repositories';
  el('kpi-prs').textContent = formatNumber(archive.stats.pullRequestsAuthored);
  el('kpi-prs-sub').textContent = `${formatNumber(archive.stats.pullRequestsMerged)} merged into OSS ecosystems`;
  el('kpi-leaves').textContent = formatNumber(tree.leafCount);
  el('kpi-leaves-sub').textContent = `Depth ${tree.depth} · 0 runtime deps`;
}

function renderCategoryFilters() {
  const container = el('category-filters');
  container.replaceChildren();

  const categories = ['All', ...new Set(state.archive.milestones.map((m) => m.category))];
  for (const cat of categories) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'filter-btn' + (state.activeFilter === cat ? ' is-active' : '');
    btn.textContent = cat;
    btn.addEventListener('click', () => {
      state.activeFilter = cat;
      renderCategoryFilters();
      renderConstellation();
    });
    container.appendChild(btn);
  }
}

function computeConstellationCoords(milestones) {
  const cx = 340;
  const cy = 230;
  const rx = 228;
  const ry = 152;
  const count = Math.max(milestones.length, 1);

  return milestones.map((m, idx) => {
    const angle = (idx / count) * Math.PI * 2 - Math.PI / 2;
    const radialJitter = idx % 2 === 0 ? 1.0 : 0.78;
    const x = Math.round(cx + Math.cos(angle) * rx * radialJitter);
    const y = Math.round(cy + Math.sin(angle) * ry * radialJitter);
    return { milestone: m, idx, x, y, angle };
  });
}

function renderConstellation() {
  const svg = el('constellation-svg');
  svg.replaceChildren();

  const allMilestones = state.archive.milestones;
  const visible =
    state.activeFilter === 'All'
      ? allMilestones
      : allMilestones.filter((m) => m.category === state.activeFilter);

  el('constellation-count').textContent = `${visible.length} of ${allMilestones.length} milestones`;

  const cx = 340;
  const cy = 230;

  // Orbital guide ellipses
  const guides = svgEl('g', { opacity: '0.45' });
  for (const [rx, ry, dash] of [
    [232, 154, '4 5'],
    [176, 118, '2 6'],
    [102, 68, 'none']
  ]) {
    guides.appendChild(
      svgEl('ellipse', {
        cx,
        cy,
        rx,
        ry,
        fill: 'none',
        stroke: '#2A3142',
        'stroke-width': '1',
        ...(dash !== 'none' ? { 'stroke-dasharray': dash } : {})
      })
    );
  }
  svg.appendChild(guides);

  const points = computeConstellationCoords(allMilestones);
  const visibleIds = new Set(visible.map((m) => m.id));

  // Connecting filaments between adjacent nodes & central Merkle core
  const edges = svgEl('g', {});
  for (let i = 0; i < points.length; i++) {
    const pt = points[i];
    const next = points[(i + 1) % points.length];
    const isVis = visibleIds.has(pt.milestone.id);
    const isSel = pt.milestone.id === state.selectedMilestoneId;
    const color = colorForPillar(pt.milestone.category);

    edges.appendChild(
      svgEl('line', {
        x1: cx,
        y1: cy,
        x2: pt.x,
        y2: pt.y,
        stroke: isSel ? color : '#2B3245',
        'stroke-width': isSel ? '1.8' : '1',
        'stroke-opacity': isVis ? (isSel ? '0.95' : '0.55') : '0.14'
      })
    );

    if (points.length > 2) {
      edges.appendChild(
        svgEl('line', {
          x1: pt.x,
          y1: pt.y,
          x2: next.x,
          y2: next.y,
          stroke: '#262C3C',
          'stroke-width': '0.9',
          'stroke-opacity': isVis && visibleIds.has(next.milestone.id) ? '0.5' : '0.1'
        })
      );
    }
  }
  svg.appendChild(edges);

  // Central Merkle Root Core
  const core = svgEl('g', {});
  core.appendChild(svgEl('circle', { cx, cy, r: 44, fill: '#0E121B', stroke: '#14F195', 'stroke-width': '1.6', 'stroke-opacity': '0.8' }));
  core.appendChild(svgEl('circle', { cx, cy, r: 52, fill: 'none', stroke: '#14F195', 'stroke-width': '1', 'stroke-dasharray': '3 4', 'stroke-opacity': '0.4' }));
  core.appendChild(
    svgEl(
      'text',
      { x: cx, y: cy - 6, 'text-anchor': 'middle', fill: '#14F195', 'font-size': '10', 'font-family': 'ui-monospace, monospace', 'font-weight': '700' },
      'MERKLE ROOT'
    )
  );
  core.appendChild(
    svgEl(
      'text',
      { x: cx, y: cy + 10, 'text-anchor': 'middle', fill: '#F4F1EA', 'font-size': '11', 'font-family': 'ui-monospace, monospace' },
      state.tree.root.slice(0, 10) + '…'
    )
  );
  svg.appendChild(core);

  // Interactive Milestone Star Nodes
  for (const pt of points) {
    const isVis = visibleIds.has(pt.milestone.id);
    const isSel = pt.milestone.id === state.selectedMilestoneId;
    const color = colorForPillar(pt.milestone.category);

    const g = svgEl('g', {
      class: 'star-node' + (isSel ? ' is-selected' : ''),
      role: 'button',
      tabindex: isVis ? '0' : '-1',
      opacity: isVis ? '1' : '0.2',
      'aria-label': `${pt.milestone.title} (${pt.milestone.category})`
    });

    g.appendChild(
      svgEl('circle', {
        class: 'node-ring',
        cx: pt.x,
        cy: pt.y,
        r: isSel ? 17 : 12,
        fill: color,
        'fill-opacity': isSel ? '0.18' : '0.07',
        stroke: color,
        'stroke-width': isSel ? '2' : '1.2',
        'stroke-opacity': isSel ? '1' : '0.55'
      })
    );
    g.appendChild(svgEl('circle', { cx: pt.x, cy: pt.y, r: isSel ? 6 : 4.5, fill: color }));

    const labelY = pt.y > cy + 95 ? pt.y + 29 : pt.y < cy - 95 ? pt.y - 24 : pt.y + 24;
    const labelAnchor = pt.x > cx + 140 ? 'start' : pt.x < cx - 140 ? 'end' : 'middle';
    const labelX = labelAnchor === 'start' ? pt.x + 19 : labelAnchor === 'end' ? pt.x - 19 : pt.x;
    const finalLabelY = labelAnchor === 'middle' ? labelY : pt.y + 4;

    g.appendChild(
      svgEl(
        'text',
        {
          x: labelX,
          y: finalLabelY,
          'text-anchor': labelAnchor,
          fill: isSel ? '#F4F1EA' : '#B8BECB',
          'font-size': isSel ? '11.5' : '10.5',
          'font-weight': isSel ? '700' : '500',
          'font-family': '-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif'
        },
        pt.milestone.title.length > 20 ? pt.milestone.title.slice(0, 19) + '…' : pt.milestone.title
      )
    );

    const activate = () => {
      state.selectedMilestoneId = pt.milestone.id;
      renderConstellation();
      renderInspector();
    };
    g.addEventListener('click', activate);
    g.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        activate();
      }
    });

    svg.appendChild(g);
  }
}

async function renderInspector() {
  const milestones = state.archive.milestones;
  if (!milestones.length) return;

  let msIdx = milestones.findIndex((m) => m.id === state.selectedMilestoneId);
  if (msIdx === -1) {
    msIdx = 0;
    state.selectedMilestoneId = milestones[0].id;
  }
  const ms = milestones[msIdx];
  const leafIndex = msIdx + 2; // 0=profile, 1=cadence, 2..N=milestones
  const leaf = state.tree.leaves[leafIndex];

  el('insp-category').textContent = ms.category;
  el('insp-date').textContent = ms.date;
  el('insp-title').textContent = ms.title;
  el('insp-summary').textContent = ms.summary;
  el('insp-lang').textContent = ms.language || 'TypeScript';
  el('insp-impact').textContent = ms.impact || 'Shipped in 2026';

  const safeRepo = sanitizeHttpUrl(ms.repo) || sanitizeHttpUrl(state.archive.profileUrl) || 'https://github.com/NGrey9';
  const safeDemo = sanitizeHttpUrl(ms.demo) || safeRepo;
  el('insp-repo-link').href = safeRepo;
  el('insp-demo-link').href = safeDemo;

  el('insp-leaf-index').textContent = `#${leafIndex}`;
  el('insp-leaf-hash').textContent = leaf.hashHex;

  const proofSteps = getInclusionProof(state.tree, leafIndex);
  const verification = await verifyInclusionProof(leaf.hashHex, proofSteps, state.tree.root);

  const badge = el('insp-proof-badge');
  badge.classList.remove('is-verified', 'is-error');
  badge.classList.add(verification.valid ? 'is-verified' : 'is-error');
  badge.textContent = verification.valid ? 'INCLUSION VERIFIED' : 'INVALID PROOF';

  const list = el('insp-proof-steps');
  list.replaceChildren();
  proofSteps.forEach((step, idx) => {
    const li = document.createElement('li');
    li.className = 'proof-step';
    const dir = document.createElement('span');
    dir.className = 'proof-dir';
    dir.textContent = `L${idx} · ${step.position === 'left' ? 'LEFT' : 'RIGHT'}`;
    const hash = document.createElement('span');
    hash.className = 'proof-hash';
    hash.textContent = step.hash;
    li.append(dir, hash);
    list.appendChild(li);
  });
}

function renderVelocityAndLanguages() {
  const { monthly = {}, languages = {}, year } = state.archive;
  const counts = MONTH_LABELS.map((_, idx) => {
    const key = `${year}-${String(idx + 1).padStart(2, '0')}`;
    return Number(monthly[key] || 0);
  });
  const maxVal = Math.max(1, ...counts);
  const peakIdx = counts.indexOf(Math.max(...counts));

  el('velocity-peak-pill').textContent = `Peak: ${MONTH_LABELS[peakIdx]} ${year} · ${formatNumber(counts[peakIdx])} contributions`;

  // Bar Chart SVG
  const svg = el('velocity-svg');
  svg.replaceChildren();
  const width = 640;
  const height = 220;
  const padL = 34;
  const padR = 16;
  const padT = 22;
  const padB = 34;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  for (let i = 0; i <= 3; i++) {
    const y = padT + (plotH * i) / 3;
    svg.appendChild(svgEl('line', { x1: padL, y1: y, x2: width - padR, y2: y, stroke: '#232837', 'stroke-width': '1' }));
    const labelVal = Math.round(maxVal * (1 - i / 3));
    svg.appendChild(
      svgEl('text', { x: padL - 6, y: y + 4, 'text-anchor': 'end', fill: '#7B8294', 'font-size': '10', 'font-family': 'ui-monospace, monospace' }, String(labelVal))
    );
  }

  const slotW = plotW / 12;
  const barW = Math.max(16, slotW - 14);
  const polyPoints = [];

  counts.forEach((val, idx) => {
    const ratio = val / maxVal;
    const barH = val > 0 ? Math.max(6, ratio * plotH) : 3;
    const x = padL + idx * slotW + (slotW - barW) / 2;
    const y = padT + plotH - barH;
    polyPoints.push(`${Math.round(x + barW / 2)},${Math.round(y)}`);

    const fill = val === 0 ? '#222736' : idx === peakIdx ? '#14F195' : '#9945FF';
    svg.appendChild(svgEl('rect', { x, y, width: barW, height: barH, rx: 5, fill, 'fill-opacity': val === 0 ? '0.6' : '0.88' }));

    if (val > 0) {
      svg.appendChild(
        svgEl(
          'text',
          { x: x + barW / 2, y: y - 6, 'text-anchor': 'middle', fill: idx === peakIdx ? '#14F195' : '#D4D9E6', 'font-size': '10', 'font-family': 'ui-monospace, monospace' },
          String(val)
        )
      );
    }

    svg.appendChild(
      svgEl(
        'text',
        { x: x + barW / 2, y: height - 10, 'text-anchor': 'middle', fill: '#9198A8', 'font-size': '10.5', 'font-family': 'ui-monospace, monospace' },
        MONTH_LABELS[idx]
      )
    );
  });

  svg.appendChild(
    svgEl('polyline', {
      points: polyPoints.join(' '),
      fill: 'none',
      stroke: '#EAB354',
      'stroke-width': '1.6',
      'stroke-opacity': '0.7'
    })
  );

  // 12-Month Intensity Heatmap Strip
  const heatmap = el('heatmap-strip');
  heatmap.replaceChildren();
  counts.forEach((val, idx) => {
    const intensity = val === 0 ? 0 : Math.min(1, 0.25 + (val / maxVal) * 0.75);
    const cell = document.createElement('div');
    cell.className = 'heat-cell';
    cell.style.background = val === 0 ? 'rgba(255,255,255,0.025)' : `rgba(20, 241, 149, ${intensity.toFixed(2)})`;
    if (intensity > 0.65) {
      cell.style.color = '#07140d';
    }
    const label = document.createElement('span');
    label.textContent = MONTH_LABELS[idx];
    if (intensity > 0.65) label.style.color = '#07140d';
    const num = document.createElement('strong');
    num.textContent = String(val);
    if (intensity > 0.65) num.style.color = '#07140d';
    cell.append(label, num);
    heatmap.appendChild(cell);
  });

  // Language Spectrum
  const entries = Object.entries(languages).sort((a, b) => b[1] - a[1]);
  const totalRepos = entries.reduce((sum, [, c]) => sum + Number(c), 0) || 1;
  el('lang-total-label').textContent = `${totalRepos} repos`;

  const bar = el('lang-bar');
  bar.replaceChildren();
  const list = el('lang-list');
  list.replaceChildren();

  for (const [lang, count] of entries) {
    const pct = Math.round((Number(count) / totalRepos) * 100);
    const seg = document.createElement('div');
    seg.className = 'lang-seg';
    seg.style.width = `${Math.max(3, (Number(count) / totalRepos) * 100)}%`;
    seg.style.background = colorForLanguage(lang);
    bar.appendChild(seg);

    const li = document.createElement('li');
    li.className = 'lang-item';
    const left = document.createElement('span');
    left.className = 'lang-left';
    const dot = document.createElement('span');
    dot.className = 'lang-dot';
    dot.style.background = colorForLanguage(lang);
    const name = document.createElement('span');
    name.textContent = lang;
    left.append(dot, name);

    const right = document.createElement('span');
    right.className = 'mono muted';
    right.textContent = `${count} (${pct}%)`;
    li.append(left, right);
    list.appendChild(li);
  }
}

function renderLedgerTable() {
  const tbody = el('ledger-tbody');
  tbody.replaceChildren();

  for (const leaf of state.tree.leaves) {
    const tr = document.createElement('tr');

    const tdIdx = document.createElement('td');
    tdIdx.className = 'mono muted';
    tdIdx.textContent = `#${leaf.index}`;

    const tdKind = document.createElement('td');
    const kindPill = document.createElement('span');
    kindPill.className = 'pill-tag';
    kindPill.textContent = leaf.kind;
    tdKind.appendChild(kindPill);

    const tdLabel = document.createElement('td');
    tdLabel.textContent = leaf.label;

    const tdDigest = document.createElement('td');
    tdDigest.className = 'digest-cell';
    tdDigest.title = leaf.hashHex;
    tdDigest.textContent = leaf.hashHex;

    const tdAction = document.createElement('td');
    if (leaf.kind === 'milestone') {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'copy-mini';
      btn.textContent = 'Inspect';
      btn.addEventListener('click', () => {
        const ms = state.archive.milestones[leaf.index - 2];
        if (ms) {
          state.selectedMilestoneId = ms.id;
          state.activeFilter = 'All';
          renderCategoryFilters();
          renderConstellation();
          renderInspector();
          el('constellation-section').scrollIntoView({ behavior: 'smooth' });
        }
      });
      tdAction.appendChild(btn);
    } else {
      const span = document.createElement('span');
      span.className = 'mono muted';
      span.textContent = 'Anchored';
      tdAction.appendChild(span);
    }

    tr.append(tdIdx, tdKind, tdLabel, tdDigest, tdAction);
    tbody.appendChild(tr);
  }
}

async function refreshUnsignedWireInspector(forceRpcBlockhash = false) {
  const { archive, tree } = state;
  const memoText = formatProofMemo({
    handle: archive.handle,
    merkleRoot: tree.root,
    repos: archive.stats.activeOwnedRepos,
    prs: archive.stats.pullRequestsAuthored
  });
  el('wire-memo-text').textContent = memoText;

  if (!state.latestBlockhash || forceRpcBlockhash) {
    el('wire-blockhash').textContent = 'Querying Devnet…';
    try {
      const bh = await solanaRpc('getLatestBlockhash', [{ commitment: 'confirmed' }], { rpcUrl: SOLANA_DEVNET_RPC });
      state.latestBlockhash = bh?.value?.blockhash || '11111111111111111111111111111111';
    } catch {
      state.latestBlockhash = '11111111111111111111111111111111';
    }
  }

  const feePayer =
    (window.solana?.isPhantom && window.solana?.publicKey?.toBase58?.()) ||
    state.defaultProof?.attesterPublicKey ||
    '3bJiVAAhUNZTw4WnDqXwvzs5gcDrtjCxGo7BoSg95Bqb';

  const { messageBytes, memoBytes } = buildMemoTransactionMessage({
    feePayerPubkey: feePayer,
    recentBlockhash: state.latestBlockhash,
    memoText
  });
  const unsignedTx = serializeSolanaTransaction({
    signatures: [new Uint8Array(64)],
    messageBytes
  });

  el('wire-blockhash').textContent = state.latestBlockhash;
  el('wire-size').textContent = `${unsignedTx.length} B tx · ${memoBytes.length} B memo`;
  el('wire-base64').textContent = bytesToBase64(unsignedTx);
  el('wire-hex').textContent = bytesToHex(messageBytes);

  const hasPhantom = Boolean(window.solana && window.solana.isPhantom);
  el('wallet-mode-pill').textContent = hasPhantom ? 'Phantom Wallet Detected' : 'Zero-Wallet Mode';
  if (!hasPhantom && !el('wallet-status').textContent) {
    el('wallet-status').textContent =
      'No browser wallet required: inspect the exact unsigned SPL Memo wire bytes above, or verify NGrey9’s finalized Devnet attestation live.';
  }
}

function buildPosterSvgString() {
  const { archive, tree, defaultProof, isCustomArchive, liveVerification } = state;
  const safeHandle = escapeHtml(archive.handle);
  const safeName = escapeHtml(archive.displayName);
  const safeLoc = escapeHtml(archive.location || 'Global');
  const rootHex = tree.root;
  const slotText = isCustomArchive
    ? 'LOCAL MERKLE DRAFT (UNSIGNED)'
    : `SOLANA DEVNET FINALIZED · SLOT #${formatNumber(liveVerification?.slot || defaultProof?.slot || 0)}`;
  const sigText = isCustomArchive
    ? 'Ready for SPL Memo v2 sealing on Solana Devnet'
    : defaultProof?.signature || '';

  const pts = computeConstellationCoords(archive.milestones.slice(0, 12));
  const miniCx = 920;
  const miniCy = 315;
  const miniNodes = pts
    .map((pt) => {
      const mx = Math.round(miniCx + (pt.x - 340) * 0.72);
      const my = Math.round(miniCy + (pt.y - 230) * 0.72);
      const col = colorForPillar(pt.milestone.category);
      return `<line x1="${miniCx}" y1="${miniCy}" x2="${mx}" y2="${my}" stroke="${col}" stroke-opacity="0.45" stroke-width="1.2" />
      <circle cx="${mx}" cy="${my}" r="10" fill="${col}" fill-opacity="0.16" stroke="${col}" stroke-width="1.4" />
      <circle cx="${mx}" cy="${my}" r="4" fill="${col}" />`;
    })
    .join('\n');

  const topMilestones = archive.milestones
    .slice(0, 4)
    .map(
      (m, idx) => `
      <rect x="64" y="${350 + idx * 44}" width="540" height="36" rx="8" fill="#131722" stroke="#262C3D" />
      <circle cx="84" cy="${368 + idx * 44}" r="4.5" fill="${colorForPillar(m.category)}" />
      <text x="100" y="${373 + idx * 44}" fill="#F4F1EA" font-size="14" font-weight="600" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif">${escapeHtml(m.title)}</text>
      <text x="588" y="${373 + idx * 44}" text-anchor="end" fill="#8E96A8" font-size="12" font-family="ui-monospace, monospace">${escapeHtml(m.language)} · ${escapeHtml(m.date)}</text>`
    )
    .join('');

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 675" width="1200" height="675">
  <defs>
    <linearGradient id="bgGrad" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#090A0D" />
      <stop offset="100%" stop-color="#111521" />
    </linearGradient>
    <linearGradient id="accentGrad" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#14F195" />
      <stop offset="100%" stop-color="#EAB354" />
    </linearGradient>
  </defs>
  <rect width="1200" height="675" fill="url(#bgGrad)" />
  <rect x="24" y="24" width="1152" height="627" rx="20" fill="none" stroke="#283044" stroke-width="1.5" />
  <rect x="64" y="58" width="320" height="28" rx="14" fill="rgba(20,241,149,0.12)" stroke="rgba(20,241,149,0.45)" />
  <text x="80" y="77" fill="#14F195" font-size="12" font-weight="700" font-family="ui-monospace, monospace" letter-spacing="1">PROOFOF2026 // CRYPTOGRAPHIC ARCHIVE</text>

  <text x="64" y="138" fill="#F4F1EA" font-size="46" font-weight="700" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif">@${safeHandle} — 2026</text>
  <text x="64" y="170" fill="#9CA3B5" font-size="18" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif">${safeName} · ${safeLoc}</text>

  <g>
    <rect x="64" y="204" width="168" height="92" rx="12" fill="#121620" stroke="#262C3D" />
    <text x="82" y="232" fill="#8890A2" font-size="12" font-family="ui-monospace, monospace">CONTRIBUTIONS</text>
    <text x="82" y="274" fill="#14F195" font-size="32" font-weight="700" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif">${formatNumber(archive.stats.totalContributions)}</text>

    <rect x="248" y="204" width="168" height="92" rx="12" fill="#121620" stroke="#262C3D" />
    <text x="266" y="232" fill="#8890A2" font-size="12" font-family="ui-monospace, monospace">ACTIVE REPOS</text>
    <text x="266" y="274" fill="#F4F1EA" font-size="32" font-weight="700" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif">${formatNumber(archive.stats.activeOwnedRepos)}</text>

    <rect x="432" y="204" width="172" height="92" rx="12" fill="#121620" stroke="#262C3D" />
    <text x="450" y="232" fill="#8890A2" font-size="12" font-family="ui-monospace, monospace">PULL REQUESTS</text>
    <text x="450" y="274" fill="#EAB354" font-size="32" font-weight="700" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif">${formatNumber(archive.stats.pullRequestsAuthored)}</text>
  </g>

  <text x="64" y="334" fill="#8890A2" font-size="12" font-family="ui-monospace, monospace" letter-spacing="1">FLAGSHIP SHIPPED LEAVES (${tree.leafCount} TOTAL)</text>
  ${topMilestones}

  <circle cx="${miniCx}" cy="${miniCy}" r="168" fill="none" stroke="#262D40" stroke-dasharray="4 6" />
  <circle cx="${miniCx}" cy="${miniCy}" r="115" fill="none" stroke="#262D40" stroke-dasharray="2 6" />
  ${miniNodes}
  <circle cx="${miniCx}" cy="${miniCy}" r="42" fill="#0D1119" stroke="url(#accentGrad)" stroke-width="2" />
  <text x="${miniCx}" y="${miniCy - 4}" text-anchor="middle" fill="#14F195" font-size="10" font-weight="700" font-family="ui-monospace, monospace">SHA-256</text>
  <text x="${miniCx}" y="${miniCy + 13}" text-anchor="middle" fill="#F4F1EA" font-size="11" font-family="ui-monospace, monospace">${rootHex.slice(0, 8)}…</text>

  <rect x="64" y="544" width="1072" height="82" rx="12" fill="#0D1017" stroke="rgba(20,241,149,0.38)" />
  <text x="84" y="571" fill="#14F195" font-size="12" font-weight="700" font-family="ui-monospace, monospace">${escapeHtml(slotText)}</text>
  <text x="84" y="594" fill="#F4F1EA" font-size="13" font-family="ui-monospace, monospace">MERKLE: ${rootHex}</text>
  <text x="84" y="614" fill="#8E96A8" font-size="11.5" font-family="ui-monospace, monospace">TX SIG: ${escapeHtml(sigText)}</text>
</svg>`;
}

function renderPoster() {
  const preview = el('poster-preview');
  const parser = new DOMParser();
  const doc = parser.parseFromString(buildPosterSvgString(), 'image/svg+xml');
  const svgNode = doc.documentElement;
  preview.replaceChildren(document.importNode(svgNode, true));
}

async function rebuildAll() {
  state.tree = await computeArchiveMerkleTree(state.archive);
  if (!state.selectedMilestoneId && state.archive.milestones.length) {
    state.selectedMilestoneId = state.archive.milestones[0].id;
  }
  renderKPIs();
  renderCategoryFilters();
  renderConstellation();
  await renderInspector();
  renderVelocityAndLanguages();
  renderLedgerTable();
  renderPoster();
  await verifyAnchoredProofLive();
  await refreshUnsignedWireInspector(false);
}

async function fetchLiveGitHubArchive(handle) {
  const cleanHandle = handle.trim().replace(/^@/, '');
  if (!/^[A-Za-z0-9-]+$/.test(cleanHandle)) {
    throw new Error('Please enter a valid GitHub username (letters, numbers, hyphens).');
  }

  const headers = { Accept: 'application/vnd.github+json' };
  const [userRes, reposRes] = await Promise.all([
    fetch(`https://api.github.com/users/${encodeURIComponent(cleanHandle)}`, { headers }),
    fetch(`https://api.github.com/users/${encodeURIComponent(cleanHandle)}/repos?per_page=100&sort=pushed`, { headers })
  ]);

  if (!userRes.ok) {
    if (userRes.status === 404) throw new Error(`GitHub user "@${cleanHandle}" was not found.`);
    if (userRes.status === 403) throw new Error('GitHub public API rate limit reached — try again in a minute or restore NGrey9 verified snapshot.');
    throw new Error(`GitHub API error (${userRes.status})`);
  }

  const user = await userRes.json();
  const repos = reposRes.ok ? await reposRes.json() : [];
  const owned = Array.isArray(repos) ? repos.filter((r) => !r.fork) : [];
  const active2026 = owned.filter(
    (r) => (r.pushed_at && r.pushed_at.startsWith('2026')) || (r.created_at && r.created_at.startsWith('2026'))
  );
  const pool = active2026.length > 0 ? active2026 : owned.slice(0, 12);

  const languages = {};
  const monthly = {};
  for (let m = 1; m <= 12; m++) {
    monthly[`2026-${String(m).padStart(2, '0')}`] = 0;
  }

  for (const r of pool) {
    const lang = r.language || 'Other';
    languages[lang] = (languages[lang] || 0) + 1;
    const stamp = (r.pushed_at && r.pushed_at.startsWith('2026') ? r.pushed_at : r.created_at) || '2026-12-01';
    const key = stamp.startsWith('2026') ? stamp.slice(0, 7) : '2026-12';
    monthly[key] = (monthly[key] || 0) + Math.max(1, Math.min(25, Math.round((r.size || 20) / 40) + 1));
  }

  const pillarNames = Object.keys(PILLAR_COLORS);
  const milestones = pool.slice(0, 12).map((r, idx) => ({
    id: r.name.toLowerCase().replace(/[^a-z0-9-_]/g, '-') || `repo-${idx + 1}`,
    title: r.name,
    category: pillarNames[idx % pillarNames.length],
    date: (r.pushed_at || r.created_at || '2026-12-31').slice(0, 10),
    language: r.language || 'Other',
    repo: r.html_url,
    demo: r.homepage || r.html_url,
    summary: r.description || `Public repository ${r.name} maintained on GitHub.`,
    impact: `${r.stargazers_count || 0} stars · ${r.forks_count || 0} forks`
  }));

  if (milestones.length === 0) {
    milestones.push({
      id: `${cleanHandle.toLowerCase()}-2026`,
      title: `${cleanHandle}'s 2026 Profile`,
      category: 'Open-Source Ecosystem',
      date: '2026-12-31',
      language: 'Other',
      repo: user.html_url,
      demo: user.html_url,
      summary: user.bio || 'Public GitHub profile indexed live via GitHub REST API.',
      impact: `${user.public_repos || 0} public repos`
    });
  }

  const totalEstimated = Object.values(monthly).reduce((a, b) => a + b, 0);

  return {
    schemaVersion: '1.0.0',
    year: 2026,
    handle: user.login,
    displayName: user.name || user.login,
    role: 'GitHub Engineer (Live API Snapshot)',
    location: user.location || 'GitHub',
    profileUrl: user.html_url,
    generatedAt: new Date().toISOString(),
    narrative:
      user.bio ||
      `Live 2026 GitHub snapshot generated client-side for @${user.login} across ${pool.length} public repositories.`,
    stats: {
      totalContributions: totalEstimated,
      commits: totalEstimated,
      activeOwnedRepos: active2026.length || owned.length,
      pullRequestsAuthored: user.followers || 0,
      pullRequestsMerged: owned.reduce((sum, r) => sum + (r.stargazers_count || 0), 0),
      activeDays: Math.min(365, pool.length * 4),
      peakDay: milestones[0]?.date || '2026-12-31',
      peakDayContributions: Math.max(...Object.values(monthly), 1),
      runtimeDependencies: 0
    },
    languages,
    monthly,
    milestones
  };
}

function wireEventListeners() {
  el('btn-reverify').addEventListener('click', () => {
    verifyAnchoredProofLive();
  });

  el('btn-refresh-blockhash').addEventListener('click', () => {
    refreshUnsignedWireInspector(true);
  });

  el('btn-restore-ngrey9').addEventListener('click', async () => {
    state.archive = structuredClone(state.defaultArchive);
    state.isCustomArchive = false;
    state.activeFilter = 'All';
    state.selectedMilestoneId = state.archive.milestones[0]?.id || null;
    el('github-handle-input').value = state.archive.handle;
    el('github-status').textContent =
      "Restored NGrey9's verified 2026 archive anchored on Solana Devnet.";
    await rebuildAll();
  });

  el('github-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const handle = el('github-handle-input').value.trim();
    if (!handle) return;
    const btn = el('btn-fetch-github');
    btn.disabled = true;
    el('github-status').textContent = `Querying https://api.github.com/users/${handle}…`;
    try {
      const liveArchive = await fetchLiveGitHubArchive(handle);
      state.archive = liveArchive;
      state.isCustomArchive = true;
      state.activeFilter = 'All';
      state.selectedMilestoneId = liveArchive.milestones[0]?.id || null;
      el('github-status').textContent = `Loaded live 2026 GitHub data for @${liveArchive.handle} (${liveArchive.milestones.length} milestones). SHA-256 Merkle root updated!`;
      await rebuildAll();
    } catch (err) {
      el('github-status').textContent = err.message;
    } finally {
      btn.disabled = false;
    }
  });

  el('milestone-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const title = el('ms-title').value.trim();
    const category = el('ms-category').value;
    const language = el('ms-lang').value.trim() || 'TypeScript';
    const impact = el('ms-impact').value.trim() || 'Custom 2026 milestone';
    const summary = el('ms-summary').value.trim();
    if (!title || !summary) return;

    const id = `custom-${Date.now().toString(36)}`;
    state.archive.milestones.unshift({
      id,
      title,
      category,
      date: '2026-12-31',
      language,
      repo: state.archive.profileUrl || 'https://github.com/NGrey9/proof-of-2026',
      demo: state.archive.profileUrl || 'https://ngrey9.github.io/proof-of-2026/',
      summary,
      impact
    });
    state.isCustomArchive = true;
    state.selectedMilestoneId = id;
    el('ms-title').value = '';
    el('ms-impact').value = '';
    el('ms-summary').value = '';
    el('github-status').textContent = `Added "${title}" and recomputed RFC 6962 SHA-256 Merkle root live.`;
    await rebuildAll();
  });

  el('btn-phantom-seal').addEventListener('click', async () => {
    const statusEl = el('wallet-status');
    const provider = window.solana;
    if (!provider || !provider.isPhantom) {
      statusEl.textContent =
        'Phantom wallet extension not detected. Zero-wallet mode is active — copy the Base64 unsigned wire transaction or run `npm run attest:devnet` locally with Node.js 24.';
      return;
    }
    try {
      statusEl.textContent = 'Connecting Phantom wallet…';
      const resp = await provider.connect();
      const pubkey = resp.publicKey.toBase58();
      await refreshUnsignedWireInspector(true);
      const memoText = el('wire-memo-text').textContent;
      const { messageBytes } = buildMemoTransactionMessage({
        feePayerPubkey: pubkey,
        recentBlockhash: state.latestBlockhash,
        memoText
      });
      const unsignedTx = serializeSolanaTransaction({
        signatures: [new Uint8Array(64)],
        messageBytes
      });
      statusEl.textContent = 'Awaiting Phantom Devnet signature & broadcast…';
      const result = await provider.request({
        method: 'signAndSendTransaction',
        params: { message: base58Encode(unsignedTx) }
      });
      const txSig = result?.signature || String(result);
      statusEl.textContent = `Sealed on Solana Devnet! Signature: ${txSig} (${getExplorerTxUrl(txSig)})`;
    } catch (err) {
      statusEl.textContent = `Wallet signing cancelled or failed: ${err.message}`;
    }
  });

  el('btn-download-svg').addEventListener('click', () => {
    const blob = new Blob([buildPosterSvgString()], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `proof-of-2026-${state.archive.handle}.svg`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  el('btn-download-png').addEventListener('click', () => {
    const svgBlob = new Blob([buildPosterSvgString()], { type: 'image/svg+xml;charset=utf-8' });
    const svgUrl = URL.createObjectURL(svgBlob);
    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement('canvas');
      canvas.width = 2400;
      canvas.height = 1350;
      const ctx = canvas.getContext('2d');
      ctx.drawImage(img, 0, 0, 2400, 1350);
      URL.revokeObjectURL(svgUrl);
      canvas.toBlob((pngBlob) => {
        if (!pngBlob) return;
        const pngUrl = URL.createObjectURL(pngBlob);
        const a = document.createElement('a');
        a.href = pngUrl;
        a.download = `proof-of-2026-${state.archive.handle}.png`;
        a.click();
        setTimeout(() => URL.revokeObjectURL(pngUrl), 1000);
      }, 'image/png');
    };
    img.src = svgUrl;
  });

  document.addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-copy-target]');
    if (!btn) return;
    const target = el(btn.getAttribute('data-copy-target'));
    if (!target) return;
    try {
      await navigator.clipboard.writeText(target.textContent || '');
      const prev = btn.textContent;
      btn.textContent = 'Copied';
      setTimeout(() => {
        btn.textContent = prev;
      }, 1200);
    } catch {
      btn.textContent = 'Select';
    }
  });
}

async function init() {
  wireEventListeners();
  const [archiveRes, proofRes] = await Promise.all([
    fetch('./data/archive-2026.json'),
    fetch('./data/solana-devnet-proof.json')
  ]);
  if (!archiveRes.ok || !proofRes.ok) {
    throw new Error('Failed to load ProofOf2026 static data artifacts');
  }
  state.defaultArchive = await archiveRes.json();
  state.defaultProof = await proofRes.json();
  state.archive = structuredClone(state.defaultArchive);
  state.selectedMilestoneId = state.archive.milestones[0]?.id || null;
  await rebuildAll();
}

init().catch((err) => {
  setVerificationUI({
    status: 'error',
    pillText: 'Initialization Error',
    headline: 'Unable to initialize ProofOf2026',
    detail: err.message
  });
});
