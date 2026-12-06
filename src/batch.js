// Polite, rate-limited batch TLS & DNS hygiene scorecard generator with Ed25519 signed summary.
import { gateDeploy } from './probe.js';
import { mintSnapshotReceipt } from './receipt.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export async function batchAudit({
  hosts = [],
  minDaysRemaining = 14,
  delayMs = 250,
  timeoutMs = 8000,
  seedHex = null,
} = {}) {
  const cleanHosts = [...new Set(
    hosts
      .map((h) => String(h || '').trim())
      .filter((h) => h && !h.startsWith('#'))
  )];

  const rows = [];
  for (let i = 0; i < cleanHosts.length; i++) {
    const host = cleanHosts[i];
    try {
      const res = await gateDeploy({ host, minDaysRemaining, timeoutMs, seedHex });
      const v4 = res.snapshot.tlsProbe.probes.find((p) => p.family === 4);
      const v6 = res.snapshot.tlsProbe.probes.find((p) => p.family === 6);
      const primary = v4 || v6 || null;
      rows.push({
        host: res.host,
        verdict: res.verdict,
        protocol: primary?.protocol || 'FAIL',
        daysRemaining: primary?.certificate?.daysRemaining ?? null,
        issuer: primary?.certificate?.issuerO || primary?.certificate?.issuerCN || null,
        parity: res.snapshot.tlsProbe.parity,
        caaCount: res.snapshot.dnsAudit.records.CAA.length,
        latencyMs: primary?.latencyMs ?? null,
        blockers: res.blockers,
        warnings: res.warnings,
      });
    } catch (err) {
      rows.push({
        host,
        verdict: 'BLOCK',
        protocol: 'ERROR',
        daysRemaining: null,
        issuer: null,
        parity: 'unresolved',
        caaCount: 0,
        latencyMs: null,
        blockers: [err?.message || String(err)],
        warnings: [],
      });
    }
    if (delayMs > 0 && i < cleanHosts.length - 1) await sleep(delayMs);
  }

  const summary = {
    capturedAt: new Date().toISOString(),
    totalHosts: rows.length,
    allowCount: rows.filter((r) => r.verdict === 'ALLOW').length,
    warnCount: rows.filter((r) => r.verdict === 'WARN').length,
    blockCount: rows.filter((r) => r.verdict === 'BLOCK').length,
    missingCaaCount: rows.filter((r) => r.caaCount === 0).length,
    ipv4OnlyCount: rows.filter((r) => r.parity === 'ipv4_only').length,
    rows,
  };

  const minted = mintSnapshotReceipt(summary, { seedHex });
  return {
    summary,
    receipt: minted.receipt,
    publicKeyHex: minted.publicKeyHex,
    fxId: minted.fxId,
  };
}

export function renderMarkdownScorecard(batchResult, title = 'AI & MCP Ecosystem TLS/DNS Hygiene Scorecard') {
  const { summary, fxId, receipt } = batchResult;
  const lines = [
    `# ${title}`,
    '',
    `- **Captured At:** \`${summary.capturedAt}\``,
    `- **Hosts Audited:** \`${summary.totalHosts}\` (ALLOW: **${summary.allowCount}** · WARN: **${summary.warnCount}** · BLOCK: **${summary.blockCount}**)`,
    `- **Missing DNS CAA Records:** **${summary.missingCaaCount}/${summary.totalHosts}**`,
    `- **IPv4-Only (No AAAA Parity):** **${summary.ipv4OnlyCount}/${summary.totalHosts}**`,
    `- **Signed Receipt:** \`${fxId}\` · SHA-256 \`${receipt.statement.deliverableSha256.slice(0, 16)}...\``,
    '',
    '| Host | Verdict | TLS | Cert Days | Parity | CAA | Notes |',
    '| :--- | :---: | :---: | :---: | :---: | :---: | :--- |',
  ];

  for (const r of summary.rows) {
    const notes = [...r.blockers, ...r.warnings].join('; ') || 'Clean';
    const days = r.daysRemaining === null ? '—' : `${r.daysRemaining}d`;
    lines.push(`| \`${r.host}\` | **${r.verdict}** | \`${r.protocol}\` | ${days} | \`${r.parity}\` | ${r.caaCount} | ${notes} |`);
  }
  lines.push('');
  return lines.join('\n');
}
