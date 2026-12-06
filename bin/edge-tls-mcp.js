#!/usr/bin/env node
// @eyeoverthink/edge-tls-mcp CLI & stdio MCP server.
import fs from 'node:fs';
import { probeEndpoint, auditDns, gateDeploy, batchAudit, renderMarkdownScorecard, verifySnapshotReceipt, startStdioMcpServer } from '../src/index.js';

const USAGE = `edge-tls-mcp v1.1.0 — Zero-dependency dual-stack TLS/DNS preflight & signed incident receipt MCP server

Commands:
  edge-tls-mcp mcp                         Start stdio JSON-RPC 2.0 MCP server (4 tools)
  edge-tls-mcp probe <host> [port]         Probe dual-stack IPv4/IPv6 TLS handshake & cert
  edge-tls-mcp dns <host>                  Audit A, AAAA, CAA, CNAME, NS records
  edge-tls-mcp gate <host> [port] [--out file.json]  Run fail-closed deploy gate & mint signed receipt
  edge-tls-mcp batch <hosts.txt> [--out file.json] [--md file.md]  Polite rate-limited TLS/DNS scorecard
  edge-tls-mcp verify <file.json> [--key hex]        Verify a signed gate snapshot offline
`;

const [cmd, ...rest] = process.argv.slice(2);

if (cmd === '-h' || cmd === '--help' || (!cmd && process.stdin.isTTY)) {
  console.log(USAGE);
  process.exit(0);
}

if (!cmd || cmd === 'mcp') {
  startStdioMcpServer();
} else if (cmd === 'probe') {
  const host = rest[0];
  const port = rest[1] ? Number(rest[1]) : 443;
  const res = await probeEndpoint({ host, port });
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.ok ? 0 : 1);
} else if (cmd === 'dns') {
  const res = await auditDns({ host: rest[0] });
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.ok ? 0 : 1);
} else if (cmd === 'gate') {
  const host = rest[0];
  let port = 443;
  let outFile = null;
  for (let i = 1; i < rest.length; i++) {
    if (rest[i] === '--out') outFile = rest[++i];
    else if (/^\d+$/.test(rest[i])) port = Number(rest[i]);
  }
  const res = await gateDeploy({ host, port });
  const json = JSON.stringify(res, null, 2);
  if (outFile) fs.writeFileSync(outFile, json + '\n', 'utf8');
  console.log(json);
  process.exit(res.ok ? 0 : 1);
} else if (cmd === 'batch') {
  const listFile = rest[0];
  let outFile = null;
  let mdFile = null;
  for (let i = 1; i < rest.length; i++) {
    if (rest[i] === '--out') outFile = rest[++i];
    else if (rest[i] === '--md') mdFile = rest[++i];
  }
  const hosts = fs.readFileSync(listFile, 'utf8').split(/\r?\n/);
  const res = await batchAudit({ hosts });
  const md = renderMarkdownScorecard(res);
  if (outFile) fs.writeFileSync(outFile, JSON.stringify(res, null, 2) + '\n', 'utf8');
  if (mdFile) fs.writeFileSync(mdFile, md, 'utf8');
  console.log(md);
  process.exit(0);
} else if (cmd === 'verify') {
  const file = rest[0];
  let key = null;
  let allowUnpinned = false;
  for (let i = 1; i < rest.length; i++) {
    if (rest[i] === '--key') key = rest[++i];
    else if (rest[i] === '--allow-unpinned') allowUnpinned = true;
  }
  const data = JSON.parse(fs.readFileSync(file, 'utf8'));
  const res = verifySnapshotReceipt(data.receipt, {
    snapshot: data.snapshot,
    expectedPublicKeys: key ? [key] : null,
    allowUnpinned,
  });
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.ok ? 0 : 1);
} else {
  console.error(`Unknown command: ${cmd}\n\n${USAGE}`);
  process.exit(2);
}
