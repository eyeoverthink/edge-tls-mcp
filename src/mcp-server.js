// Zero-dependency stdio JSON-RPC 2.0 MCP Server for @eyeoverthink/edge-tls-mcp.
import fs from 'node:fs';
import readline from 'node:readline';
import { probeEndpoint, auditDns, gateDeploy } from './probe.js';
import { verifySnapshotReceipt } from './receipt.js';

const PKG_VERSION = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

export const SERVER_INFO = {
  name: '@eyeoverthink/edge-tls-mcp',
  version: PKG_VERSION,
};

export const EDGE_TLS_TOOLS = [
  {
    name: 'tls_probe_endpoint',
    title: 'Probe Dual-Stack IPv4/IPv6 TLS Handshake & Certificate Health',
    description:
      'Probe a live host and port over both IPv4 and IPv6 to inspect TLS protocol/cipher negotiation, fatal TLS handshake alerts, certificate chain validity, days remaining, and dual-stack parity. Call this to diagnose live TLS outages or certificate expiry on an endpoint; do not use for DNS/CAA-only checks (use tls_audit_dns) or signed pre-deploy gating (use tls_gate_deploy). Performs live network TCP/TLS probes and returns ok: false with verdict "BLOCK" and exact error codes on any handshake or certificate failure.',
    annotations: {
      title: 'Probe Live Dual-Stack TLS Endpoint',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['host'],
      properties: {
        host: { type: 'string', minLength: 1, description: 'Target hostname or IP address (e.g., glama.ai or example.com).' },
        port: { type: 'integer', minimum: 1, maximum: 65535, description: 'TCP port to probe (default 443).' },
        timeoutMs: { type: 'integer', minimum: 500, maximum: 30000, description: 'Per-socket handshake timeout in milliseconds (default 8000).' },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['ok', 'verdict', 'host', 'port', 'parity', 'probes', 'reasons'],
      properties: {
        ok: { type: 'boolean', description: 'True only when every resolved IPv4/IPv6 target completed an authorized TLS handshake with an unexpired certificate.' },
        verdict: { type: 'string', enum: ['ALLOW', 'BLOCK'], description: 'Fail-closed probe verdict.' },
        host: { type: 'string', description: 'Sanitized hostname probed.' },
        port: { type: 'integer', description: 'TCP port probed.' },
        capturedAt: { type: 'string', description: 'ISO-8601 UTC timestamp of probe capture.' },
        dns: { type: 'object', description: 'Resolved A (ipv4) and AAAA (ipv6) address arrays.' },
        parity: { type: 'string', enum: ['match', 'mismatch', 'ipv4_only', 'ipv6_only', 'unresolved', 'single_stack'], description: 'Dual-stack IPv4 vs IPv6 TLS outcome parity.' },
        probes: { type: 'array', items: { type: 'object', description: 'Per-IP TLS handshake and certificate telemetry.' }, description: 'Individual IPv4/IPv6 probe results.' },
        reasons: { type: 'array', items: { type: 'string', description: 'Failure diagnostic.' }, description: 'List of exact handshake, cert, or parity failure reasons.' },
      },
    },
  },
  {
    name: 'tls_audit_dns',
    title: 'Audit DNS A/AAAA Parity & CAA Certificate-Issuer Policy',
    description:
      'Resolve A, AAAA, CAA, CNAME, and NS records for a domain to detect missing IPv6 parity, ACME CAA blocks, or unresolved endpoints before certificate renewal or deployment. Call this when inspecting DNS and certificate-issuer policy independently; do not use for live TLS handshake probing (use tls_probe_endpoint) or signed deploy gating (use tls_gate_deploy). Performs read-only DNS queries and returns verdict "ALLOW", "WARN", or "BLOCK".',
    annotations: {
      title: 'Audit DNS & CAA Records',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['host'],
      properties: {
        host: { type: 'string', minLength: 1, description: 'Target domain name to resolve (e.g., glama.ai).' },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['ok', 'verdict', 'host', 'records', 'warnings', 'blockers'],
      properties: {
        ok: { type: 'boolean', description: 'True when no DNS blockers were found.' },
        verdict: { type: 'string', enum: ['ALLOW', 'WARN', 'BLOCK'], description: 'DNS preflight verdict.' },
        host: { type: 'string', description: 'Sanitized domain name queried.' },
        capturedAt: { type: 'string', description: 'ISO-8601 UTC timestamp of DNS audit.' },
        records: { type: 'object', description: 'Resolved A, AAAA, CAA, CNAME, and NS record lists.' },
        warnings: { type: 'array', items: { type: 'string', description: 'Non-blocking DNS warning.' }, description: 'Advisory warnings such as missing AAAA or CAA records.' },
        blockers: { type: 'array', items: { type: 'string', description: 'Blocking DNS error.' }, description: 'Fatal DNS resolution failures.' },
      },
    },
  },
  {
    name: 'tls_gate_deploy',
    title: 'Run Fail-Closed TLS/DNS Deploy Gate & Mint Ed25519 Receipt',
    description:
      'Execute a combined dual-stack TLS handshake probe and DNS/CAA audit against configurable expiry/TLS-1.3/IPv6-parity policies, returning a fail-closed ALLOW/WARN/BLOCK verdict and an Ed25519-signed cryptographic incident receipt. Call this before promoting an edge deployment or to capture tamper-evident outage evidence; do not use to verify an existing receipt (use tls_verify_snapshot). Non-idempotent because each call captures live network state and stamps a fresh timestamp and ephemeral Ed25519 key unless a 64-hex seedHex is provided.',
    annotations: {
      title: 'Gate Deploy & Mint Signed TLS Receipt',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['host'],
      properties: {
        host: { type: 'string', minLength: 1, description: 'Target hostname to gate.' },
        port: { type: 'integer', minimum: 1, maximum: 65535, description: 'TCP port (default 443).' },
        minDaysRemaining: { type: 'integer', minimum: 1, description: 'Minimum certificate days remaining required to pass (default 14).' },
        requireIpv6Parity: { type: 'boolean', description: 'Block if IPv4 and IPv6 do not both pass TLS handshakes (default false).' },
        requireTls13: { type: 'boolean', description: 'Block if any probe negotiates below TLSv1.3 (default false).' },
        timeoutMs: { type: 'integer', minimum: 500, maximum: 30000, description: 'Per-socket handshake timeout in ms (default 8000).' },
        seedHex: { type: 'string', description: 'Optional 64-hex Ed25519 signing seed for stable signer identity; ephemeral key generated if omitted.' },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['ok', 'verdict', 'host', 'port', 'blockers', 'warnings', 'snapshot', 'receipt', 'publicKeyHex', 'fxId'],
      properties: {
        ok: { type: 'boolean', description: 'True when verdict is ALLOW or WARN; false on BLOCK.' },
        verdict: { type: 'string', enum: ['ALLOW', 'WARN', 'BLOCK'], description: 'Fail-closed deploy/incident gate decision.' },
        host: { type: 'string', description: 'Target hostname.' },
        port: { type: 'integer', description: 'Target port.' },
        blockers: { type: 'array', items: { type: 'string', description: 'Blocking failure reason.' }, description: 'All policy or handshake blockers.' },
        warnings: { type: 'array', items: { type: 'string', description: 'Advisory warning.' }, description: 'All non-blocking warnings.' },
        snapshot: { type: 'object', description: 'Canonical live TLS + DNS evidence payload bound into the receipt.' },
        receipt: { type: 'object', description: 'Ed25519-signed edge-tls-receipt/1 cryptographic receipt.' },
        publicKeyHex: { type: 'string', description: '64-hex Ed25519 public key used to sign the receipt.' },
        fxId: { type: 'string', description: 'Deterministic key fingerprint.' },
      },
    },
  },
  {
    name: 'tls_verify_snapshot',
    title: 'Verify Ed25519-Signed TLS Incident Snapshot Receipt Offline',
    description:
      'Verify an Ed25519-signed edge-tls-receipt/1 snapshot receipt offline against its payload digest and caller-pinned public keys. Call this when auditing a captured outage or pre-deploy receipt for tampering; do not use to run live network probes (use tls_probe_endpoint or tls_gate_deploy). Runs strictly offline in memory; omitting expectedPublicKeys holds intact receipts at integrity_only (ok: false) unless allowUnpinned: true is explicitly set for demos.',
    annotations: {
      title: 'Verify Signed TLS Snapshot Receipt Offline',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['receipt'],
      properties: {
        receipt: { type: 'object', description: 'Signed edge-tls-receipt/1 receipt object returned by tls_gate_deploy.' },
        snapshot: { description: 'Optional snapshot object or canonical JSON string to verify against deliverableSha256.' },
        expectedPublicKeys: {
          type: 'array',
          items: { type: 'string', description: 'Trusted 64-hex Ed25519 public key.' },
          description: 'Caller-pinned signer public key(s) allowed to have signed the receipt.',
        },
        allowUnpinned: { type: 'boolean', description: 'Accept any valid signer when expectedPublicKeys is omitted (demos only).' },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['ok', 'outcome'],
      properties: {
        ok: { type: 'boolean', description: 'True only when Ed25519 signature, optional snapshot digest, and signer trust all pass.' },
        outcome: { type: 'string', enum: ['verified', 'verification_failed', 'rejected_malformed', 'integrity_only', 'untrusted_signer'], description: 'Exact deterministic verification outcome.' },
        deliverable: { type: 'string', description: 'Snapshot digest check status (verified, not_checked, or verification_failed).' },
        trust: { type: 'string', description: 'Signer trust classification (pinned, unpinned, or rejected).' },
        fxId: { type: 'string', description: 'Verified signer fingerprint when valid.' },
        reason: { type: 'string', description: 'Exact failure or integrity_only explanation.' },
      },
    },
  },
];

async function runTool(name, args = {}) {
  switch (name) {
    case 'tls_probe_endpoint':
      return probeEndpoint(args);
    case 'tls_audit_dns':
      return auditDns(args);
    case 'tls_gate_deploy':
      return gateDeploy(args);
    case 'tls_verify_snapshot':
      return verifySnapshotReceipt(args.receipt, {
        snapshot: args.snapshot ?? null,
        expectedPublicKeys: args.expectedPublicKeys ?? null,
        allowUnpinned: args.allowUnpinned === true,
      });
    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

export function createMcpHandler() {
  return async function handleRequest(msg) {
    if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') {
      return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request' } };
    }
    const { id, method, params } = msg;
    if (id === undefined) return null;

    try {
      if (method === 'initialize') {
        const protocolVersion = typeof params?.protocolVersion === 'string' ? params.protocolVersion : '2025-11-25';
        return {
          jsonrpc: '2.0',
          id,
          result: { protocolVersion, capabilities: { tools: {} }, serverInfo: SERVER_INFO },
        };
      }
      if (method === 'ping') return { jsonrpc: '2.0', id, result: {} };
      if (method === 'tools/list') return { jsonrpc: '2.0', id, result: { tools: EDGE_TLS_TOOLS } };
      if (method === 'tools/call') {
        const out = await runTool(params?.name, params?.arguments || {});
        return {
          jsonrpc: '2.0',
          id,
          result: {
            isError: false,
            structuredContent: out,
            content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
          },
        };
      }
      return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
    } catch (err) {
      return { jsonrpc: '2.0', id, error: { code: -32000, message: err?.message || String(err) } };
    }
  };
}

export function startStdioMcpServer() {
  const handle = createMcpHandler();
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) + '\n');
      return;
    }
    const resp = await handle(parsed);
    if (resp) process.stdout.write(JSON.stringify(resp) + '\n');
  });
}
