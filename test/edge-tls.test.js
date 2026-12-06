import test from 'node:test';
import assert from 'node:assert/strict';
import { mintSnapshotReceipt, verifySnapshotReceipt } from '../src/receipt.js';
import { createMcpHandler, EDGE_TLS_TOOLS } from '../src/mcp-server.js';

test('Ed25519 snapshot receipt mints, verifies pinned, rejects 1-char tamper, and holds unpinned at integrity_only', () => {
  const snapshot = { host: 'glama.ai', port: 443, verdict: 'BLOCK', blockers: ['TLS handshake alert'] };
  const minted = mintSnapshotReceipt(snapshot);

  const pinnedOk = verifySnapshotReceipt(minted.receipt, {
    snapshot,
    expectedPublicKeys: [minted.publicKeyHex],
  });
  assert.equal(pinnedOk.ok, true);
  assert.equal(pinnedOk.outcome, 'verified');
  assert.equal(pinnedOk.deliverable, 'verified');
  assert.equal(pinnedOk.trust, 'pinned');

  const tampered = verifySnapshotReceipt(minted.receipt, {
    snapshot: { ...snapshot, verdict: 'ALLOW' },
    expectedPublicKeys: [minted.publicKeyHex],
  });
  assert.equal(tampered.ok, false);
  assert.equal(tampered.outcome, 'verification_failed');
  assert.equal(tampered.deliverable, 'verification_failed');

  const unpinned = verifySnapshotReceipt(minted.receipt, { snapshot });
  assert.equal(unpinned.ok, false);
  assert.equal(unpinned.outcome, 'integrity_only');
});

test('MCP handler exposes 4 verb-noun TDQS tools and verifies receipts via tools/call', async () => {
  const handle = createMcpHandler();
  const init = await handle({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25' } });
  assert.equal(init.result.serverInfo.name, '@eyeoverthink/edge-tls-mcp');

  const list = await handle({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
  assert.equal(list.result.tools.length, 4);
  assert.deepEqual(
    list.result.tools.map((t) => t.name),
    ['tls_probe_endpoint', 'tls_audit_dns', 'tls_gate_deploy', 'tls_verify_snapshot']
  );
  for (const t of EDGE_TLS_TOOLS) {
    assert.ok(t.title && t.title !== t.name);
    assert.ok(t.annotations && typeof t.annotations.readOnlyHint === 'boolean');
    assert.ok(t.inputSchema && t.outputSchema);
  }

  const snapshot = { host: 'example.com', verdict: 'ALLOW' };
  const minted = mintSnapshotReceipt(snapshot);
  const callRes = await handle({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: {
      name: 'tls_verify_snapshot',
      arguments: {
        receipt: minted.receipt,
        snapshot,
        expectedPublicKeys: [minted.publicKeyHex],
      },
    },
  });
  assert.equal(callRes.result.structuredContent.ok, true);
  assert.equal(callRes.result.structuredContent.trust, 'pinned');
});
