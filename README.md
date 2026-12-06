# `@eyeoverthink/edge-tls-mcp` (`v1.0.0`)

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Zero-dependency dual-stack IPv4/IPv6 TLS handshake, certificate-expiry, DNS/CAA preflight, and Ed25519-signed incident receipt MCP server.**

## MCP Tools (4)

| Tool | Purpose |
| :--- | :--- |
| `tls_probe_endpoint` | Probe a live host:port over both IPv4 and IPv6 for TLS protocol/cipher, handshake alerts, cert chain, days remaining, and dual-stack parity |
| `tls_audit_dns` | Resolve `A`, `AAAA`, `CAA`, `CNAME`, and `NS` records to catch ACME CAA blocks or missing IPv6 parity |
| `tls_gate_deploy` | Fail-closed `ALLOW \| WARN \| BLOCK` deploy/incident gate combining TLS + DNS checks with an Ed25519-signed `edge-tls-receipt/1` receipt |
| `tls_verify_snapshot` | Verify signed `edge-tls-receipt/1` receipts offline against snapshot digests and caller-pinned Ed25519 keys |

## Quick Start

```bash
# Run as stdio JSON-RPC 2.0 MCP server
node bin/edge-tls-mcp.js mcp

# CLI commands
node bin/edge-tls-mcp.js probe glama.ai
node bin/edge-tls-mcp.js dns glama.ai
node bin/edge-tls-mcp.js gate glama.ai --out evidence/glama-outage-2026-12-06.json
node bin/edge-tls-mcp.js verify evidence/glama-outage-2026-12-06.json --key <publicKeyHex>
```

## Live Captured Evidence

- `evidence/glama-outage-2026-12-06.json`: Real-time signed dual-stack TLS + DNS snapshot of `glama.ai` (verifying `TLSv1.3`, `Let's Encrypt YE1`, 77 days remaining, IPv4/IPv6 parity, and missing CAA warning).
- `evidence/github-healthy-2026-12-06.json`: Baseline signed snapshot of `github.com`.
