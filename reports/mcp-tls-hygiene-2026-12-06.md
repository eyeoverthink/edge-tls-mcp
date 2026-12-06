# AI & MCP Ecosystem TLS/DNS Hygiene Scorecard

- **Captured At:** `2026-12-06T10:00:44.833Z`
- **Hosts Audited:** `12` (ALLOW: **4** · WARN: **8** · BLOCK: **0**)
- **Missing DNS CAA Records:** **5/12**
- **IPv4-Only (No AAAA Parity):** **5/12**
- **Signed Receipt:** `fx_3c459fc49ec7` · SHA-256 `9024dc1986cfc89d...`

| Host | Verdict | TLS | Cert Days | Parity | CAA | Notes |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `glama.ai` | **WARN** | `TLSv1.3` | 77d | `match` | 0 | No CAA record restricts certificate issuers (ACME unrestricted) |
| `registry.modelcontextprotocol.io` | **WARN** | `TLSv1.3` | 89d | `ipv4_only` | 0 | No AAAA (IPv6) record published; No CAA record restricts certificate issuers (ACME unrestricted) |
| `smithery.ai` | **WARN** | `TLSv1.3` | 53d | `ipv4_only` | 0 | No AAAA (IPv6) record published; No CAA record restricts certificate issuers (ACME unrestricted) |
| `mcp.so` | **WARN** | `TLSv1.3` | 72d | `match` | 0 | No CAA record restricts certificate issuers (ACME unrestricted) |
| `lobehub.com` | **ALLOW** | `TLSv1.3` | 88d | `match` | 10 | Clean |
| `github.com` | **WARN** | `TLSv1.3` | 52d | `ipv4_only` | 7 | No AAAA (IPv6) record published |
| `npmjs.org` | **ALLOW** | `TLSv1.2` | 45d | `match` | 10 | Clean |
| `cloudflare.com` | **ALLOW** | `TLSv1.3` | 57d | `match` | 11 | Clean |
| `anthropic.com` | **ALLOW** | `TLSv1.3` | 57d | `match` | 20 | Clean |
| `openai.com` | **WARN** | `TLSv1.3` | 67d | `ipv4_only` | 11 | No AAAA (IPv6) record published |
| `huggingface.co` | **WARN** | `TLSv1.3` | 83d | `match` | 0 | No CAA record restricts certificate issuers (ACME unrestricted) |
| `vercel.com` | **WARN** | `TLSv1.3` | 80d | `ipv4_only` | 4 | No AAAA (IPv6) record published |
