// Zero-dependency dual-stack IPv4/IPv6 TLS handshake, cert-expiry, and DNS/CAA preflight auditor.
import tls from 'node:tls';
import dns from 'node:dns/promises';
import net from 'node:net';
import { mintSnapshotReceipt } from './receipt.js';

function sanitizeHost(raw) {
  let h = String(raw ?? '').trim().toLowerCase();
  if (h.startsWith('https://')) h = h.slice(8);
  else if (h.startsWith('http://')) h = h.slice(7);
  const slash = h.indexOf('/');
  if (slash !== -1) h = h.slice(0, slash);
  const colon = h.lastIndexOf(':');
  if (colon !== -1 && !h.includes(']')) h = h.slice(0, colon);
  if (!h || h.length > 253 || /[^a-z0-9.\-:\[\]]/.test(h)) {
    throw new Error('Invalid hostname');
  }
  return h;
}

function parseSingleTlsProbe({ host, ip, family, port, servername, timeoutMs }) {
  return new Promise((resolve) => {
    const started = Date.now();
    let settled = false;
    const done = (result) => {
      if (settled) return;
      settled = true;
      resolve({ ip, family, port, latencyMs: Date.now() - started, ...result });
    };

    const socket = tls.connect({
      host: ip,
      port,
      servername,
      rejectUnauthorized: false, // inspect cert & capture authorizationError explicitly
      timeout: timeoutMs,
    });

    const timer = setTimeout(() => {
      socket.destroy();
      done({
        ok: false,
        verdict: 'BLOCK',
        errorCode: 'ETIMEDOUT',
        errorMessage: `TLS handshake timed out after ${timeoutMs}ms`,
      });
    }, timeoutMs);

    socket.once('secureConnect', () => {
      clearTimeout(timer);
      const protocol = socket.getProtocol();
      const cipher = socket.getCipher();
      const alpnProtocol = socket.alpnProtocol || null;
      const authorized = socket.authorized;
      const authorizationError = socket.authorizationError || null;
      const cert = socket.getPeerCertificate(false);
      socket.end();

      let validFrom = null;
      let validTo = null;
      let daysRemaining = null;
      if (cert && cert.valid_to) {
        validFrom = cert.valid_from || null;
        validTo = cert.valid_to;
        const msLeft = Date.parse(cert.valid_to) - Date.now();
        daysRemaining = Number.isFinite(msLeft) ? Math.floor(msLeft / 86400000) : null;
      }

      const sanList = cert?.subjectaltname
        ? cert.subjectaltname.split(',').map((s) => s.trim()).filter(Boolean)
        : [];

      const ok = Boolean(authorized && (daysRemaining === null || daysRemaining > 0));
      done({
        ok,
        verdict: ok ? 'ALLOW' : 'BLOCK',
        protocol,
        cipher: cipher?.name || null,
        alpnProtocol,
        authorized,
        authorizationError,
        certificate: cert && Object.keys(cert).length > 0 ? {
          subjectCN: cert.subject?.CN || null,
          issuerCN: cert.issuer?.CN || null,
          issuerO: cert.issuer?.O || null,
          validFrom,
          validTo,
          daysRemaining,
          fingerprint256: cert.fingerprint256 || null,
          sanCount: sanList.length,
        } : null,
      });
    });

    socket.once('error', (err) => {
      clearTimeout(timer);
      done({
        ok: false,
        verdict: 'BLOCK',
        errorCode: err.code || 'TLS_HANDSHAKE_ERROR',
        errorMessage: err.message || String(err),
      });
    });
  });
}

export async function probeEndpoint({ host, port = 443, timeoutMs = 8000 } = {}) {
  const cleanHost = sanitizeHost(host);
  const p = Number.isInteger(port) && port >= 1 && port <= 65535 ? port : 443;
  const t = Number.isInteger(timeoutMs) && timeoutMs >= 500 && timeoutMs <= 30000 ? timeoutMs : 8000;

  let ipv4 = [];
  let ipv6 = [];
  if (net.isIPv4(cleanHost)) {
    ipv4 = [cleanHost];
  } else if (net.isIPv6(cleanHost)) {
    ipv6 = [cleanHost];
  } else {
    const [r4, r6] = await Promise.allSettled([dns.resolve4(cleanHost), dns.resolve6(cleanHost)]);
    if (r4.status === 'fulfilled') ipv4 = r4.value;
    if (r6.status === 'fulfilled') ipv6 = r6.value;
  }

  const targets = [];
  if (ipv4[0]) targets.push({ ip: ipv4[0], family: 4 });
  if (ipv6[0]) targets.push({ ip: ipv6[0], family: 6 });

  if (targets.length === 0) {
    return {
      ok: false,
      verdict: 'BLOCK',
      host: cleanHost,
      port: p,
      capturedAt: new Date().toISOString(),
      dns: { ipv4: [], ipv6: [] },
      parity: 'unresolved',
      probes: [],
      reasons: ['DNS resolution returned no A or AAAA records'],
    };
  }

  const probes = await Promise.all(
    targets.map(({ ip, family }) =>
      parseSingleTlsProbe({
        host: cleanHost,
        ip,
        family,
        port: p,
        servername: net.isIP(cleanHost) ? undefined : cleanHost,
        timeoutMs: t,
      })
    )
  );

  const v4 = probes.find((x) => x.family === 4) || null;
  const v6 = probes.find((x) => x.family === 6) || null;

  let parity = 'single_stack';
  if (v4 && v6) {
    parity = v4.ok === v6.ok ? 'match' : 'mismatch';
  } else if (v4) {
    parity = 'ipv4_only';
  } else if (v6) {
    parity = 'ipv6_only';
  }

  const reasons = [];
  for (const pr of probes) {
    if (!pr.ok) {
      reasons.push(`IPv${pr.family} (${pr.ip}) failed: ${pr.errorCode || pr.authorizationError || 'untrusted'}`);
    }
  }
  if (parity === 'mismatch') {
    reasons.push('Dual-stack IPv4/IPv6 TLS parity mismatch');
  }

  const allOk = probes.every((x) => x.ok);
  return {
    ok: allOk,
    verdict: allOk ? 'ALLOW' : 'BLOCK',
    host: cleanHost,
    port: p,
    capturedAt: new Date().toISOString(),
    dns: { ipv4, ipv6 },
    parity,
    probes,
    reasons,
  };
}

export async function auditDns({ host } = {}) {
  const cleanHost = sanitizeHost(host);
  const [a, aaaa, caa, cname, ns] = await Promise.allSettled([
    dns.resolve4(cleanHost),
    dns.resolve6(cleanHost),
    dns.resolveCaa(cleanHost),
    dns.resolveCname(cleanHost),
    dns.resolveNs(cleanHost),
  ]);

  const records = {
    A: a.status === 'fulfilled' ? a.value : [],
    AAAA: aaaa.status === 'fulfilled' ? aaaa.value : [],
    CAA: caa.status === 'fulfilled' ? caa.value : [],
    CNAME: cname.status === 'fulfilled' ? cname.value : [],
    NS: ns.status === 'fulfilled' ? ns.value : [],
  };

  const warnings = [];
  const blockers = [];
  if (records.A.length === 0 && records.AAAA.length === 0 && records.CNAME.length === 0) {
    blockers.push('No A, AAAA, or CNAME records resolved');
  }
  if (records.A.length > 0 && records.AAAA.length === 0) {
    warnings.push('No AAAA (IPv6) record published');
  }
  if (records.CAA.length === 0) {
    warnings.push('No CAA record restricts certificate issuers (ACME unrestricted)');
  }

  const verdict = blockers.length > 0 ? 'BLOCK' : (warnings.length > 0 ? 'WARN' : 'ALLOW');
  return {
    ok: blockers.length === 0,
    verdict,
    host: cleanHost,
    capturedAt: new Date().toISOString(),
    records,
    warnings,
    blockers,
  };
}

export async function gateDeploy({
  host,
  port = 443,
  minDaysRemaining = 14,
  requireIpv6Parity = false,
  requireTls13 = false,
  timeoutMs = 8000,
  seedHex = null,
} = {}) {
  const [tlsProbe, dnsAudit] = await Promise.all([
    probeEndpoint({ host, port, timeoutMs }),
    auditDns({ host }),
  ]);

  const blockers = [...tlsProbe.reasons, ...dnsAudit.blockers];
  const warnings = [...dnsAudit.warnings];

  for (const pr of tlsProbe.probes) {
    const days = pr.certificate?.daysRemaining;
    if (typeof days === 'number' && days < minDaysRemaining) {
      blockers.push(`IPv${pr.family} certificate expires in ${days} day(s) (< ${minDaysRemaining}d threshold)`);
    }
    if (requireTls13 && pr.ok && pr.protocol !== 'TLSv1.3') {
      blockers.push(`IPv${pr.family} negotiated ${pr.protocol} (TLSv1.3 required)`);
    }
  }
  if (requireIpv6Parity && tlsProbe.parity !== 'match') {
    blockers.push(`Dual-stack IPv6 parity required (observed: ${tlsProbe.parity})`);
  }

  const verdict = blockers.length > 0 ? 'BLOCK' : (warnings.length > 0 ? 'WARN' : 'ALLOW');
  const snapshot = {
    host: tlsProbe.host,
    port: tlsProbe.port,
    verdict,
    policy: { minDaysRemaining, requireIpv6Parity, requireTls13 },
    tlsProbe,
    dnsAudit,
    blockers,
    warnings,
  };

  const minted = mintSnapshotReceipt(snapshot, { seedHex });
  return {
    ok: verdict !== 'BLOCK',
    verdict,
    host: tlsProbe.host,
    port: tlsProbe.port,
    blockers,
    warnings,
    snapshot,
    receipt: minted.receipt,
    publicKeyHex: minted.publicKeyHex,
    fxId: minted.fxId,
  };
}
