// Pure Node.js Ed25519 receipt signing & verification for live TLS/DNS incident snapshots.
import crypto from 'node:crypto';

export function canonicalJson(val) {
  if (val === null || typeof val !== 'object') return JSON.stringify(val);
  if (Array.isArray(val)) return '[' + val.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(val).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(val[k])).join(',') + '}';
}

export function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

function keypairFromSeedHex(seedHex) {
  if (typeof seedHex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(seedHex)) {
    throw new Error('seedHex must be 64 hex characters');
  }
  const seed = Buffer.from(seedHex, 'hex');
  // PKCS#8 DER prefix for 32-byte Ed25519 private key
  const pkcs8Prefix = Buffer.from('302e020100300506032b657004220420', 'hex');
  const privateKey = crypto.createPrivateKey({
    key: Buffer.concat([pkcs8Prefix, seed]),
    format: 'der',
    type: 'pkcs8',
  });
  const publicKey = crypto.createPublicKey(privateKey);
  return { privateKey, publicKey };
}

function rawPublicKeyHex(publicKey) {
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  return spki.subarray(spki.length - 32).toString('hex');
}

function publicKeyFromHex(pubHex) {
  if (typeof pubHex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(pubHex)) {
    throw new Error('publicKeyHex must be 64 hex characters');
  }
  const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');
  return crypto.createPublicKey({
    key: Buffer.concat([spkiPrefix, Buffer.from(pubHex, 'hex')]),
    format: 'der',
    type: 'spki',
  });
}

export function mintSnapshotReceipt(snapshot, { seedHex = null } = {}) {
  const { privateKey, publicKey } = seedHex
    ? keypairFromSeedHex(seedHex)
    : crypto.generateKeyPairSync('ed25519');
  const publicKeyHex = rawPublicKeyHex(publicKey);
  const fxId = 'fx_' + sha256Hex(publicKeyHex).slice(0, 12);
  const deliverable = canonicalJson(snapshot);
  const deliverableSha256 = sha256Hex(deliverable);
  const statement = {
    spec: 'edge-tls-receipt/1',
    issuedAt: new Date().toISOString(),
    clockStatus: 'unattested',
    fxId,
    publicKeyHex,
    deliverableSha256,
  };
  const statementCanon = canonicalJson(statement);
  const signatureHex = crypto.sign(null, Buffer.from(statementCanon, 'utf8'), privateKey).toString('hex');
  return {
    receipt: { statement, signatureHex },
    deliverable,
    publicKeyHex,
    fxId,
  };
}

export function verifySnapshotReceipt(receipt, { snapshot = null, expectedPublicKeys = null, allowUnpinned = false } = {}) {
  if (!receipt || typeof receipt !== 'object' || !receipt.statement || typeof receipt.signatureHex !== 'string') {
    return { ok: false, outcome: 'rejected_malformed', reason: 'Malformed receipt object' };
  }
  const { statement, signatureHex } = receipt;
  if (statement.spec !== 'edge-tls-receipt/1' || typeof statement.publicKeyHex !== 'string') {
    return { ok: false, outcome: 'rejected_malformed', reason: 'Unsupported receipt spec or missing publicKeyHex' };
  }
  let pubKey;
  try {
    pubKey = publicKeyFromHex(statement.publicKeyHex);
  } catch (e) {
    return { ok: false, outcome: 'verification_failed', reason: e.message };
  }
  const statementCanon = canonicalJson(statement);
  let sigOk = false;
  try {
    sigOk = crypto.verify(null, Buffer.from(statementCanon, 'utf8'), pubKey, Buffer.from(signatureHex, 'hex'));
  } catch {
    sigOk = false;
  }
  if (!sigOk) {
    return { ok: false, outcome: 'verification_failed', deliverable: 'not_checked', reason: 'Ed25519 signature invalid' };
  }

  let deliverableStatus = 'not_checked';
  if (snapshot !== null && snapshot !== undefined) {
    const canon = typeof snapshot === 'string' ? snapshot : canonicalJson(snapshot);
    if (sha256Hex(canon) !== statement.deliverableSha256) {
      return { ok: false, outcome: 'verification_failed', deliverable: 'verification_failed', reason: 'Snapshot digest mismatch' };
    }
    deliverableStatus = 'verified';
  }

  const pinned = Array.isArray(expectedPublicKeys) && expectedPublicKeys.length > 0;
  if (pinned) {
    const allowed = expectedPublicKeys.map((k) => String(k).toLowerCase());
    if (!allowed.includes(statement.publicKeyHex.toLowerCase())) {
      return { ok: false, outcome: 'untrusted_signer', deliverable: deliverableStatus, trust: 'rejected', reason: 'Signer not in expectedPublicKeys' };
    }
    return { ok: true, outcome: 'verified', deliverable: deliverableStatus, trust: 'pinned', fxId: statement.fxId };
  }
  if (allowUnpinned) {
    return { ok: true, outcome: 'verified', deliverable: deliverableStatus, trust: 'unpinned', fxId: statement.fxId };
  }
  return {
    ok: false,
    outcome: 'integrity_only',
    deliverable: deliverableStatus,
    trust: 'unpinned',
    reason: 'Signature valid, but expectedPublicKeys not provided (pass allowUnpinned: true for demos)',
  };
}
