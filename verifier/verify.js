// BTCWHALE receipt verification — exact mirror of ../pq_receipts.py.
// Runs fully client-side. No network, no wallet, no tracking, public key only.
import { ml_dsa44 } from './vendor/noble-post-quantum/ml-dsa.js';
import { sha256 } from './vendor/noble-hashes/sha2.js';

export const ALG = 'ML-DSA-44';
export const CONTEXT = new TextEncoder().encode('btcwhale-pq-receipt-v1');
export const DOMAIN = new TextEncoder().encode('BTCWHALE-PQ-RECEIPT-V1\n');
export const GENESIS = '0'.repeat(64);
const KIND = 'btcwhale-pq-receipt';
const DATA_FIELDS = new Set(['date','event','count','category','city','merkle_root','fingerprint']);
const HEX64 = /^[0-9a-f]{64}$/, DATE = /^\d{4}-\d{2}-\d{2}$/, SLUG = /^[a-z0-9][a-z0-9-]{0,63}$/;

export function canonical(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string')
    return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new Error('floats and unsafe integers are not allowed in receipts');
    return String(value);
  }
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (typeof value === 'object')
    return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
  throw new Error('unsupported value in receipt');
}
const hex = b => [...b].map(x => x.toString(16).padStart(2,'0')).join('');
export const sha256Hex = b => hex(sha256(b));
export function b64decode(s) {
  if (typeof s !== 'string') throw new Error('expected base64 string');
  const bin = atob(s); return Uint8Array.from(bin, c => c.charCodeAt(0));
}
const equal = (a,b) => a.length === b.length && a.every((x,i) => x === b[i]);
const concat = (a,b) => { const o = new Uint8Array(a.length+b.length); o.set(a); o.set(b,a.length); return o; };

function validateData(data) {
  if (!data || typeof data !== 'object' || Array.isArray(data) || !Object.keys(data).length)
    throw new Error('data must be a non-empty object');
  const bad = Object.keys(data).filter(k => !DATA_FIELDS.has(k));
  if (bad.length) throw new Error(`fields not in aggregate allowlist: ${bad.sort().join(', ')}`);
  if ('date' in data && !DATE.test(String(data.date))) throw new Error('date must be YYYY-MM-DD');
  if ('count' in data && (!Number.isSafeInteger(data.count) || data.count < 0))
    throw new Error('count must be a non-negative integer');
  for (const f of ['event','category'])
    if (f in data && !SLUG.test(String(data[f]))) throw new Error(`${f} must be a lowercase slug`);
  for (const f of ['merkle_root','fingerprint'])
    if (f in data && !HEX64.test(String(data[f]))) throw new Error(`${f} must be 64 lowercase hex`);
  if ('city' in data && (typeof data.city !== 'string' || !data.city || data.city.length > 60))
    throw new Error('city must be a short string');
}

export function verifyReceipt(receipt, pinnedPublicKeyB64) {
  const errors = [];
  try {
    const payload = receipt.payload;
    if (!payload || payload.v !== 1 || payload.kind !== KIND) errors.push('not a v1 btcwhale-pq-receipt');
    if (receipt.alg !== ALG) errors.push('alg is not ML-DSA-44');
    validateData(payload.data);
    const body = new TextEncoder().encode(canonical(payload));
    if (sha256Hex(body) !== receipt.hash) errors.push('hash mismatch — receipt altered');
    const pub = b64decode(receipt.public_key_b64);
    if (pinnedPublicKeyB64 && !equal(pub, b64decode(pinnedPublicKeyB64)))
      errors.push('public key does not match the pinned key');
    if (sha256Hex(pub).slice(0,16) !== receipt.key_id) errors.push('key_id mismatch');
    let valid = false;
    try { valid = ml_dsa44.verify(b64decode(receipt.signature_b64), concat(DOMAIN, body), pub, { context: CONTEXT }); }
    catch { valid = false; }
    if (!valid) errors.push('ML-DSA-44 signature invalid');
  } catch (e) { errors.push(`malformed receipt: ${e.message}`); }
  return { ok: errors.length === 0, errors, hash: receipt?.hash ?? null, seq: receipt?.payload?.seq ?? null };
}

export function verifyChain(receipts, pinnedPublicKeyB64) {
  if (!Array.isArray(receipts) || !receipts.length)
    return { ok:false, errors:['chain must be a non-empty array'], length:0, head:null };
  const errors = []; let prev = GENESIS;
  receipts.forEach((r,i) => {
    const v = verifyReceipt(r, pinnedPublicKeyB64);
    v.errors.forEach(e => errors.push(`seq ${i}: ${e}`));
    if (r?.payload?.seq !== i) errors.push(`seq ${i}: payload seq is ${r?.payload?.seq}`);
    if (r?.payload?.prev !== prev) errors.push(`seq ${i}: prev link broken`);
    prev = r?.hash;
  });
  return { ok: errors.length === 0, errors, length: receipts.length, head: prev ?? null };
}
