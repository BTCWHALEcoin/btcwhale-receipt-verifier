import assert from 'node:assert/strict';
import { canonical, verifyReceipt, verifyChain } from './verify.js';
import { PINNED_PUBLIC_KEY, SAMPLE_CHAIN } from './data.js';
const pub = PINNED_PUBLIC_KEY.public_key_b64;
const clone = x => JSON.parse(JSON.stringify(x));
let n = 0; const ok = (name, fn) => { fn(); console.log(`ok ${++n} - ${name}`); };

ok('canonical JSON is key-sorted, whitespace-free', () =>
  assert.equal(canonical({b:1,a:{d:2,c:'x'}}), '{"a":{"c":"x","d":2},"b":1}'));
ok('sample receipt 0 verifies against pinned key (Python-signed, JS-verified)', () =>
  assert.deepEqual(verifyReceipt(SAMPLE_CHAIN[0], pub).errors, []));
ok('sample chain of 2 verifies, head matches', () => {
  const r = verifyChain(SAMPLE_CHAIN, pub);
  assert.equal(r.ok, true); assert.equal(r.length, 2);
  assert.equal(r.head, '96f134b1fafdbda7cd2ef16f63f1c7ca551646a617f101a9d5dab2b2eac6dbbe');
});
ok('tamper demo: count changed fails hash + signature', () => {
  const t = clone(SAMPLE_CHAIN); t[1].payload.data.count = 999;
  const r = verifyChain(t, pub); assert.equal(r.ok, false);
  assert.ok(r.errors.some(e => e.includes('hash mismatch')));
  assert.ok(r.errors.some(e => e.includes('signature invalid')));
});
ok('tampered signature fails', () => {
  const t = clone(SAMPLE_CHAIN[0]);
  t.signature_b64 = (t.signature_b64[0] === 'A' ? 'B' : 'A') + t.signature_b64.slice(1);
  assert.equal(verifyReceipt(t, pub).ok, false);
});
ok('wrong pinned key fails', () => {
  const other = Buffer.alloc(1312, 7).toString('base64');
  assert.ok(verifyReceipt(SAMPLE_CHAIN[0], other).errors.some(e => e.includes('pinned')));
});
ok('broken chain: reorder fails', () =>
  assert.equal(verifyChain([SAMPLE_CHAIN[1], SAMPLE_CHAIN[0]], pub).ok, false));
ok('identifier field rejected by allowlist', () => {
  const t = clone(SAMPLE_CHAIN[0]); t.payload.data.permit_number = 'X';
  assert.ok(verifyReceipt(t, pub).errors.some(e => e.includes('allowlist')));
});
ok('malformed input fails cleanly', () => {
  assert.equal(verifyReceipt({}, pub).ok, false);
  assert.equal(verifyChain([], pub).ok, false);
});
console.log(`\n${n}/${n} tests passed`);
