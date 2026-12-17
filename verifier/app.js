import { verifyReceipt, verifyChain } from './verify.js';
import { PINNED_PUBLIC_KEY, SAMPLE_CHAIN } from './data.js';

const pub = PINNED_PUBLIC_KEY.public_key_b64;
const $ = id => document.getElementById(id);
$('keyid').textContent = PINNED_PUBLIC_KEY.key_id;
const esc = s => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

function show(title, r, extra = '') {
  const el = $('result');
  el.className = r.ok ? 'ok' : 'bad';
  el.innerHTML =
    `<div class="verdict">${r.ok ? '✓ VALID' : '✗ INVALID'}</div>` +
    `<p>${esc(title)}</p>` +
    (r.ok && r.head ? `<p class="muted">Chain of ${r.length} · head<br><span class="mono">${esc(r.head)}</span></p>` : '') +
    (r.ok && r.hash && !r.head ? `<p class="muted">Receipt seq ${esc(r.seq)} · hash<br><span class="mono">${esc(r.hash)}</span></p>` : '') +
    (r.errors?.length ? '<ul>' + r.errors.map(e => `<li>${esc(e)}</li>`).join('') + '</ul>' : '') +
    extra;
  el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

$('verify-sample').onclick = () =>
  show('Sample chain checked against the pinned ML-DSA-44 public key.', verifyChain(SAMPLE_CHAIN, pub));

$('tamper').onclick = () => {
  const t = JSON.parse(JSON.stringify(SAMPLE_CHAIN));
  t[1].payload.data.count = 999; // one number changed, signature untouched
  show('Tamper demo: receipt 1 count changed to 999. The math catches it.', verifyChain(t, pub));
};

if (new URLSearchParams(location.search).has('verify')) $('verify-sample').click();

$('load-sample').onclick = () => { $('paste').value = JSON.stringify(SAMPLE_CHAIN, null, 2); };

$('verify-paste').onclick = () => {
  let data;
  try { data = JSON.parse($('paste').value); }
  catch (e) { return show('That is not valid JSON.', { ok:false, errors:[e.message] }); }
  show(Array.isArray(data) ? 'Pasted chain checked against the pinned key.' : 'Pasted receipt checked against the pinned key.',
       Array.isArray(data) ? verifyChain(data, pub) : verifyReceipt(data, pub));
};
