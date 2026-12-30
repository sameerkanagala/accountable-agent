import { b64, payloadOf, supported, toBytes, verify } from './verify.js';

const $ = id => document.getElementById(id);
const el = (tag, props = {}, ...kids) => { const n = Object.assign(document.createElement(tag), props); n.append(...kids.filter(k => k != null)); return n; };
const icon = kind => {
  const NS = 'http://www.w3.org/2000/svg', s = document.createElementNS(NS, 'svg'), p = document.createElementNS(NS, 'path');
  s.setAttribute('viewBox', '0 0 14 14'); s.setAttribute('aria-hidden', 'true');
  p.setAttribute('d', { ok: 'M2 7.5 5.5 11 12 3', fail: 'M3 3l8 8M11 3l-8 8' }[kind] || 'M7 2.5v6M7 11v.6');
  p.setAttribute('fill', 'none'); p.setAttribute('stroke', 'currentColor'); p.setAttribute('stroke-width', '2.2');
  s.append(p); return s;
};
const SAMPLES = ['Can I get a refund on a Classic fare?', 'How much is Boston to Lisbon?', 'Is SK101 on time?', 'What does a second checked bag cost?', 'Do you fly to Mars?'];
const ASK_ABOUT = { refunds: SAMPLES[0], changes: 'How much does it cost to change a Saver ticket?', 'cancel-24h': 'Can I cancel within 24 hours?', bereavement: 'Do you offer bereavement fares?',
  'carry-on': 'How big can my carry-on be?', checked: SAMPLES[3], 'delayed-bags': 'What if my bag is lost or delayed?', 'we-cancel': 'What happens if you cancel my flight?',
  'delay-care': 'Do you pay for a hotel if my flight is delayed overnight?', 'missed-connection': 'What if I miss my connection?', pets: 'Can I bring my dog?', wheelchairs: 'Do you help with wheelchairs?', 'unaccompanied-minors': 'Can my child fly alone?' };

let state, trust, canVerify, open = null, lastEdit = null, due = 0, polling = false;
const kept = [];

async function api(path, body) {
  const res = await fetch(path, body === undefined ? {} : { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(typeof data.detail === 'string' ? data.detail : 'That request was not accepted. Check the text and try again.');
  return data;
}
const fail = e => { $('error').textContent = e.message; };
const save = (name, data) => { const a = el('a', { href: URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })), download: name }); a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000); };

function setState(s, redrawDocs = true) {
  state = s; due = performance.now() + s.index_eta * 1000;
  $('privacy').textContent = `Change any rule. Your edits are visible only to you and disappear after ${s.idle_minutes} minutes without activity.`;
  $('reset').hidden = !s.sandbox;
  if (redrawDocs) drawDocs(); drawLag();
}

function drawLag() {
  const box = $('lag'), b = state.behind; box.hidden = !b.length;
  if (!b.length) return;
  const d = b[0], title = state.docs.find(x => x.doc === d.doc).title;
  const more = b.length > 1 ? ` ${b.length - 1} more ${b.length === 2 ? 'document is' : 'documents are'} waiting too.` : '';
  const now = el('button', { textContent: 'Update search now', onclick: () => api('/api/index-now', {}).then(setState).catch(fail) });
  const q = lastEdit && ASK_ABOUT[lastEdit];
  box.replaceChildren(
    el('p', {}, el('strong', { textContent: `${title} v${d.published} is published. Search still reads v${d.indexed}.` }), more, ' Ask now to see the gap. Real indexing here takes milliseconds, so this demo slows it down.'),
    el('div', { className: 'bar' }, el('i')),
    el('div', { className: 'tools' }, q && el('button', { className: 'primary', textContent: 'Ask about it now', onclick: () => ask(q) }), now));
  tick();
}
function tick() {
  const bar = document.querySelector('.bar i'); if (!bar || !state.behind.length) return;
  const left = Math.max(0, due - performance.now());
  bar.style.width = `${100 - left / state.lag / 10}%`;
  if (left > 0) return requestAnimationFrame(tick);
  if (!polling) { polling = true; setTimeout(() => api('/api/state').then(s => setState(s, !open)).catch(fail).finally(() => { polling = false; }), 250); }
}

function drawDocs() {
  $('docs').replaceChildren(...state.docs.map(d => {
    const late = d.published !== d.indexed;
    const ver = el('p', { className: 'ver' }, `Version ${d.published}, in effect since ${d.effective_from}${d.edited ? ' (your edit)' : ''}. `, late ? el('mark', { textContent: `Search reads v${d.indexed}` }) : null,
      d.upcoming.length ? `Version ${d.upcoming[0].version} starts ${d.upcoming[0].effective_from}.` : null);
    return el('article', { className: 'doc' }, el('h3', { textContent: d.title }), ver, ...d.sections.flatMap(s => {
      const key = `${d.doc}/${s.id}`, isOpen = open === key;
      const head = el('button', { className: 'sec', textContent: s.title, onclick: () => { open = isOpen ? null : key; drawDocs(); if (!isOpen) document.querySelector('.edit textarea').focus(); } });
      head.setAttribute('aria-expanded', isOpen);
      return isOpen ? [head, editor(d, s)] : [head];
    }));
  }));
}
function editor(d, s) {
  const area = el('textarea', { value: s.text, maxLength: state.max_text }); area.setAttribute('aria-label', s.title);
  const msg = el('small', { textContent: `${state.edits_left} edits left` });
  const go = el('button', { className: 'primary', textContent: 'Publish new version', disabled: !state.edits_left });
  go.onclick = async () => {
    go.disabled = true;
    try { const r = await api('/api/edit', { doc: d.doc, section: s.id, text: area.value }); open = null; lastEdit = s.id; setState(r.state); $('lag').scrollIntoView({ block: 'nearest' }); }
    catch (e) { msg.textContent = e.message; go.disabled = false; }
  };
  return el('div', { className: 'edit' }, area, el('div', { className: 'tools' }, go, msg));
}

async function ask(question) {
  question = question.trim(); $('error').textContent = '';
  if (question.length < 2) return fail(new Error('Type a question first.'));
  $('q').value = question;
  const btn = document.querySelector('#ask .primary'); btn.disabled = true;
  try {
    const out = await api('/api/ask', { question, policy: document.querySelector('[name=policy]:checked').value });
    kept.push({ envelope: out.envelope, salt: out.salt, question: out.question });
    $('empty').hidden = true; $('all').hidden = kept.length < 2;
    $('answers').prepend(await ticket(out)); setState(out.state, !open);
    while ($('answers').children.length > 20) $('answers').lastChild.remove();
  } catch (e) { fail(e); } finally { btn.disabled = false; }
}

async function ticket({ envelope, salt }) {
  const r = payloadOf(envelope), root = el('article', { className: 'ticket' }), body = el('div', { className: 'body' }), stub = el('div', { className: 'stub' });
  const text = el('p', { className: 'text', textContent: r.answer.text }), tools = el('div', { className: 'tools' });
  const withheld = r.outcome === 'withheld'; if (withheld) root.classList.add('withheld');
  const src = withheld ? [] : [
    ...r.evidence.sections.map(s => el('li', {}, el('b', { textContent: `${s.document} v${s.leaf.version}` }), `, ${s.leaf.title} `, el('span', { textContent: `(in effect ${s.leaf.effective_from}, similarity ${s.score.toFixed(2)})` }))),
    ...r.evidence.tools.map(t => { const st = payloadOf(t.attestation); return el('li', {}, el('b', { textContent: 'Live data' }), `, ${st.tool === 'get_fares' ? 'fares database' : 'flight status database'} `, el('span', { textContent: `(read at ${new Date(st.observed_at).toLocaleTimeString()})` })); })];

  const draw = async env => {
    if (!canVerify) return stub.replaceChildren(el('p', { className: 'verdict', textContent: 'Not checked here' }), 'This browser can\'t check Ed25519 signatures. Download the receipt and use verify.py.');
    const v = await verify(env, trust), late = v.ok && v.late;
    root.classList.toggle('broken', !v.ok); root.classList.toggle('late', late);
    stub.replaceChildren(el('p', { className: 'verdict', textContent: !v.ok ? 'Proof broken' : late ? 'Genuine, but outdated' : withheld ? 'Withheld, verified' : r.scope === 'sandbox' ? 'Verified, with your edits' : 'Verified' }),
      el('ul', { className: 'checks' }, ...v.checks.map(c => el('li', { className: c.status === 'late' ? 'note' : c.status }, icon(c.status), el('span', {}, c.label, el('small', { textContent: c.detail }))))));
  };
  const tamper = el('button', { textContent: 'Try to alter it' });
  tamper.onclick = () => {
    if (tamper.textContent === 'Restore the answer') { text.textContent = r.answer.text; tamper.textContent = 'Try to alter it'; return draw(envelope); }
    const area = el('textarea', { value: r.answer.text }); area.setAttribute('aria-label', 'Altered answer');
    text.replaceChildren(area); area.focus(); tamper.textContent = 'Restore the answer';
    area.oninput = () => { const fake = structuredClone(r); fake.answer.text = area.value; draw(area.value === r.answer.text ? envelope : { ...envelope, payload: b64(toBytes(JSON.stringify(fake))) }); };
  };
  const more = el('button', { textContent: 'What was signed' }); more.setAttribute('aria-expanded', 'false');
  let panel;
  more.onclick = () => {
    if (panel) { panel.remove(); panel = null; } else { panel = signed(r, salt); root.append(panel); }
    root.classList.toggle('open', !!panel); more.setAttribute('aria-expanded', !!panel);
  };
  tools.append(tamper, more, el('button', { textContent: 'Download receipt', onclick: () => save(`receipt-${r.receipt_id.slice(0, 8)}.json`, { envelope, salt }) }));
  body.append(el('p', { className: 'asked', textContent: r.question.redacted }), text, src.length ? el('ul', { className: 'sources' }, ...src) : null || '', tools);
  root.append(body, stub); await draw(envelope); return root;
}

function signed(r, salt) {
  const p = r.policy.body, idx = payloadOf(r.corpus.index), removed = Object.entries(r.redactor.redacted).map(([k, n]) => `${n} ${k.toLowerCase().replace('_', ' ')}`).join(', ');
  const rows = [
    ['Agent build', `${r.agent.build.version}, ${r.agent.build.sha256.slice(0, 16)}`],
    ['Answered by', r.agent.brain.model || 'offline rules, no language model'],
    ['Policy', `${p.id} v${p.version}: similarity at least ${p.retrieval.min_cosine}, top ${p.retrieval.top_k}, live data under ${p.freshness.max_tool_age_s}s old`],
    ['Gates', r.policy.decisions.map(d => `${d.rule.replaceAll('_', ' ')} ${d.pass ? 'passed' : 'failed'}`).join(', ')],
    ['PII redactor', `${r.redactor.name} ${r.redactor.version}, removed ${removed || 'nothing'}`],
    ['Embedding model', `${r.embedder.name}, ${r.embedder.sha256.slice(0, 16)}`],
    ['Rulebook searched', Object.entries(idx.docs).map(([k, d]) => `${k} v${d.version}`).join(', ')],
    ['Receipt', `number ${r.seq} in your session, ${new Date(r.issued_at).toLocaleString()}`],
    ['Your question', `only a salted hash is signed. Your salt: ${salt}`]];
  return el('details', { open: true }, el('summary', { textContent: 'Signed contents' }), el('dl', {}, ...rows.flatMap(([a, b]) => [el('dt', { textContent: a }), el('dd', { textContent: b })])), el('pre', { textContent: JSON.stringify(r, null, 2), tabIndex: 0 }));
}

$('ask').onsubmit = e => { e.preventDefault(); ask($('q').value); };
$('samples').append(...SAMPLES.map(s => el('button', { type: 'button', textContent: s, onclick: () => ask(s) })));
$('reset').onclick = () => api('/api/reset', {}).then(s => { open = lastEdit = null; setState(s); }).catch(fail);
$('all').onclick = () => save('receipts.json', kept.map(({ envelope, salt }) => ({ envelope, salt })));
try {
  [trust, canVerify] = [await api('/.well-known/proof-agent-trust.json'), await supported()];
  const s = await api('/api/state');
  $('policies').append(...s.policies.map(p => el('label', {}, el('input', { type: 'radio', name: 'policy', value: p.id, checked: p.id === 'hold' }), p.label)));
  setState(s);
} catch (e) { fail(e); }
