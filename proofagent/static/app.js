import { el, hash, kindList, lineage, openDocument, openPolicy, openRedactor, openRulebook } from './lineage.js';
import { VERSION, b64, bookName, canon, checkRulebook, payloadOf, receiptHash, sha, supported, toBytes, verify } from './verify.js';

const $ = id => document.getElementById(id);
const icon = kind => {
  const NS = 'http://www.w3.org/2000/svg', s = document.createElementNS(NS, 'svg'), p = document.createElementNS(NS, 'path');
  s.setAttribute('viewBox', '0 0 14 14'); s.setAttribute('aria-hidden', 'true');
  p.setAttribute('d', { ok: 'M2 7.5 5.5 11 12 3', fail: 'M3 3l8 8M11 3l-8 8' }[kind] || 'M7 2.5v6M7 11v.6');
  p.setAttribute('fill', 'none'); p.setAttribute('stroke', 'currentColor'); p.setAttribute('stroke-width', '2.2');
  s.append(p); return s;
};
const SAMPLES = ['Can I get a refund on a Classic fare?', 'How much is Boston to Lisbon?', 'Is SK101 on time?', 'What does a second checked bag cost?', 'Do you fly to Mars?'];
let state, trust, canVerify, open = null, lastQuestion = null, due = 0, polling = false;
const kept = [];

async function api(path, body, retried = false) {
  let res;
  try { res = await fetch(path, body === undefined ? {} : { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }); }
  catch { throw new Error('Can\'t reach the demo. Check your connection and try again.'); }
  const data = await res.json().catch(() => ({}));
  if (res.ok) return data;
  if (res.status === 410 && !retried) {
    // The server restarted or the session timed out. Start a new one, then repeat what the visitor asked for.
    setState(await api('/api/state', undefined, true), false);
    return api(path, body, true);
  }
  throw new Error(typeof data.detail === 'string' ? data.detail : res.status >= 500 ? 'The demo is restarting. Try again in half a minute.' : 'That request was not accepted. Check the text and try again.');
}
const fail = e => { $('error').textContent = e.message; };
const save = (name, data) => { const a = el('a', { href: URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })), download: name }); a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000); };

const policyBody = ({ sha256, ...body }) => body;
function setState(s, redrawDocs = true, undone = false) {
  if (state?.sandbox && !s.sandbox && !undone) { $('notice').textContent = 'The demo started a new session, so your earlier changes were undone.'; open = lastQuestion = null; redrawDocs = true; }
  state = s; due = performance.now() + s.index_eta * 1000;
  $('privacy').textContent = `Pick a change and publish it to see what happens while search catches up. Only you will see it, and it disappears after ${s.idle_minutes} minutes without activity. Customers of a real agent couldn\'t do this.`;
  $('reset').hidden = !s.sandbox;
  if (redrawDocs) { drawDocs(); drawChanges(); } drawLag();
}

function drawLag() {
  const box = $('lag'), b = state.behind; box.hidden = !b.length;
  if (!b.length) return;
  const d = b[0], title = state.docs.find(x => x.doc === d.doc).title;
  const more = b.length > 1 ? ` ${b.length - 1} more ${b.length === 2 ? 'document is' : 'documents are'} waiting too.` : '';
  const now = el('button', { textContent: 'Update search now', onclick: () => api('/api/index-now', {}).then(setState).catch(fail) });
  const q = lastQuestion;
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

const titles = () => Object.fromEntries(state.docs.map(d => [d.doc, d.title]));
function drawBook() {
  const b = state.rulebook, st = payloadOf(b.envelope), note = el('p', { className: 'ver', textContent: 'Checking hashes...' });
  $('booklink').textContent = bookName(st);
  const history = el('details', {}, el('summary', { textContent: 'Version history' }),
    el('p', { textContent: 'The rulebook goes up one version each time a new document version takes effect. A released version can never change.' }),
    el('ul', {}, ...b.planned.map(p => el('li', {}, `Planned for ${p.effective_from}: ${p.change}`)),
      ...b.history.map(h => el('li', {}, el('strong', { textContent: `v${h.version}` }), ` ${h.effective_from}, added ${h.change} `, hash(h.root)))));
  const get = el('button', { textContent: 'Download rulebook', onclick: () => save(`rulebook-v${st.version}${st.edit ? `-change${st.edit}` : ''}.json`,
    { envelope: b.envelope, docs: state.docs.map(d => ({ doc: d.doc, title: d.title, version: d.published, effective_from: d.effective_from, sections: d.sections })) }) });
  $('book').replaceChildren(
    el('p', { className: 'bookname' }, el('strong', { textContent: bookName(st) }), ' ', hash(st.root)),
    el('p', { className: 'ver', textContent: st.edit ? `Based on official v${st.version}. Signed with the sandbox key, so it can never pass as official.` : `Official. In effect since ${b.history[0].effective_from}.` }), note, history, el('div', { className: 'tools' }, el('button', { className: 'primary', textContent: 'Open rulebook', onclick: () => openRulebook(st, titles()) }), get));
  if (canVerify) checkRulebook(state.docs, b.envelope, trust).then(() => { note.textContent = 'Every hash below was recomputed here from the text and matches the signature.'; note.classList.add('good'); })
    .catch(e => { note.textContent = `Hash check failed: ${e.message}`; note.classList.add('bad'); });
  else note.textContent = 'This browser can\'t check signatures. Download the rulebook and use verify.py.';
}

function drawDocs() {
  drawBook();
  $('docs').replaceChildren(...state.docs.map(d => {
    const late = d.published !== d.indexed;
    const ver = el('p', { className: 'ver' }, `v${d.published} `, hash(d.sha256), ` in effect since ${d.effective_from}${d.changed ? ' (your change)' : ''}. `, late ? el('mark', { textContent: `Search reads v${d.indexed}` }) : null,
      d.upcoming.length ? el('button', { className: 'link', textContent: `v${d.upcoming[0].version} starts ${d.upcoming[0].effective_from}`, onclick: () => openDocument(d.doc, d.upcoming[0].version, d.upcoming[0].sha256) }) : null);
    const view = quotes => openDocument(d.doc, d.published, d.sha256, [], quotes);
    return el('article', { className: 'doc' }, el('h3', {}, el('button', { className: 'link', textContent: d.title, title: 'Open this document', onclick: () => view([]) })), ver, ...d.sections.map(s => {
      const code = hash(''); sha(s.text).then(h => code.replaceWith(hash(h)));
      return el('button', { className: 'sec', title: 'Open the document at this section', onclick: () => view([s.text]) }, el('span', { textContent: s.title }), code);
    }));
  }));
}

function drawChanges() {
  const left = state.changes_left;
  $('changes').replaceChildren(...state.changes.map(c => {
    const picked = c.options.find(o => open === `${c.id}/${o.id}`);
    const pick = o => el('button', { textContent: `${o.id === 'official' ? 'Back to' : 'Change to'} ${o.label[0].toLowerCase()}${o.label.slice(1)}`, onclick: () => { open = picked === o ? null : `${c.id}/${o.id}`; drawChanges(); } });
    const row = el('article', { className: 'change' }, el('p', {}, el('strong', { textContent: c.label }), ` Now: ${c.now.label}`),
      el('div', { className: 'tools' }, ...c.options.map(o => { const b = pick(o); b.setAttribute('aria-expanded', picked === o); return b; })));
    if (picked) {
      const msg = el('small', { textContent: left ? `You can publish ${left} more ${left === 1 ? 'change' : 'changes'} this visit` : 'You\'ve used all your changes for this visit. Undo them to start again.' });
      const go = el('button', { className: 'primary', textContent: 'Publish this change', disabled: !left });
      go.onclick = async () => {
        go.disabled = true; $('notice').textContent = '';
        try { const r = await api('/api/change', { change: c.id, option: picked.id }); open = null; lastQuestion = c.question; setState(r.state); $('lag').scrollIntoView({ block: 'nearest' }); }
        catch (e) { msg.textContent = e.message; go.disabled = false; }
      };
      row.append(el('div', { className: 'diff' }, el('p', {}, 'Now ', el('del', { textContent: c.now.text })), el('p', {}, 'New ', el('ins', { textContent: picked.text })), el('div', { className: 'tools' }, go, msg)));
    }
    return row;
  }));
}

async function ask(question) {
  question = question.trim(); $('error').textContent = $('notice').textContent = '';
  if (question.length < 2) return fail(new Error('Type a question first.'));
  $('q').value = question;
  const btn = document.querySelector('#ask .primary'); btn.disabled = true; btn.textContent = 'Asking'; $('said').textContent = '';
  try {
    const out = await api('/api/ask', { question, policy: document.querySelector('[name=policy]:checked').value });
    kept.push({ envelope: out.envelope, salt: out.salt, question: out.question });
    $('empty').hidden = true; $('all').hidden = kept.length < 2;
    const made = await ticket(out); for (const t of $('answers').children) t.setLineage(false); $('answers').prepend(made); setState(out.state, !open); arrive(made);
    while ($('answers').children.length > 20) $('answers').lastChild.remove();
  } catch (e) { fail(e); } finally { btn.disabled = false; btn.textContent = 'Ask'; }
}
/** Make sure a new answer is noticed: mark it, announce it, and scroll to it only if it isn't already in view. */
function arrive(made) {
  for (const t of document.querySelectorAll('.ticket.new')) t.classList.remove('new');
  made.classList.add('new'); $('said').textContent = `Answer: ${made.querySelector('.text').textContent}`;
  const { top } = made.getBoundingClientRect();
  if (top < 0 || top > innerHeight * .6) made.scrollIntoView({ block: 'start', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
}

async function ticket({ envelope, salt }) {
  const r = payloadOf(envelope), root = el('article', { className: 'ticket' }), body = el('div', { className: 'body' }), stub = el('div', { className: 'stub' });
  const text = el('p', { className: 'text', textContent: r.answer.text }), tools = el('div', { className: 'tools' });
  const withheld = r.outcome === 'withheld'; if (withheld) root.classList.add('withheld');
  const src = withheld ? [] : [
    ...r.evidence.sections.map(s => el('li', {}, el('button', { className: 'link', textContent: `${s.document} v${s.leaf.version}`, onclick: () => openDocument(s.leaf.doc, s.leaf.version, payloadOf(r.corpus.index).docs[s.leaf.doc].sha256, r.evidence.sections, r.answer.claims.map(c => c.quote).filter(Boolean)) }), `, ${s.leaf.title} `, hash(s.leaf.sha256), ' ', el('span', { textContent: `(in effect ${s.leaf.effective_from}, similarity ${s.score.toFixed(2)})` }))),
    ...r.evidence.tools.map(t => { const st = payloadOf(t.attestation); return el('li', {}, el('b', { textContent: 'Live data' }), `, ${st.tool === 'get_fares' ? 'fares database' : 'flight status database'} `, el('span', { textContent: `(read at ${new Date(st.observed_at).toLocaleTimeString()})` })); })];

  const draw = async env => {
    if (!canVerify) return stub.replaceChildren(el('p', { className: 'verdict', textContent: 'Not checked here' }), 'This browser can\'t check Ed25519 signatures. Download the receipt and use verify.py.');
    const v = await verify(env, trust), late = v.ok && v.late;
    root.classList.toggle('broken', !v.ok); root.classList.toggle('late', late);
    stub.replaceChildren(el('p', { className: 'verdict', textContent: !v.ok ? 'Proof broken' : late ? 'Genuine, but outdated' : withheld ? 'Withheld, verified' : r.scope === 'sandbox' ? 'Verified, with your change' : 'Verified' }),
      el('ul', { className: 'checks' }, ...v.checks.map(c => el('li', { className: c.status === 'late' ? 'note' : c.status }, icon(c.status), el('span', {}, el('button', { className: 'link', textContent: c.label, onclick: () => explain(c.id) }), el('small', { textContent: c.detail }))))));
  };
  const tamper = el('button', { textContent: 'Try to alter it' });
  tamper.onclick = () => {
    if (tamper.textContent === 'Restore the answer') { text.textContent = r.answer.text; tamper.textContent = 'Try to alter it'; return draw(envelope); }
    const area = el('textarea', { value: r.answer.text }); area.setAttribute('aria-label', 'Altered answer');
    text.replaceChildren(area); area.focus(); tamper.textContent = 'Restore the answer';
    area.oninput = () => { const fake = structuredClone(r); fake.answer.text = area.value; draw(area.value === r.answer.text ? envelope : { ...envelope, payload: b64(toBytes(JSON.stringify(fake))) }); };
  };
  const more = el('button', { textContent: 'Explain this proof' }); more.setAttribute('aria-expanded', 'false');
  let panel;
  const toggle = async on => {
    if (on && !panel) root.append(panel = await explanation(envelope, r, salt)); else if (!on && panel) { panel.remove(); panel = null; }
    root.classList.toggle('open', !!panel); more.setAttribute('aria-expanded', !!panel);
  };
  const explain = async id => { await toggle(true); const h = panel.querySelector(`[data-check="${id}"]`); h?.scrollIntoView({ block: 'center' }); h?.focus({ preventScroll: true }); };
  more.onclick = () => toggle(!panel);
  const graph = await lineage(envelope, r, titles(), state.redactor, state.source_url);
  const line = el('button', { textContent: 'Hide lineage' }); line.setAttribute('aria-expanded', 'true');
  root.setLineage = on => { graph.hidden = !on; root.classList.toggle('lined', on); line.textContent = on ? 'Hide lineage' : 'Show lineage'; line.setAttribute('aria-expanded', on); };
  line.onclick = () => root.setLineage(graph.hidden);
  tools.append(line, tamper, more, el('button', { textContent: 'Download receipt', onclick: () => save(`receipt-${r.receipt_id.slice(0, 8)}.json`, { envelope, salt }) }));
  body.append(el('p', { className: 'asked', textContent: r.question.redacted }), text, src.length ? el('ul', { className: 'sources' }, ...src) : null || '', tools);
  root.append(body, stub, graph); root.setLineage(true); await draw(envelope); return root;
}

const STALE = {
  withhold: 'If a rule the answer relies on has a newer version that search can\'t see yet, the answer is held.',
  reread: 'If search is behind, it is brought up to date before answering.',
  serve: 'If search is behind, the agent answers from the older rule and the receipt is marked outdated.' };

async function explanation(env, r, salt) {
  const p = r.policy.body, idx = payloadOf(r.corpus.index), head = payloadOf(r.corpus.head), rel = payloadOf(r.release);
  const tools = r.evidence.tools.map(t => payloadOf(t.attestation)), answered = r.outcome === 'answered';
  const age = st => Math.max(0, (Date.parse(r.issued_at) - Date.parse(st.observed_at)) / 1000).toFixed(1);
  const part = (id, title, means, ...found) => el('section', {}, Object.assign(el('h4', { textContent: title, tabIndex: -1 }), {}), el('p', { textContent: means }), el('ul', {}, ...found.map(f => el('li', {}, ...[f].flat()))));
  const tag = (id, n) => { n.querySelector('h4').dataset.check = id; return n; };
  const behind = r.corpus.behind.map(d => `${state.docs.find(x => x.doc === d.doc)?.title || d.doc} v${d.published} was published but search still had v${d.indexed}`);
  const minCos = r.evidence.sections.length ? Math.min(...r.evidence.sections.map(s => s.score)) : null;
  const best = Math.max(0, ...r.searches.flatMap(q => q.results.map(x => x.score)));

  const checks = [
    tag('receipt', part('', 'Receipt is unaltered', 'The whole receipt is signed. Change any character and the signature stops matching.',
      ['Receipt hash ', hash(await receiptHash(env))], `Number ${r.seq} in your session${r.prev ? ', linked to the one before it by hash' : ''}.`)),
    tag('release', part('', 'Build and policy were approved', 'The build and the policy are separate, and each has its own hash. The release process signs one list containing both. This receipt was compared with that list.',
      ['Agent build ', r.agent.build.version, ' ', hash(r.agent.build.sha256)], [`Policy “${p.label}” v${p.version} `, hash(r.policy.sha256)],
      'The key service signs that list from its own copy of the code, so the agent can\'t approve itself. In production, a build system would sign it.')),
    tag('rulebook', part('', 'Rulebook is signed', 'All the policy documents together form one numbered rulebook, signed as a whole. Its hash covers the text of every section.',
      ['Searched ', bookName(idx), ' ', hash(idx.root)], ['Latest published was ', bookName(head), ' ', hash(head.root)],
      r.scope === 'sandbox' ? 'The version with your change is signed with the sandbox key, so the receipt is marked as not official.' : 'Signed with the official rulebook key.')),
    tag('sources', part('', 'Answer matches its sources', 'Every statement must be backed by an exact quote from a rule or by signed live data, and every figure must appear in its source. This doesn\'t judge whether the best rule was chosen.',
      ...(answered ? r.answer.claims.map(c => { const s = r.evidence.sections.find(x => x.ref === c.evidence); return [`“${c.text}” is from `, ...(s ? [`${s.document} v${s.leaf.version}, ${s.leaf.title} `, hash(s.leaf.sha256)] : ['signed live data'])]; }) : ['Nothing was claimed, so there was nothing to match.']))),
    tag('fresh', part('', 'Freshness policy was followed', 'The policy says how current each kind of source must be. “Followed” means these limits were compared again with the signed evidence, not taken on trust.',
      [el('strong', { textContent: 'Rules: ' }), STALE[p.freshness.on_stale_index]],
      ['What happened: ', behind.length ? `${behind.join('; ')}. ${answered ? (r.evidence.sections.some(s => r.corpus.behind.some(d => d.doc === s.leaf.doc)) ? 'The older rule was used, as this policy allows.' : 'This answer didn\'t rely on it.') : 'The answer was held.'}` : r.corpus.reread ? 'search was behind, so the new version was indexed first.' : 'search had the latest published rulebook.'],
      [el('strong', { textContent: 'Live data: ' }), `must be read at most ${p.freshness.max_tool_age_s} seconds before the answer, or it isn\'t used.`],
      ['What happened: ', tools.length ? tools.map(st => `read ${age(st)} seconds before`).join(', ') + '.' : 'no live data was needed.'])),
    part('', 'Other limits in this policy', 'These come from the same signed policy.',
      `A rule must score at least ${p.retrieval.min_cosine} for similarity to the question. ${minCos !== null ? `The lowest one used scored ${minCos.toFixed(2)}.` : best ? `The closest scored ${best.toFixed(2)}.` : 'No rules were searched.'}`,
      `Each search looks at the ${p.retrieval.top_k} closest sections.`)];

  const rows = [['Receipt', r.schema.split('/').pop(), await receiptHash(env)], ['Answer text', '', r.answer.sha256], ['Your question', '', r.question.commitment],
    [`Rulebook searched`, `v${idx.version}${idx.edit ? ` change ${idx.edit}` : ''}`, idx.root], ['Rulebook published', `v${head.version}${head.edit ? ` change ${head.edit}` : ''}`, head.root],
    ...r.evidence.sections.flatMap(s => [[`${s.document}, whole document`, `v${s.leaf.version}`, idx.docs[s.leaf.doc].sha256], [`${s.leaf.title}, section`, `v${s.leaf.version}`, s.leaf.sha256]]),
    ...await Promise.all(tools.map(async st => ['Live data result', `row ${st.result.row_version ?? st.result.fares?.[0]?.row_version ?? 'none'}`, await sha(canon(st.result))])),
    ['Live data server', `v${rel.components.live_data_server.version}`, rel.components.live_data_server.sha256], ['Policy', `v${r.policy.version}`, r.policy.sha256], ['Agent build', `v${r.agent.build.version}`, r.agent.build.sha256], ['Git commit', '', r.agent.build.commit || 'Not recorded'],
    [r.agent.brain.model ? `Answered by ${r.agent.brain.model}` : 'Answered by offline rules, no language model', `v${r.agent.brain.version}`, r.agent.brain.sha256], ...(r.agent.brain.prompt_sha256 ? [['Model instructions', '', r.agent.brain.prompt_sha256]] : []),
    ['PII redactor', `v${r.redactor.version}`, r.redactor.sha256], [`Embedding model ${r.embedder.name}`, `v${r.embedder.version}`, r.embedder.sha256],
    ['Release approval', rel.schema.split('/').pop(), await receiptHash(r.release)], ['Public keys used to check', trust.schema.split('/').pop(), await sha(canon(trust))]];
  const removed = Object.entries(r.redactor.redacted).map(([k, n]) => `${n} ${k.toLowerCase().replace('_', ' ')}`).join(', ');
  return el('div', { className: 'explain' }, el('h3', { textContent: 'What each check means' }), el('div', { className: 'parts' }, ...checks),
    el('h3', { textContent: 'Every version and hash' }), el('p', { textContent: `Hashes are SHA-256, except the Git commit, which is Git\'s own ID. Checked in this page by verifier v${VERSION}.` }),
    el('div', { className: 'scroll' }, el('table', {}, el('thead', {}, el('tr', {}, ...['Item', 'Version', 'Hash'].map(t => el('th', { textContent: t, scope: 'col' })))), el('tbody', {}, ...rows.map(([a, v, h]) => el('tr', {}, el('td', { textContent: a }), el('td', { textContent: v }), el('td', {}, el('code', { textContent: h }))))))),
    el('p', { textContent: `Your question is signed only as a salted hash. Your salt is ${salt}. The redactor removed ${removed || 'nothing'}.` }),
    el('details', {}, el('summary', { textContent: 'Full receipt as JSON' }), el('pre', { textContent: JSON.stringify(r, null, 2), tabIndex: 0 })));
}

// About and How it works share the page with the assistant, so opening one never loses an answer.
const TITLE = document.title, VIEWS = ['how-it-works', 'about'];
let showing = null;
function route() {
  const name = location.hash.slice(1), view = VIEWS.includes(name) ? name : null;
  $('assistant').hidden = $('intro').hidden = !!view;
  for (const v of VIEWS) $(`view-${v}`).hidden = v !== view;
  for (const a of document.querySelectorAll('nav a')) { if (a.hash === `#${view}`) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); }
  document.title = view ? `${$(`view-${view}`).querySelector('h2').textContent} | ${TITLE}` : TITLE;
  if (view) { scrollTo(0, 0); $(`view-${view}`).querySelector('h2').focus({ preventScroll: true }); }
  else if (name && showing) document.getElementById(name)?.scrollIntoView();
  else if (showing) scrollTo(0, 0);
  showing = view;
}
addEventListener('hashchange', route); route();
$('kinds').append(...kindList());
for (const b of document.querySelectorAll('[data-go]')) b.onclick = () => { location.hash = b.dataset.go; };
for (const b of document.querySelectorAll('[data-ask]')) b.onclick = () => { location.hash = ''; ask(b.dataset.ask); };

$('ask').onsubmit = e => { e.preventDefault(); ask($('q').value); };
$('samples').append(...SAMPLES.map(s => el('button', { type: 'button', textContent: s, onclick: () => ask(s) })));
$('reset').onclick = () => api('/api/reset', {}).then(s => { open = lastQuestion = null; setState(s, true, true); }).catch(fail);
$('all').onclick = () => save('receipts.json', kept.map(({ envelope, salt }) => ({ envelope, salt })));
try {
  [trust, canVerify] = [await api('/.well-known/proof-agent-trust.json'), await supported()];
  const s = await api('/api/state');
  $('piinote').append('Please don\'t enter real personal details. Common ones are removed before anything else happens. ',
    el('button', { type: 'button', className: 'link', textContent: `See what redactor v${s.redactor.version} catches`, onclick: () => openRedactor(s.redactor) }), ' ', hash(s.redactor.sha256));
  // The options are released together. If one ever moves ahead, show each version beside its option instead.
  const oneVersion = new Set(s.policies.map(p => p.version)).size === 1;
  if (oneVersion) $('policyname').textContent = `Freshness policy v${s.policies[0].version}`;
  $('policies').append(...s.policies.map(p => el('label', {}, el('input', { type: 'radio', name: 'policy', value: p.id, checked: p.id === 'hold' }),
    el('span', {}, el('strong', { textContent: p.label }), oneVersion ? ' ' : ` v${p.version} `, hash(p.sha256), el('small', {}, p.summary + ' ', el('button', { type: 'button', className: 'link', textContent: 'Read the policy', onclick: e => { e.preventDefault(); openPolicy(policyBody(p), p.sha256); } }))))));
  document.querySelector('[data-fill=lag]').textContent = s.lag;
  document.querySelector('[data-fill=idle]').textContent = s.idle_minutes;
  $('aboutpii').onclick = () => openRedactor(s.redactor);
  if (s.source_url) { $('sourcelink').href = s.source_url; $('source').hidden = false; }
  $('livelimit').textContent = s.policies[0].freshness.max_tool_age_s;
  setState(s);
} catch (e) { fail(e); }
