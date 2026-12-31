// The lineage graph, and the documents behind it. Everything here is read from the signed receipt.
import { bookName, canon, docHash, payloadOf, receiptHash, sha, short } from './verify.js';

export const el = (tag, props = {}, ...kids) => { const n = Object.assign(document.createElement(tag), props); n.append(...kids.filter(k => k != null)); return n; };
export const hash = h => el('code', { className: 'hash', textContent: short(h), title: `sha256 ${h}` });
const SVG = 'http://www.w3.org/2000/svg';
const nice = d => new Date(`${d}T00:00:00Z`).toLocaleDateString(undefined, { dateStyle: 'long', timeZone: 'UTC' });

// ---- documents --------------------------------------------------------------
const sheet = document.getElementById('sheet');
sheet.addEventListener('click', e => { if (e.target === sheet) sheet.close(); });

function show(title, facts, body, fullHash, note, good = true) {
  const page = el('article', { className: 'page' },
    el('header', {}, el('p', { className: 'brand', textContent: 'Skylark Air' }), el('h2', { textContent: title, tabIndex: -1 }),
      el('dl', {}, ...facts.flatMap(([k, v]) => [el('dt', { textContent: k }), el('dd', {}, v)]))),
    ...body,
    el('footer', {}, note && el('p', { className: good ? 'good' : 'bad', textContent: note }), fullHash && el('p', {}, 'SHA-256 ', el('code', { textContent: fullHash })), el('p', { textContent: 'Demo document. Skylark Air is fictional.' })));
  sheet.replaceChildren(el('div', { className: 'sheetbar' }, el('button', { textContent: 'Print or save as PDF', onclick: () => print() }), el('button', { textContent: 'Close', onclick: () => sheet.close() })), page);
  if (!sheet.open) sheet.showModal();
  sheet.scrollTop = 0; page.querySelector('h2').focus({ preventScroll: true });
  page.querySelector('mark')?.scrollIntoView({ block: 'center' });
}

const passage = (text, quotes) => {
  let parts = [text];
  for (const q of quotes) parts = parts.flatMap(p => { if (typeof p !== 'string' || !p.includes(q)) return [p]; const i = p.indexOf(q); return [p.slice(0, i), el('mark', { textContent: q }), p.slice(i + q.length)]; });
  return el('p', {}, ...parts.filter(p => p !== ''));
};

/** Open one document version. `want` is the hash a signed rulebook gives it; `cited` holds the receipt's own copy of cited sections. */
export async function openDocument(doc, version, want, cited = [], quotes = []) {
  let d = null, got = null;
  try { const res = await fetch(`/api/document/${encodeURIComponent(doc)}/${version}`); if (res.ok) { d = await res.json(); got = await docHash(d); } } catch { /* fall back to the receipt */ }
  if (d && got === want) {
    return show(d.title, [['Version', `${d.version}${d.official ? '' : ' (your edit)'}`], ['In effect', `${d.planned ? 'from' : 'since'} ${nice(d.effective_from)}`], ['Status', d.official ? d.planned ? 'Planned, not in effect yet' : 'Official' : 'Private demo copy, not official']],
      d.sections.map((s, i) => el('section', {}, el('h3', { textContent: `${i + 1}. ${s.title}` }), passage(s.text, quotes))),
      want, d.planned ? 'Published ahead of time. It joins the signed rulebook on its start date.' : 'This text was hashed just now and matches the signed rulebook.');
  }
  const mine = cited.filter(s => s.leaf.doc === doc);
  show(mine[0]?.document || doc, [['Version', String(version)]], mine.map(s => el('section', {}, el('h3', { textContent: s.leaf.title }), passage(s.text, quotes))), want,
    'The full document is no longer on the server, because edited copies are temporary. This is the signed copy of the cited section kept in the receipt.', !!mine.length);
}

export function openRulebook(st, titles, cited = [], quotes = [], current = true) {
  show('Conditions and customer policies', [['Rulebook', bookName(st)], ['Status', st.edit ? 'Private demo copy, not official' : 'Official'], ['Documents', String(Object.keys(st.docs).length)]],
    [el('p', { textContent: `These documents together are ${bookName(st)}. One signature covers all of them, so changing a word in any document changes the hash of the whole rulebook.` }),
      el('ol', { className: 'toc' }, ...Object.entries(st.docs).map(([k, d]) => el('li', {}, el('button', { className: 'link', textContent: titles[k] || k, onclick: () => openDocument(k, d.version, d.sha256, cited, quotes) }), ` version ${d.version} `, hash(d.sha256))))],
    st.root, current ? null : 'This is the version search used for this answer. A newer one had already been published.');
}

const STALE = {
  withhold: 'If a rule the answer relies on has a newer version that search cannot see yet, the agent does not answer. It says which version is missing.',
  reread: 'If search is behind the published rulebook, the agent brings it up to date first and then answers from the newest rules.',
  serve: 'If search is behind the published rulebook, the agent may answer from the older rules. The receipt is then marked as outdated.' };
export function openPolicy(p, h) {
  const sec = (n, t, x) => el('section', {}, el('h3', { textContent: `${n}. ${t}` }), el('p', { textContent: x }));
  show('Freshness and answer policy', [['Option', p.label], ['Version', String(p.version)], ['Applies to', 'Every answer the agent gives under this option']], [
    sec(1, 'Rules must be current', `A rule counts as current when search is reading the latest published version of its document. ${STALE[p.freshness.on_stale_index]}`),
    sec(2, 'Live data must be recent', `Fares and flight status must be read no more than ${p.freshness.max_tool_age_s} seconds before the answer is signed. Older results are not used.`),
    sec(3, 'A source must be relevant', `The agent looks at the ${p.retrieval.top_k} rules closest to the question. It may only use one with a similarity score of at least ${p.retrieval.min_cosine.toFixed(2)}, on a scale where 1 is identical.`),
    sec(4, 'Every statement needs evidence', [p.grounding.quotes_must_match && 'Each statement about a rule must carry an exact quote from it.', p.grounding.numbers_must_match && 'Every figure must appear in the source it cites.', 'If anything is missing, the agent does not answer.'].filter(Boolean).join(' ')),
    el('details', {}, el('summary', { textContent: 'The exact settings, as hashed' }), el('pre', { textContent: JSON.stringify(p, null, 2), tabIndex: 0 }))],
    h, 'Written from the exact settings this hash covers.');
}
export function openRedactor(d) {
  const table = (rows, last) => el('table', {}, el('thead', {}, el('tr', {}, ...['Kind', 'If you type', last].map(t => el('th', { textContent: t, scope: 'col' })))),
    el('tbody', {}, ...rows.map(x => el('tr', {}, el('td', { textContent: x.kind }), el('td', { textContent: x.example }), el('td', { textContent: x.result })))));
  show('PII redactor', [['Version', d.version], ['Method', 'Pattern matching, not an AI classifier'], ['Runs', 'Before search, any AI model, logging or signing']], [
    el('section', {}, el('h3', { textContent: `1. What version ${d.version} catches` }), table(d.catches, 'The agent sees')),
    el('section', {}, el('h3', { textContent: '2. What it misses' }), el('p', { textContent: 'It looks for text with a recognisable shape, so anything without one gets through. These are examples, not a full list.' }), table(d.misses, 'The agent sees')),
    el('section', {}, el('h3', { textContent: '3. What happens to your question' }), el('p', { textContent: 'Your question travels to the server, which removes what it recognises. The signed receipt holds the cleaned version and a salted hash of your exact wording. Anything missed stays readable in the receipt, so please don\'t enter real personal details.' }))],
  d.sha256, 'The results on this page come from running this exact version on each example.');
}
const openPart = (title, facts, text, h) => show(title, facts, [el('p', { textContent: text })], h);

// ---- graph --------------------------------------------------------------------
export async function lineage(env, r, titles, redactor) {
  const idx = payloadOf(r.corpus.index), head = payloadOf(r.corpus.head), p = r.policy.body, b = r.agent, rel = payloadOf(r.release);
  const held = r.outcome === 'withheld', cited = r.evidence.sections, quotes = r.answer.claims.map(c => c.quote).filter(Boolean);
  const names = { ...titles, ...Object.fromEntries(cited.map(s => [s.leaf.doc, s.document])) };
  const edges = [];
  const node = (kind, title, sub, h, open, from = []) => {
    const n = el('button', { className: `node ${kind}`, type: 'button', onclick: open }, el('strong', { textContent: title }), sub && el('span', { textContent: sub }), h && el('code', { textContent: short(h) }));
    if (h) n.title = `sha256 ${h}`;
    from.forEach(f => edges.push([f, n])); return n;
  };
  const lane = (title, ...kids) => el('div', { className: 'lane' }, el('h4', { textContent: title }), ...kids);

  // What was asked
  const removed = Object.values(r.redactor.redacted).reduce((a, n) => a + n, 0);
  const q = node('', 'Your question', 'Original kept as a hash only', r.question.commitment, () => openPart('Your question', [['Used by the agent', r.question.redacted]], 'The receipt holds the version above, after personal details were removed. Your original wording is stored only as a salted hash, which you can open with the salt from your download.', r.question.commitment));
  const red = node('', 'PII redactor', `v${r.redactor.version}, removed ${removed || 'nothing'}`, r.redactor.sha256, () => redactor?.sha256 === r.redactor.sha256 ? openRedactor(redactor) : openPart('PII redactor', [['Name', r.redactor.name], ['Version', r.redactor.version], ['Removed', removed ? Object.entries(r.redactor.redacted).map(([k, n]) => `${n} ${k.toLowerCase().replace('_', ' ')}`).join(', ') : 'Nothing']], 'Takes out emails, phone numbers, card numbers and similar details before the question is searched, answered or signed.', r.redactor.sha256), [q]);

  // What it read
  const sources = [], ends = [];
  const stale = r.corpus.behind.length > 0;
  if (r.searches.length) {
    const book = node('book', bookName(idx), stale ? 'The version search had' : 'Latest published', idx.root, () => openRulebook(idx, names, cited, quotes, !stale));
    const find = node('', 'Search', `${r.embedder.name.split('-')[0]} v${r.embedder.version}`, r.embedder.sha256, () => openPart('Search', [['Embedding model', r.embedder.name], ['Version', r.embedder.version], ['Closest rules', el('span', {}, ...r.searches.flatMap(s => s.results).map(x => el('span', { className: 'line', textContent: `${x.score.toFixed(2)}  ${names[x.doc] || x.doc} v${x.version}, ${x.section}` })))]], `Compares the meaning of the question with every rule in the rulebook. Rules scoring under ${p.retrieval.min_cosine.toFixed(2)} are not used.`, r.embedder.sha256), [red, book]);
    const branch = el('div', { className: 'branch' }, book, find);
    for (const doc of [...new Set(cited.map(s => s.leaf.doc))]) {
      const d = idx.docs[doc], late = r.corpus.behind.find(x => x.doc === doc);
      const dn = node(late ? 'rule late' : 'rule', `${names[doc]} v${d.version}`, late ? `v${late.published} was already published` : 'Document', d.sha256, () => openDocument(doc, d.version, d.sha256, cited, quotes), [find]);
      branch.append(dn);
      for (const s of cited.filter(x => x.leaf.doc === doc)) {
        const sn = node('rule', s.leaf.title, `Section, similarity ${s.score.toFixed(2)}`, s.leaf.sha256, () => openDocument(doc, d.version, d.sha256, cited, quotes.length ? quotes : [s.text]), [dn]);
        branch.append(sn); ends.push(sn);
      }
    }
    if (!cited.length) {
      const best = Math.max(0, ...r.searches.flatMap(s => s.results.map(x => x.score)));
      if (!r.evidence.tools.length || held) { const none = node('late', 'No rule was close enough', `Best ${best.toFixed(2)}, needs ${p.retrieval.min_cosine.toFixed(2)}`, null, find.onclick, [find]); branch.append(none); ends.push(none); }
    }
    sources.push(branch);
  }
  for (const t of r.evidence.tools) {
    const st = payloadOf(t.attestation), what = st.tool === 'get_fares' ? 'Fares' : 'Flight status', h = await sha(canon(st.result));
    const age = Math.max(0, (Date.parse(r.issued_at) - Date.parse(st.observed_at)) / 1000).toFixed(1);
    const srv = node('live', 'Live data server', `v${st.server.version}, over MCP`, st.server.source_sha256, () => openPart('Live data server', [['Name', st.server.name], ['Version', st.server.version]], 'A separate service that looks up fares and flight status in a database and signs each result with its own key. The agent cannot change a result without breaking that signature.', st.server.source_sha256), [red]);
    const res = node('live', `${what} result`, `Read ${age}s before, limit ${p.freshness.max_tool_age_s}s`, h, () => show(`${what} result`, [['Read at', new Date(st.observed_at).toLocaleString()], ['Lookup', Object.values(st.args).join(' to ')]], [el('pre', { textContent: JSON.stringify(st.result, null, 2), tabIndex: 0 })], h, 'Signed by the live data server for this answer only.'), [srv]);
    sources.push(el('div', { className: 'branch' }, srv, res)); ends.push(res);
  }

  // What governed it
  const appr = node('', 'Release approval', `${rel.schema.split('/').pop()}, signed`, await receiptHash(r.release), () => openPart('Release approval', [['Approves', `Build ${rel.components.build.version}, ${Object.keys(rel.policies).length} policies and ${Object.keys(rel.components).length - 1} components`]], 'A list of the exact code and settings allowed to run, signed with a separate release key. In this demo the server signs it at start-up; in production a build system would.'));
  const build = node('', `Agent build ${b.build.version}`, b.brain.model || 'Offline rules, no AI model', b.build.sha256, () => openPart('Agent build', [['Version', b.build.version], ['Answers written by', b.brain.model || 'Offline rules, with no language model'], ['Writer version', b.brain.version]], 'The hash covers every source file, the web page and the list of pinned dependencies. It is reported by the agent itself.', b.build.sha256), [appr]);
  const pol = node('policy', `Policy v${p.version}`, p.label, r.policy.sha256, () => openPolicy(p, r.policy.sha256), [appr]);
  const gov = [appr, build, pol];
  if (stale) gov.push(node('late', bookName(head), 'Published, not searchable yet', head.root, () => openRulebook(head, names)));

  const ans = node(`answer${held ? ' late' : ''}`, held ? 'Answer held' : 'Answer', r.answer.text, r.answer.sha256, () => openPart(held ? 'Answer held' : 'Answer', [['Asked', r.question.redacted]], r.answer.text, r.answer.sha256), [...(ends.length ? ends : [red]), build, pol, ...(stale ? [gov[3]] : [])]);
  const rh = await receiptHash(env);
  const rec = node('answer', `Receipt ${r.seq}`, 'Signs everything above', rh, () => openPart(`Receipt ${r.seq}`, [['Issued', new Date(r.issued_at).toLocaleString()], ['Receipt id', r.receipt_id], ['Previous receipt', r.prev ? hash(r.prev) : 'None, this is your first']], 'One signature covers every item in this graph. Changing any of them breaks it.', rh), [ans]);

  const svg = document.createElementNS(SVG, 'svg'); svg.setAttribute('aria-hidden', 'true');
  const graph = el('div', { className: 'graph' }, svg,
    el('div', { className: 'lanes' }, lane('What was asked', q, red), Object.assign(lane('What it read', el('div', { className: 'branches' }, ...sources)), { className: 'lane wide' }), lane('What governed it', ...gov)), ans, rec);
  const draw = () => {
    const box = graph.getBoundingClientRect(); if (!box.width) return;
    svg.setAttribute('viewBox', `0 0 ${box.width} ${box.height}`);
    svg.replaceChildren(...edges.map(([a, c]) => {
      const A = a.getBoundingClientRect(), C = c.getBoundingClientRect(), path = document.createElementNS(SVG, 'path');
      const x1 = A.left + A.width / 2 - box.left, y1 = A.bottom - box.top, x2 = C.left + C.width / 2 - box.left, y2 = C.top - box.top;
      const boxes = [...graph.querySelectorAll('.node')].filter(n => n !== a && n !== c).map(n => n.getBoundingClientRect());
      const ya = y1 - A.height / 2, yc = y2 + C.height / 2, below = y2 > y1;
      const blocked = below && boxes.some(N => N.top >= A.bottom - 1 && N.bottom <= C.top + 1 && N.left - box.left < x1 && N.right - box.left > x1);
      const right = C.left >= A.right - 1, between = !below && boxes.some(N => right ? N.left > A.right && N.right < C.left : N.right < A.left && N.left > C.right);
      let d;
      if (blocked && c.classList.contains('answer')) { // leave by the side and run down the gutter, so no box looks like a step on the way
        const left = x1 < box.width / 2 - 20, sx = (left ? A.left : A.right) - box.left; d = `M${sx} ${ya}H${sx + (left ? -9 : 9)}V${y2 - 14}H${x2}V${y2}`;
      } else if (blocked && Math.abs(x1 - x2) < 4) { const sx = A.left - box.left; d = `M${sx} ${ya}H${sx - 9}V${yc}H${C.left - box.left}`; }
      else if (between) { const sx = (right ? A.right : A.left) - box.left; d = `M${sx} ${ya}H${sx + (right ? 13 : -13)}V${y2 - 9}H${x2}V${y2}`; }
      else if (!below) { const xa = (right ? A.right : A.left) - box.left, xc = (right ? C.left : C.right) - box.left, m = (xa + xc) / 2; d = `M${xa} ${ya}H${m}V${yc}H${xc}`; }
      else d = Math.abs(x1 - x2) < 4 ? `M${x1} ${y1}V${y2}` : `M${x1} ${y1}V${y2 - 14}H${x2}V${y2}`;
      path.setAttribute('d', d); if (a.classList.contains('late') && !a.classList.contains('answer')) path.setAttribute('class', 'late'); return path;
    }));
  };
  new ResizeObserver(draw).observe(graph);
  return el('div', { className: 'lineage' }, el('h3', { textContent: 'How this answer was made' }), el('p', { textContent: 'Select any box to open the document or see its details. The short code is the start of its hash.' }), graph);
}
