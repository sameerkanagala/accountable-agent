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
    return show(d.title, [['Version', `${d.version}${d.official ? '' : ' (your change)'}`], ['In effect', `${d.planned ? 'from' : 'since'} ${nice(d.effective_from)}`], ['Status', d.official ? d.planned ? 'Planned, not in effect yet' : 'Official' : 'Simulated in your private copy, not official']],
      d.sections.map((s, i) => el('section', {}, el('h3', { textContent: `${i + 1}. ${s.title}` }), passage(s.text, quotes))),
      want, d.planned ? 'Published ahead of time. It joins the signed rulebook on its start date.' : 'This text was hashed just now and matches the signed rulebook.');
  }
  const mine = cited.filter(s => s.leaf.doc === doc);
  show(mine[0]?.document || doc, [['Version', String(version)]], mine.map(s => el('section', {}, el('h3', { textContent: s.leaf.title }), passage(s.text, quotes))), want,
    'The full document is no longer on the server, because simulated changes are temporary. This is the signed copy of the cited section kept in the receipt.', !!mine.length);
}

export function openRulebook(st, titles, cited = [], quotes = [], current = true) {
  show('Conditions and customer policies', [['Rulebook', bookName(st)], ['Status', st.edit ? 'Simulated in your private copy, not official' : 'Official'], ['Documents', String(Object.keys(st.docs).length)]],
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
// Six kinds of thing, each with its own colour and icon, so the graph reads at a glance.
const KINDS = {
  document: ['Document', 'M4 1.5h5.5L13 5v9.5H4zM9.5 1.5V5H13M6.3 8.2h4.4M6.3 11h4.4'],
  data: ['Data', 'M3 4c0-3.2 10-3.2 10 0v8c0 3.2-10 3.2-10 0zM3 4c0 3.2 10 3.2 10 0M3 8c0 3.2 10 3.2 10 0'],
  code: ['Code', 'M5.2 4 1.5 8l3.7 4M10.8 4l3.7 4-3.7 4M9 3 7 13'],
  policy: ['Policy', 'M8 1.5l5.5 2V8c0 3.4-2.4 5.5-5.5 6.5C4.9 13.500 2.5 11.400 2.500 8V3.500z'],
  decision: ['Decision', 'M8 1l7 7-7 7-7-7zM5.300 8l2 2 3.400-3.800'],
  result: ['Result', 'M3 1.500h10v13l-1.700-1.200-1.600 1.200L8 13.300l-1.700 1.200-1.600-1.200L3 14.500zM5.500 5h5M5.500 8h5'] };
const icon = kind => {
  const s = document.createElementNS(SVG, 'svg'), p = document.createElementNS(SVG, 'path');
  s.setAttribute('viewBox', '0 0 16 16'); s.setAttribute('class', 'icon'); s.setAttribute('aria-hidden', 'true'); p.setAttribute('d', KINDS[kind][1]); s.append(p); return s;
};

/** The colour key in plain words, for the How it works page. */
export const kindList = () => Object.entries({
  document: 'A rule the airline published, or the whole rulebook.', data: 'A question or a live fact, such as today\'s fare.', code: 'A piece of software that did some of the work.',
  policy: 'The rules the assistant itself has to follow.', decision: 'A yes or no check. Red means it didn\'t pass.', result: 'What you got: the answer and its receipt.' })
  .flatMap(([k, text]) => [el('dt', { className: k }, el('span', { className: 'chip' }, icon(k)), KINDS[k][0]), el('dd', { textContent: text })]);

export async function lineage(env, r, titles, redactor, sourceUrl) {
  const idx = payloadOf(r.corpus.index), head = payloadOf(r.corpus.head), p = r.policy.body, b = r.agent, rel = payloadOf(r.release);
  const held = r.outcome === 'withheld', cited = r.evidence.sections, quotes = r.answer.claims.map(c => c.quote).filter(Boolean);
  const names = { ...titles, ...Object.fromEntries(cited.map(s => [s.leaf.doc, s.document])) };
  const edges = [], nodes = [], toggles = [];
  let draw = () => {};
  /** A compact box: icon and title. Selecting it opens `lines`, the hash and a button to go deeper. */
  const node = (kind, title, { lines = [], h, open, action = 'More details', flag, state = '', from = [], hub = false }) => {
    const detail = el('div', { className: 'detail', hidden: true }, el('span', { className: 'kind', textContent: KINDS[kind][0] }), ...lines.map(t => el('p', { textContent: t })),
      h && el('p', {}, 'Hash ', hash(h)), open && el('button', { type: 'button', textContent: action, onclick: open }));
    const btn = el('button', { type: 'button', className: 'cap' }, el('span', { className: 'chip' }, icon(kind)), el('span', { className: 'name' }, el('span', { className: 'sr', textContent: `${KINDS[kind][0]}: ` }), title, flag ? el('em', { textContent: flag }) : null));
    const n = el('div', { className: `node ${kind} ${state}` }, btn, detail);
    n.dataset.kind = kind; if (hub) n.dataset.hub = '1';
    const set = on => { detail.hidden = !on; n.classList.toggle('expanded', on); btn.setAttribute('aria-expanded', on); };
    set(false); btn.onclick = () => { set(detail.hidden); draw(); sync(); };
    toggles.push(set); nodes.push(n); from.forEach(f => edges.push([f, n])); return n;
  };
  const lane = (title, ...kids) => el('div', { className: 'lane' }, el('h4', { textContent: title }), ...kids);

  // What was asked
  const removed = Object.values(r.redactor.redacted).reduce((a, n) => a + n, 0);
  const q = node('data', 'Your question', { lines: [`“${r.question.redacted}”`, 'Your exact wording is kept only as a salted hash.'], h: r.question.commitment });
  const red = node('code', 'PII redactor', { lines: [`Version ${r.redactor.version}. Removed ${removed || 'nothing'}.`], h: r.redactor.sha256, action: 'See what it catches', from: [q],
    open: () => redactor?.sha256 === r.redactor.sha256 ? openRedactor(redactor) : openPart('PII redactor', [['Name', r.redactor.name], ['Version', r.redactor.version]], 'Takes out emails, phone numbers, card numbers and similar details before the question is searched, answered or signed.', r.redactor.sha256) });

  // What it read
  const sources = [], ends = [], stale = r.corpus.behind.length > 0;
  const branch = (...kids) => { const n = el('div', { className: 'branch' }, ...kids); sources.push(n); return n; };
  if (r.searches.length) {
    const book = node('document', bookName(idx), { lines: [stale ? 'The version search had when you asked.' : 'The latest published version.'], h: idx.root, action: 'Open rulebook', open: () => openRulebook(idx, names, cited, quotes, !stale) });
    const find = node('code', 'Search', { lines: [`Compares the meaning of your question with every rule. Model ${r.embedder.name.split('-')[0]} ${r.embedder.version}.`], h: r.embedder.sha256, action: 'See the closest rules', from: [red, book],
      open: () => openPart('Search', [['Embedding model', r.embedder.name], ['Version', r.embedder.version], ['Closest rules', el('span', {}, ...r.searches.flatMap(s => s.results).map(x => el('span', { className: 'line', textContent: `${x.score.toFixed(2)}  ${names[x.doc] || x.doc} v${x.version}, ${x.section}` })))]], `Compares the meaning of the question with every rule in the rulebook. Rules scoring under ${p.retrieval.min_cosine.toFixed(2)} are not used.`, r.embedder.sha256) });
    const br = branch(book, find);
    for (const doc of [...new Set(cited.map(s => s.leaf.doc))]) {
      const d = idx.docs[doc], late = r.corpus.behind.find(x => x.doc === doc);
      const dn = node('document', `${names[doc]} v${d.version}`, { lines: [late ? `Version ${late.published} was already published.` : 'The latest version when you asked.'], flag: late && 'Outdated', state: late ? 'warn' : '', h: d.sha256, action: 'Open document', from: [find], open: () => openDocument(doc, d.version, d.sha256, cited, quotes) });
      br.append(dn);
      for (const s of cited.filter(x => x.leaf.doc === doc)) {
        const sn = node('document', s.leaf.title, { lines: [`The section used. Similarity to your question: ${s.score.toFixed(2)}.`], h: s.leaf.sha256, action: 'Open at this section', from: [dn], open: () => openDocument(doc, d.version, d.sha256, cited, quotes.length ? quotes : [s.text]) });
        br.append(sn); ends.push(sn);
      }
    }
    if (!cited.length && (held || !r.evidence.tools.length)) ends.push(find);
  }
  const ages = [];
  for (const t of r.evidence.tools) {
    const st = payloadOf(t.attestation), what = st.tool === 'get_fares' ? 'Fares' : 'Flight status', h = await sha(canon(st.result));
    const age = Math.max(0, (Date.parse(r.issued_at) - Date.parse(st.observed_at)) / 1000).toFixed(1); ages.push(age);
    const srv = node('code', 'Live data server', { lines: [`Version ${st.server.version}, reached over MCP. Signs every result with its own key.`], h: st.server.source_sha256, from: [red] });
    const res = node('data', `${what} result`, { lines: [`Read ${age} seconds before the answer.`], h, action: 'See the data', from: [srv], open: () => show(`${what} result`, [['Read at', new Date(st.observed_at).toLocaleString()], ['Lookup', Object.values(st.args).join(' to ')]], [el('pre', { textContent: JSON.stringify(st.result, null, 2), tabIndex: 0 })], h, 'Signed by the live data server for this answer only.') });
    branch(srv, res); ends.push(res);
  }
  let newer = null;
  if (stale) { newer = node('document', bookName(head), { lines: ['Published, but search had not indexed it yet.'], flag: 'Not searched', state: 'warn', h: head.root, action: 'Open rulebook', open: () => openRulebook(head, names) }); branch(newer); }

  // What governed it. Two separate things, the build and the policy, each hashed; the release is the signed step that approves both.
  const okBuild = rel.components.build.sha256 === b.build.sha256, okPolicy = rel.policies[p.id]?.sha256 === r.policy.sha256, commit = b.build.commit;
  const src = node('code', commit ? `Git commit ${commit.slice(0, 7)}` : 'Source code', { lines: commit ? ['The commit in the GitHub repository this was deployed from, as reported by the hosting service.'] : ['This copy wasn\'t deployed from a Git commit, so none is recorded.'], flag: !commit && 'No commit recorded',
    action: 'Open on GitHub', open: commit && sourceUrl ? () => window.open(`${sourceUrl}/commit/${commit}`, '_blank', 'noopener') : null });
  const build = node('code', `Agent build ${b.build.version}`, { lines: ['The code that ran. Its hash covers every source file and the list of dependencies.', `Answer written by ${b.brain.model || 'offline rules, with no AI model'}.`], h: b.build.sha256, from: [src] });
  const pol = node('policy', `Policy v${p.version}`, { flag: p.label, lines: [`A separate settings file with its own version and hash, not part of the build. ${p.summary || ''}`], h: r.policy.sha256, action: 'Read the policy', open: () => openPolicy(p, r.policy.sha256) });
  const approved = [['Agent build', rel.components.build, b.build], [`Policy: ${p.label}`, rel.policies[p.id], r.policy], ['PII redactor', rel.components.redactor, r.redactor], ['Search model', rel.components.embedder, r.embedder], ['Answer writer', rel.components.answerer, b.brain],
    ['Live data server', rel.components.live_data_server, r.evidence.tools.length ? { sha256: payloadOf(r.evidence.tools[0].attestation).server.source_sha256 } : null]];
  const rh0 = await receiptHash(r.release);
  const appr = node('decision', okBuild && okPolicy ? 'Release approved' : 'Release mismatch', { flag: 'Covers build and policy', state: okBuild && okPolicy ? 'yes' : 'no', from: [build, pol], h: rh0, action: 'See what it approved',
    lines: ['The release process signs one list with the hash of the build and the hash of each policy.', `Build: ${okBuild ? 'matches the approved hash' : 'does not match'}.`, `Policy: ${okPolicy ? 'matches the approved hash' : 'does not match'}.`],
    open: () => show('Release approval', [['Signed by', 'The release key, which the agent never sees'], ['Commit', commit || 'Not recorded']], [
      el('section', {}, el('h3', { textContent: 'What was approved' }), el('table', {}, el('thead', {}, el('tr', {}, ...['Item', 'Version', 'Approved hash', 'This answer'].map(t => el('th', { textContent: t, scope: 'col' })))),
        el('tbody', {}, ...approved.map(([n, want, got]) => el('tr', {}, el('td', { textContent: n }), el('td', { textContent: want?.version ?? '' }), el('td', {}, want ? hash(want.sha256) : 'Not listed'), el('td', { textContent: !got ? 'Not used' : got.sha256 === want?.sha256 ? 'Matches' : 'Does not match' })))))),
      el('section', {}, el('h3', { textContent: 'How it works' }), el('p', { textContent: 'The build and the policy are changed and hashed separately. A release signs both hashes together. If either one changes afterwards, answers stop matching this list and their receipts fail the check.' })),
      el('section', {}, el('h3', { textContent: 'In this demo' }), el('p', { textContent: 'The key service signs this list when it starts, from its own copy of the code. The agent can\'t approve itself. In production, a build system such as GitHub Actions would sign it.' }))], rh0) });

  // What was decided: the policy's gates, grouped into three plain questions
  const got = Object.fromEntries(r.policy.decisions.map(d => [d.rule, d])), best = Math.max(0, ...r.searches.flatMap(s => s.results.map(x => x.score)));
  const say = {
    has_evidence: d => d.pass ? 'Found a source for every statement.' : best ? `Found nothing close enough. The nearest rule scored ${best.toFixed(2)} and needs ${p.retrieval.min_cosine.toFixed(2)}.` : 'Found nothing that answers this.',
    min_cosine: d => `Similarity ${Number(d.observed).toFixed(2)}, needs at least ${Number(d.limit).toFixed(2)}.`,
    index_current: d => d.pass ? 'Search had the latest version of the rules it relied on.' : `A newer version was published but not searchable.${d.on_fail === 'note' ? ' This policy allows answering anyway.' : ' This policy holds the answer.'}`,
    tool_age: d => `Live data was ${ages.join(' and ')} seconds old, limit ${d.limit}.`,
    tool_request_match: d => d.pass ? 'Live data was fetched for this question.' : 'Live data was fetched for a different question.',
    quotes_match: d => `Exact quotes checked: ${d.observed}.`, numbers_match: d => `Figures found in their source: ${d.observed}.` };
  const gate = (title, rules, from) => {
    const ds = rules.map(k => got[k]).filter(Boolean), bad = ds.find(d => !d.pass), state = !ds.length ? 'idle' : !bad ? 'yes' : bad.on_fail === 'note' ? 'warn' : 'no';
    return node('decision', title, { lines: ds.length ? ds.map(d => say[d.rule](d)) : ['Not reached, because there was nothing to check.'], flag: { yes: 'Yes', no: 'No', warn: 'No, allowed', idle: 'Not reached' }[state], state, from, hub: true, action: 'Read the policy', open: () => openPolicy(p, r.policy.sha256) });
  };
  const inputs = [...(ends.length ? ends : [red]), appr];
  const gates = [gate('Relevant?', ['has_evidence', 'min_cosine'], inputs), gate('Up to date?', ['index_current', 'tool_age', 'tool_request_match'], newer ? [...inputs, newer] : inputs), gate('Has evidence?', ['quotes_match', 'numbers_match'], inputs)];

  const ans = node('result', held ? 'Answer held' : 'Answer', { lines: [r.answer.text], h: r.answer.sha256, state: 'end', from: gates, hub: true });
  const rh = await receiptHash(env);
  const seal = r.signer && node('decision', 'Checked by the key service', { flag: 'Yes', state: 'yes', hub: true, from: [ans], h: r.signer.sha256,
    lines: ['A separate service that holds the signing keys. It ran every check again, and would have refused to sign if one had failed.', 'The agent has no keys, so it can\'t sign anything itself.'] });
  const rec = node('result', `Receipt ${r.seq}`, { lines: [`Issued ${new Date(r.issued_at).toLocaleString()}.`, 'One signature covers everything above. Change any of it and the signature breaks.', r.prev ? `Follows receipt ${short(r.prev)}.` : 'Your first receipt.'], h: rh, state: 'end', from: [seal || ans], hub: true });

  // Legend: select a kind to pick it out
  let only = null;
  const legend = el('div', { className: 'legend' }, ...Object.entries(KINDS).map(([k, [label]]) => {
    const n = el('button', { type: 'button', className: `key ${k}` }, el('span', { className: 'chip' }, icon(k)), label); n.setAttribute('aria-pressed', 'false');
    n.onclick = () => { only = only === k ? null : k; for (const x of legend.children) x.setAttribute('aria-pressed', only !== null && x.classList.contains(only)); for (const x of nodes) x.classList.toggle('dim', only !== null && x.dataset.kind !== only); };
    return n;
  }));
  const all = el('button', { type: 'button', className: 'link' });
  const sync = () => { all.textContent = nodes.every(n => n.classList.contains('expanded')) ? 'Close all' : 'Expand all'; };
  all.onclick = () => { const on = all.textContent === 'Expand all'; toggles.forEach(t => t(on)); draw(); sync(); };
  sync();

  const svg = document.createElementNS(SVG, 'svg'); svg.setAttribute('aria-hidden', 'true'); svg.setAttribute('class', 'wires');
  const graph = el('div', { className: 'graph' }, ...[svg,
    el('div', { className: 'lanes' }, lane('What was asked', q, red), Object.assign(lane('What it read', el('div', { className: 'branches' }, ...sources)), { className: 'lane wide' }), lane('What governed it', src, build, pol, appr)),
    el('div', { className: 'decided' }, el('h4', { textContent: 'What was decided' }), el('div', { className: 'gates' }, ...gates)), ans, seal, rec].filter(Boolean));
  draw = () => {
    const box = graph.getBoundingClientRect(); if (!box.width) return;
    const rects = new Map(nodes.map(n => [n, n.getBoundingClientRect()]));
    svg.setAttribute('viewBox', `0 0 ${box.width} ${box.height}`);
    svg.replaceChildren(...edges.map(([a, c]) => {
      const A = rects.get(a), C = rects.get(c), path = document.createElementNS(SVG, 'path');
      const x1 = A.left + A.width / 2 - box.left, y1 = A.bottom - box.top, x2 = C.left + C.width / 2 - box.left, y2 = C.top - box.top;
      const boxes = nodes.filter(n => n !== a && n !== c).map(n => rects.get(n));
      const ya = A.top - box.top + 17, yc = C.top - box.top + 17, below = y2 > y1;
      const blocked = below && boxes.some(N => N.top >= A.bottom - 1 && N.bottom <= C.top + 1 && N.left - box.left < x1 && N.right - box.left > x1);
      const right = C.left >= A.right - 1, between = !below && boxes.some(N => right ? N.left > A.right && N.right < C.left : N.right < A.left && N.left > C.right);
      let d;
      if (blocked && c.dataset.hub) { // leave by the side and run down the gutter, so no box looks like a step on the way
        const left = x1 < box.width / 2 - 20, sx = (left ? A.left : A.right) - box.left; d = `M${sx} ${ya}H${sx + (left ? -9 : 9)}V${y2 - 12}H${x2}V${y2}`;
      } else if (blocked && Math.abs(x1 - x2) < 4) { const sx = A.left - box.left; d = `M${sx} ${ya}H${sx - 9}V${yc}H${C.left - box.left}`; }
      else if (between) { const sx = (right ? A.right : A.left) - box.left; d = `M${sx} ${ya}H${sx + (right ? 13 : -13)}V${y2 - 8}H${x2}V${y2}`; }
      else if (!below) { const xa = (right ? A.right : A.left) - box.left, xc = (right ? C.left : C.right) - box.left, m = (xa + xc) / 2; d = `M${xa} ${ya}H${m}V${yc}H${xc}`; }
      else d = Math.abs(x1 - x2) < 4 ? `M${x1} ${y1}V${y2}` : `M${x1} ${y1}V${y2 - 12}H${x2}V${y2}`;
      path.setAttribute('d', d); if (a === newer) path.setAttribute('class', 'late'); return path;
    }));
  };
  new ResizeObserver(() => draw()).observe(graph);
  return el('div', { className: 'lineage' }, el('div', { className: 'linehead' }, el('h3', { textContent: 'How this answer was made' }), all), legend, graph);
}
