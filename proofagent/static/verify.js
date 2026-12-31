// Checks a receipt in the browser with WebCrypto. Shares no code with the server.
const enc = new TextEncoder(), dec = new TextDecoder();
export const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
export const b64 = u => { let s = ''; for (const b of u) s += String.fromCharCode(b); return btoa(s); };
export const toBytes = s => enc.encode(s);
const hex = u => [...u].map(b => b.toString(16).padStart(2, '0')).join('');
const unhex = h => Uint8Array.from(h.match(/../g) || [], x => parseInt(x, 16));
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const digest = async u => new Uint8Array(await crypto.subtle.digest('SHA-256', u));
export const VERSION = '2.2.0';
export const sha = async s => hex(await digest(enc.encode(s)));
export const canon = o => Array.isArray(o) ? `[${o.map(canon)}]` : o && typeof o === 'object'
  ? `{${Object.keys(o).sort().map(k => JSON.stringify(k) + ':' + canon(o[k]))}}` : JSON.stringify(o);
export const short = h => h.slice(0, 10);
export const receiptHash = async env => hex(await digest(unb64(env.payload)));
export const bookName = s => `Rulebook v${s.version}${s.edit ? `, your change ${s.edit}` : ''}`;
export const payloadOf = env => JSON.parse(dec.decode(unb64(env.payload)));
const numbers = t => new Set(t.replace(/(?<=\d),(?=\d{3})/g, '').match(/\d+(?:\.\d+)?/g) || []);
const need = (ok, msg) => { if (!ok) throw new Error(msg); };

async function open(env, kind, roles, trust) {
  const type = `application/vnd.proofagent.${kind}+json`;
  need(env && env.payloadType === type, `expected a ${kind} statement`);
  const body = unb64(env.payload);
  const msg = cat(enc.encode(`DSSEv1 ${type.length} ${type} ${body.length} `), body);
  for (const s of env.signatures) {
    const key = trust.keys[s.keyid];
    if (!key || key.retired_at || !roles.includes(key.role)) continue; // this page only sees new receipts
    const pub = await crypto.subtle.importKey('raw', unb64(key.public_key), 'Ed25519', false, ['verify']);
    need(await crypto.subtle.verify('Ed25519', pub, unb64(s.sig), msg), 'the contents no longer match the signature');
    return [JSON.parse(dec.decode(body)), key.role];
  }
  throw new Error('no trusted key signed this');
}

export async function supported() {
  try { await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']); return true; } catch { return false; }
}

export async function verify(env, trust) {
  const checks = [];
  const check = async (id, label, fn) => {
    try { const [status, detail] = await fn(); checks.push({ id, label, status, detail }); return true; }
    catch (e) { checks.push({ id, label, status: 'fail', detail: e.message }); return false; }
  };
  let r, idx, head, rel; const live = {};
  if (await check('receipt', 'Receipt is unaltered', async () => { [r] = await open(env, 'receipt', ['receipt', 'agent'], trust); return ['ok', `sha256 ${short(await receiptHash(env))}`]; })) {
    const answered = r.outcome === 'answered', ev = r.evidence;
    await check('release', 'Build and policy were approved', async () => {
      [rel] = await open(r.release, 'release', ['release'], trust);
      need(await sha(canon(r.policy.body)) === r.policy.sha256 && rel.policies[r.policy.id]?.sha256 === r.policy.sha256 && r.policy.version === r.policy.body.version, 'this policy was not approved');
      for (const [name, got] of [['build', r.agent.build], ['answerer', r.agent.brain], ['redactor', r.redactor], ['embedder', r.embedder]])
        need(rel.components[name].sha256 === got.sha256 && rel.components[name].version === got.version, `this ${name} was not approved`);
      if (rel.components.key_service) need(r.signer?.sha256 === rel.components.key_service.sha256 && r.signer.version === rel.components.key_service.version, 'it was not signed through the approved key service');
      need((rel.components.build.commit ?? null) === (r.agent.build.commit ?? null), 'the build came from a different commit');
      return ['ok', `build ${r.agent.build.version}, policy “${r.policy.body.label}” v${r.policy.version}`];
    });
    const okCorpus = await check('rulebook', 'Rulebook is signed', async () => {
      let a, b;
      [idx, a] = await open(r.corpus.index, 'snapshot', ['corpus', 'sandbox'], trust);
      [head, b] = await open(r.corpus.head, 'snapshot', ['corpus', 'sandbox'], trust);
      const scope = a === 'sandbox' || b === 'sandbox' ? 'sandbox' : 'official';
      need(scope === r.scope && idx.scope === a && head.scope === b, 'the receipt misstates its corpus');
      return scope === 'sandbox' ? ['note', idx.edit ? `${bookName(idx)}, not official` : `searched ${bookName(idx)}; the newer one has your change`] : ['ok', `${bookName(idx)}, ${short(idx.root)}`];
    });
    await check('sources', 'Answer matches its sources', async () => {
      need(okCorpus, 'corpus could not be checked');
      need(await sha(r.answer.text) === r.answer.sha256, 'the answer was changed');
      const text = {};
      for (const s of ev.sections) {
        need(await sha(s.text) === s.leaf.sha256, 'a cited rule was changed');
        let h = await digest(cat(Uint8Array.of(0), enc.encode(canon(s.leaf))));
        for (const [side, sib] of s.proof) h = await digest(side === 'left' ? cat(Uint8Array.of(1), unhex(sib), h) : cat(Uint8Array.of(1), h, unhex(sib)));
        need(hex(h) === idx.root, 'a cited rule is not in the signed rulebook');
        text[s.ref] = s.text;
      }
      for (const t of ev.tools) {
        const [st] = await open(t.attestation, 'tool-result', ['fares'], trust);
        need(st.request_id === r.receipt_id, 'live data belongs to another answer');
        need(st.server.source_sha256 === rel?.components.live_data_server.sha256, 'the live data server was not approved');
        live[t.ref] = st; text[t.ref] = canon(st.result);
      }
      for (const c of r.answer.claims) {
        need(c.evidence in text, 'a claim has no source');
        need(c.evidence in live || (c.quote && text[c.evidence].includes(c.quote)), 'a quote is not in its source');
        const have = numbers(text[c.evidence]);
        need([...numbers(c.text)].every(n => have.has(n)), 'a figure is not in its source');
      }
      need(r.answer.text === r.answer.claims.map(c => c.text).join(' ') || !answered, 'the answer is not made of its claims');
      return ['ok', answered ? `${ev.sections.length + ev.tools.length} signed ${ev.sections.length + ev.tools.length === 1 ? 'source' : 'sources'}` : 'nothing was claimed'];
    });
    await check('fresh', 'Freshness policy was followed', async () => {
      need(head && idx, 'corpus could not be checked');
      const behind = Object.keys(head.docs).filter(k => head.docs[k].sha256 !== idx.docs[k]?.sha256);
      need(behind.join() === r.corpus.behind.map(d => d.doc).join(), 'the receipt hides an outdated index');
      const used = ev.sections.map(s => s.leaf.doc);
      const late = behind.filter(d => used.includes(d) || !(used.length + ev.tools.length));
      const mode = r.policy.body.freshness.on_stale_index;
      if (answered) {
        need(ev.sections.every(s => s.score >= r.policy.body.retrieval.min_cosine), 'a source is below the similarity limit');
        for (const st of Object.values(live)) need((Date.parse(r.issued_at) - Date.parse(st.observed_at)) / 1000 <= r.policy.body.freshness.max_tool_age_s, 'live data was too old');
        need(!late.length || mode === 'serve', 'answered from an outdated index');
        if (late.length) return ['late', 'used an outdated rule, which this policy allows'];
      }
      const ages = Object.values(live).map(st => (Date.parse(r.issued_at) - Date.parse(st.observed_at)) / 1000);
      const parts = [];
      if (ev.sections.length) parts.push(r.corpus.reread ? 'newest rules indexed first' : 'rules are the latest published');
      if (ages.length) parts.push(`live data ${Math.max(0, ...ages).toFixed(1)}s old`);
      return ['ok', late.length ? 'held: a newer rule isn\'t searchable yet' : parts.join(', ') || 'nothing was used, nothing was behind'];
    });
  }
  return { ok: checks.every(c => c.status !== 'fail'), late: checks.some(c => c.status === 'late'), checks };
}

export async function docHash(d) {
  return sha(canon([d.doc, d.title, d.version, d.effective_from, await Promise.all(d.sections.map(async s => [s.id, s.title, await sha(s.text)]))]));
}

// Recompute every hash in the rulebook from the text on screen, then compare with the signed statement.
export async function checkRulebook(docs, envelope, trust) {
  const [st] = await open(envelope, 'snapshot', ['corpus', 'sandbox'], trust);
  let level = [];
  for (const d of [...docs].sort((a, b) => a.doc < b.doc ? -1 : 1)) {
    const parts = [];
    for (const s of d.sections) {
      const h = await sha(s.text); parts.push([s.id, s.title, h]);
      level.push(await digest(cat(Uint8Array.of(0), enc.encode(canon({ doc: d.doc, version: d.published, effective_from: d.effective_from, section: s.id, title: s.title, sha256: h })))));
    }
    need(await sha(canon([d.doc, d.title, d.published, d.effective_from, parts])) === st.docs[d.doc].sha256, `${d.title} does not match its signed hash`);
  }
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(i + 1 < level.length ? await digest(cat(Uint8Array.of(1), level[i], level[i + 1])) : level[i]);
    level = next;
  }
  need(hex(level[0]) === st.root, 'the rulebook does not match its signed hash');
  return st;
}
