'use strict';
// Lets the same page run without the program. It answers the requests app.js
// makes to the local service, using the WebAssembly build and storage in this
// browser. Nothing is sent anywhere except to the stations being checked.
// The person can also point the page at the program running on this computer.
(() => {
  const LIMITS = { jobs: 3, monitors: 2, results: 200, bytes: 50 * 1024 * 1024 };
  const HELP = '../guide/#browser-edition';
  const read = (k) => { try { return localStorage.getItem('sniff.' + k); } catch { return null; } };
  const write = (k, v) => { try { localStorage.setItem('sniff.' + k, v); } catch { /* storage is off, so the choice lasts for this page only */ } };
  const hex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
  const newId = () => hex(crypto.getRandomValues(new Uint8Array(8)));

  // ---- Storage: IndexedDB, or memory when the browser forbids it ------------------
  const memory = { results: new Map(), stations: new Map() };
  let opening = null;
  const database = () => opening || (opening = new Promise((done) => {
    try {
      const q = indexedDB.open('sniffiheartradio', 1);
      q.onupgradeneeded = () => { q.result.createObjectStore('results', { keyPath: 'id' }); q.result.createObjectStore('stations', { keyPath: 'id' }); };
      q.onsuccess = () => { q.result.onclose = () => { opening = null; }; q.result.onversionchange = () => { q.result.close(); opening = null; }; done(q.result); };
      q.onerror = () => done(null);
    } catch { done(null); }
  }));
  async function store(name, write, work, retried) {
    const db = await database();
    if (!db) {
      const m = memory[name];
      return work({ getAll: () => [...m.values()], get: (id) => m.get(id), put: (v) => { m.set(v.id, v); }, delete: (id) => { m.delete(id); }, clear: () => m.clear() }, (v) => v);
    }
    return new Promise((done, bad) => {
      let t;
      try { t = db.transaction(name, write ? 'readwrite' : 'readonly'); } catch (e) {  // clearing the site's data closes the database
        opening = null;
        if (retried) bad(new Error('This browser closed its storage. Reload the page.')); else store(name, write, work, true).then(done, bad);
        return;
      }
      let out;
      t.oncomplete = () => done(out);
      t.onabort = t.onerror = () => bad(Object.assign(new Error('This browser could not store this. Its storage may be full.'), { full: Boolean(t.error && t.error.name === 'QuotaExceededError') }));
      const q = work(t.objectStore(name));
      if (q) q.onsuccess = () => { out = q.result; };
    });
  }
  const all = (name) => store(name, false, (s) => s.getAll());
  const one = (name, id) => store(name, false, (s) => s.get(id));
  const put = (name, value) => store(name, true, (s) => { s.put(value); });
  const drop = (name, id) => { memory[name].delete(id); return store(name, true, (s) => { s.delete(id); }); };

  // ---- Workers -----------------------------------------------------------------
  const newWorker = () => new Worker(new URL('worker.js', document.baseURI), { type: 'module' });
  let helper = null, sequence = 0;
  const waiting = new Map();
  function ask(name, ...args) {  // short calls share one worker
    if (!helper) {
      helper = newWorker();
      helper.onmessage = ({ data }) => { const w = waiting.get(data.id); waiting.delete(data.id); if (data.type === 'result') w.done(data.text); else w.bad(new Error(data.message)); };
      helper.onerror = () => { for (const w of waiting.values()) w.bad(new Error('The diagnostics could not be loaded. Reload the page, or use a current browser.')); waiting.clear(); helper = null; };
    }
    return new Promise((done, bad) => { waiting.set(++sequence, { done, bad }); helper.postMessage({ id: sequence, name, args }); });
  }
  async function checked(name, ...args) {
    const r = JSON.parse(await ask(name, ...args));
    if (r.refused) throw new Error(r.refused);
    return r;
  }

  // ---- Jobs ----------------------------------------------------------------------
  const jobs = new Map();
  const active = () => [...jobs.values()].filter((j) => j.state === 'running');
  async function submit(data) {
    if (missing[data.kind]) throw new Error(missing[data.kind]);
    const request = JSON.stringify(data);
    const { kind, target } = await checked('sniff_check', request);
    if (active().length >= LIMITS.jobs) throw new Error('Three diagnostics are already running. Wait for one to finish, or cancel it.');
    if (kind === 'monitor' && active().filter((j) => j.kind === kind).length >= LIMITS.monitors) throw new Error('Two monitors are already running. Stop one first.');
    const job = { id: newId(), kind, target, state: 'running', stage: '', done: 0, total: 0, events: [], error: null };
    const worker = newWorker();
    const crash = (m) => { job.state = 'failed'; job.error = { code: 'internal', message: m || 'The diagnostic stopped unexpectedly.' }; worker.terminate(); };
    worker.onerror = () => crash('The diagnostics could not be loaded. Reload the page, or use a current browser.');
    worker.onmessage = async ({ data: m }) => {
      if (m.type === 'progress') Object.assign(job, m.data);
      else if (m.type === 'event') job.events.push(m.data);
      else if (m.type === 'crash') crash(m.message);
      else {
        worker.terminate();
        try { await keep(job.id, m.text); job.state = JSON.parse(m.text).status === 'cancelled' ? 'cancelled' : 'done'; } catch (e) { crash(e.message); }
      }
    };
    job.cancel = () => worker.postMessage({ cancel: true });
    jobs.set(job.id, job);
    for (const [id, j] of jobs) if (jobs.size > 50 && j.state !== 'running') jobs.delete(id);
    worker.postMessage({ id: 1, name: 'sniff_run', args: [request] });
    return { id: job.id };
  }
  const view = ({ cancel, ...j }) => j;

  // ---- History ----------------------------------------------------------------------
  async function keep(id, text) {
    const summary = await checked('sniff_summary', id, text);
    const item = { id, at: Date.now(), summary, text };
    for (let tries = 0; ; ++tries) {
      try { await put('results', item); break; } catch (e) {
        const old = (await all('results').catch(() => [])).sort((a, b) => a.at - b.at);
        if (e.full && old.length && tries < 4) { for (const r of old.slice(0, Math.ceil(old.length / 4))) await drop('results', r.id); continue; }
        // The finished result still counts, so it stays in memory.
        const d = JSON.parse(text);
        (d.warnings = d.warnings || []).push('This browser could not store the result. Export it if you need it after closing the page.');
        memory.results.set(id, { ...item, text: JSON.stringify(d) });
        return;
      }
    }
    let bytes = 0, n = 0;
    for (const r of await history()) if ((bytes += r.text.length) > LIMITS.bytes || ++n > LIMITS.results) await drop('results', r.id);
  }
  const history = async () => {
    const kept = new Map((await all('results').catch(() => [])).map((r) => [r.id, r]));
    for (const r of memory.results.values()) kept.set(r.id, r);
    return [...kept.values()].sort((a, b) => b.at - a.at);
  };
  async function result(id) {
    const r = memory.results.get(id) || await one('results', id);
    if (!r) throw new Error('There is no result with that id.');
    return r;
  }

  const missing = {
    handshake: 'A browser follows redirects without showing them, so this check needs the SniffIHeartRadio program.',
    cache: 'The RE-MOCT cache is a file on your computer, which a web page cannot reach.',
  };
  async function api(path, method = 'GET', data) {
    const [what, id, action] = path.split('/');
    const route = method + ' ' + what + (id ? '/id' : '') + (action ? '/' + action : '');
    switch (route) {
      case 'GET info': return { ...(await checked('sniff_info')), history: Boolean(await database()), missing };
      case 'GET jobs': return { jobs: [...jobs.values()].reverse().map(view) };
      case 'POST jobs': return submit(data);
      case 'GET jobs/id': if (!jobs.has(id)) throw new Error('There is no job with that id.'); return view(jobs.get(id));
      case 'POST jobs/id/cancel': jobs.get(id)?.cancel(); return { id };
      case 'GET results': return { results: (await history()).map((r) => r.summary) };
      case 'DELETE results': memory.results.clear(); return store('results', true, (s) => { s.clear(); });
      case 'GET results/id': return JSON.parse((await result(id)).text);
      case 'DELETE results/id': return drop('results', id);
      case 'GET stations': return { stations: (await all('stations')).sort((a, b) => a.name.localeCompare(b.name)) };
      case 'POST stations': {
        const s = await checked('sniff_station', JSON.stringify(data));
        // The id follows from the address, so saving one address twice cannot make two entries.
        const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s.target)));
        const item = { id: hex(digest.slice(0, 8)), ...s };
        await put('stations', item);
        return item;
      }
      case 'DELETE stations/id': return drop('stations', id);
      default: throw new Error(missing[what] || 'The browser edition cannot do this.');
    }
  }

  function save(name, text) {
    const url = URL.createObjectURL(new Blob([text]));
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  // ---- Where to run ---------------------------------------------------------------
  const port = /^\d{2,5}$/.test(read('port') || '') ? read('port') : '8787';
  const program = read('where') === 'program';
  const base = 'http://127.0.0.1:' + port;
  window.sniffBackend = program ? {
    base,
    offline: 'The program is not answering at ' + base + '. Start it with: SniffIHeartRadio serve --allow-origin ' + location.origin + (port === '8787' ? '' : ' --port ' + port) + '. Your browser may also ask for permission first.',
    download: async (id, kind, f) => {
      let r;
      try { r = await fetch(base + '/api/v1/results/' + id + '/export?format=' + f); } catch { throw new Error(window.sniffBackend.offline); }
      if (!r.ok) throw new Error(((await r.json().catch(() => ({}))).error || {}).message || 'The program answered HTTP ' + r.status + '.');
      save('sniff-' + kind + '-' + id + '.' + f, await r.text());
    },
  } : {
    api, help: HELP,
    download: async (id, kind, f) => save('sniff-' + kind + '-' + id + '.' + f, await ask('sniff_export', (await result(id)).text, f)),
  };

  const box = document.createElement('div');
  box.className = 'where';
  const label = document.createElement('label');
  const pick = document.createElement('select');
  pick.id = 'where';
  pick.append(new Option('This browser', 'browser', false, !program), new Option('The program on this computer', 'program', false, program));
  pick.addEventListener('change', () => {
    if (active().length && !window.confirm('A diagnostic is still running in this page. Stop it and switch?')) { pick.value = 'browser'; return; }
    write('where', pick.value);
    location.reload();
  });
  label.append('Run in ', pick);
  box.append(label);
  if (program) {
    const p = document.createElement('label');
    const n = document.createElement('input');
    Object.assign(n, { type: 'number', min: 1024, max: 65535, value: port });
    n.addEventListener('change', () => { write('port', n.value); location.reload(); });
    p.append('Port ', n);
    box.append(p);
  }
  document.querySelector('.top').append(box);
})();
