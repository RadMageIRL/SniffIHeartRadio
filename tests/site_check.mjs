// Opens the built website in headless Chrome under its public address and checks
// the pages and the browser edition. Every host name leads to a server in this
// test, which answers with recorded responses and real cross-origin rules.
// Usage: node tests/site_check.mjs <site folder> <SniffIHeartRadio executable> <scratch dir> [screenshot dir]
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, statSync } from 'node:fs';
import https from 'node:https';
import { extname, join, resolve } from 'node:path';
import { launch } from './chrome.mjs';

const [site, exe, scratch, shots] = process.argv.slice(2);
const dir = resolve(scratch, 'site-' + process.pid);
mkdirSync(dir, { recursive: true });
let failures = 0, checks = 0;
const check = (name, ok, detail = '') => { checks++; if (!ok) { failures++; console.log('FAIL ' + name + ' ' + String(detail).slice(0, 600)); } };
const HOST = 'radmageirl.github.io', ORIGIN = 'https://' + HOST, BASE = '/SniffIHeartRadio/';
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png', '.wasm': 'application/wasm' };

execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=test', '-keyout', join(dir, 'key.pem'), '-out', join(dir, 'cert.pem')], { stdio: 'ignore', env: { ...process.env, MSYS_NO_PATHCONV: '1' } });
let scenario = 'song';
const seen = [], notFound = [];
const server = https.createServer({ key: readFileSync(join(dir, 'key.pem')), cert: readFileSync(join(dir, 'cert.pem')) }, (req, res) => {
  const host = req.headers.host, path = req.url.split('?')[0];
  if (host === HOST) {  // GitHub Pages: static files below the project name, nothing else
    let f = path.startsWith(BASE) ? join(site, path.slice(BASE.length)) : '';
    if (f && existsSync(f) && statSync(f).isDirectory()) f = join(f, 'index.html');
    if (!f || !existsSync(f)) { notFound.push(req.url); res.writeHead(404).end(); return; }
    res.writeHead(200, { 'Content-Type': TYPES[extname(f)] || 'application/octet-stream' }).end(readFileSync(f));
    return;
  }
  if (/iheart|ihrhls|\.example$/.test(host)) seen.push({ url: 'https://' + host + req.url, method: req.method, headers: req.headers });  // Chrome calls its own services too
  if (host === 'closed.example') { res.writeHead(200, { 'Content-Type': 'audio/mpeg' }).end('x'); return; }  // no permission for web pages
  const cors = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Expose-Headers': '*' };
  if (host === 'cut.example') {  // promises 9000 bytes, sends nine audio frames and drops the connection
    if (req.method === 'OPTIONS') { res.writeHead(204, { ...cors, 'Access-Control-Allow-Headers': 'Icy-MetaData' }).end(); return; }
    const frame = Buffer.concat([Buffer.from([0xff, 0xf1, 0x50, 0x80, 0x2e, 0x7f, 0xfc]), Buffer.alloc(364, 0x61)]);
    res.writeHead(200, { ...cors, 'Content-Type': 'audio/aac', 'Content-Length': '9000' });
    res.write(Buffer.concat(Array(9).fill(frame)), () => setTimeout(() => req.socket.destroy(), 300));
    return;
  }
  if (host === 'icy.example') {
    if (req.method === 'OPTIONS') { res.writeHead(204, { ...cors, 'Access-Control-Allow-Headers': 'Icy-MetaData' }).end(); return; }
    const titles = req.headers['icy-metadata'] === '1', meta = Buffer.alloc(33);
    meta[0] = 2; meta.write("StreamTitle='Artist - Track';", 1);
    res.writeHead(200, { ...cors, 'Content-Type': 'audio/mpeg', 'icy-name': 'Test radio', ...(titles ? { 'icy-metaint': '1024' } : {}) });
    const t = setInterval(() => res.write(titles ? Buffer.concat([Buffer.alloc(1024), meta]) : Buffer.alloc(1024)), 5);
    res.on('close', () => clearInterval(t));
    return;
  }
  const url = 'https://' + host + req.url;
  const doc = JSON.parse(readFileSync(join(import.meta.dirname, 'fixtures', scenario, 'index.json'), 'utf8'));
  let r = doc.routes.find((x) => (x.prefix ? url.startsWith(x.url) : url === x.url));
  if (r?.sequence) r = r.sequence[0];
  if (!r || r.error) { req.socket.destroy(); return; }
  const body = r.json ? JSON.stringify(r.json) : r.lines ? r.lines.join('\n') + '\n' : r.hex ? Buffer.from(r.hex, 'hex') : r.body || '';
  res.writeHead(r.status ?? 200, { ...r.headers, ...cors }).end(body);
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));

const { js, until, size, theme, shot, problems, sleep, cdp, close } = await launch(join(dir, 'chrome'), shots,
  [`--host-resolver-rules=MAP * 127.0.0.1:${server.address().port}, EXCLUDE 127.0.0.1`, '--ignore-certificate-errors']);
const open = async (path) => { await cdp('Page.navigate', { url: ORIGIN + BASE + path }); await until("document.readyState === 'complete'"); };
const openApp = async () => { await open('app/'); return until("document.querySelector('#version')?.textContent"); };
const text = (sel) => js(`(document.querySelector(${JSON.stringify(sel)})||{}).innerText||''`);
const run = async (kind, target, done = "document.querySelector('#result .exports')") => {
  await js(`document.getElementById('result').replaceChildren(); document.querySelector('#kinds input[value=${kind}]').click(); document.getElementById('target').value=${JSON.stringify(target)}; document.getElementById('go').click()`);
  return until(done, 20000);
};
const has = (t) => (w) => t.includes(w);
const overflow = () => js('document.documentElement.scrollWidth > innerWidth');
const children = [];

try {
  await size(1280, 900); await theme('light');
  // ---- Pages ----
  for (const path of ['', 'guide/']) {
    await open(path);
    check('page ' + path + ' has its title', (await js('document.title')).includes('SniffIHeartRadio'));
    check('page ' + path + ' loads its pictures', await until("[...document.images].filter((i) => i.loading !== 'lazy').every((i) => i.complete && i.naturalWidth > 0)"));
    await shot('site-' + (path ? 'guide' : 'home'));
    const links = await js("[...document.links].map((a) => a.href)");
    for (const l of new Set(links.filter((x) => x.startsWith(ORIGIN)))) {
      const u = new URL(l), f = join(site, u.pathname.slice(BASE.length), u.pathname.endsWith('/') ? 'index.html' : '');
      check('link ' + l, u.pathname.startsWith(BASE) && existsSync(f) && (!u.hash || readFileSync(f, 'utf8').includes(`id="${u.hash.slice(1)}"`)));
    }
    for (const w of [1280, 390]) { await size(w, 844, w < 500); check('no overflow at ' + w + ' on ' + (path || 'home'), !(await overflow())); }
    if (!path) { await sleep(200); await shot('site-home-phone'); }
    await size(1280, 900);
  }
  await theme('dark'); await open(''); await shot('site-home-dark'); await theme('light');

  // ---- Browser edition ----
  check('app starts', await openApp(), problems.join(' | '));
  check('metadata runs', await run('metadata', '4366'), await text('body'));
  check('song shown', (await text('.now .big')) === 'Trans-Siberian Orchestra - Christmas Canon', await text('.now .big'));
  check('all sources agree', (await text('.now')).includes('All sources agree'));
  check('no cache button', !(await text('#result')).includes('RE-MOCT') && (await js("document.getElementById('open-cache').hidden")));
  check('no leaked values', !/\[object|\b(null|undefined|NaN)\b/.test(await text('body')), await text('body'));
  check('stations see no referrer and no cookies', seen.length > 3 && seen.every((x) => !x.headers.referer && !x.headers.cookie));
  check('no permission requests to iHeart', seen.every((x) => x.method === 'GET'), JSON.stringify(seen.map((x) => x.method + x.url)));
  await shot('browser-metadata');
  check('stream runs', await run('stream', '4366') && (await js("document.querySelectorAll('.seg.song').length")) === 3);
  check('latency runs', await run('latency', '4366', "document.querySelector('.chart')"), await text('#result'));
  check('latency has no empty columns', !(await text('#result .table')).includes('TLS') && (await text('.warnings')).includes('The browser measured'));
  await js("document.querySelector('#kinds input[value=handshake]').click()");
  check('handshake is explained', (await text('#kind-help')).includes('needs the SniffIHeartRadio program') && (await js("document.getElementById('go').disabled")));
  await shot('browser-handshake', false);
  await js("document.querySelector('#kinds input[value=metadata]').click()");
  check('run works again', !(await js("document.getElementById('go').disabled")));
  check('icy titles', await run('stream', 'https://icy.example/live') && (await text('.now .big')) === 'Artist - Track', await text('#result'));
  check('a closed server is explained', await run('stream', 'https://closed.example/live') && (await text('#result .error')).includes('does not let web pages read it'), await text('#result'));
  check('and its format is not called a match', (await text('#result')).includes('Inspection not supported') && !(await text('#result')).includes('Confirmed match'), await text('#result'));
  check('a transfer that breaks off is not blamed on access rules', await run('stream', 'https://cut.example/live') && (await text('#result .error')).includes('the transfer broke off') && !(await text('#result')).includes('does not let web pages'), await text('#result'));
  check('and what arrived is shown', ['3339 bytes arrived before the transfer broke off', 'HTTP 200, interrupted', 'AAC in ADTS', 'Failed'].every(has(await text('#result'))), await text('#result'));
  scenario = 'accuracy';
  check('a recording is not playing now', await run('stream', 'https://check.example/recording.m3u8') && ['Probably a recording', 'Nothing identified', 'no change in'].every(has(await text('#result'))), await text('#result'));
  check('a wrong AAC profile is a mismatch', await run('stream', 'https://check.example/profile-wrong.m3u8') && (await text('#result')).includes('Confirmed mismatch: profile'), (await text('#result')));
  scenario = 'song';
  check('plain http is explained', await run('stream', 'http://icy.example/live') && (await text('#result .error')).includes('refuses addresses that start with http'), await text('#result'));
  check('private address refused', await run('stream', 'https://10.1.2.3/') && /private|local/.test(await text('#result .error')), await text('#result'));

  check('exports', (await js(`(async () => {
    const out = []; const real = URL.createObjectURL; URL.createObjectURL = (b) => { out.push(b.text()); return real(b); };
    await sniffBackend.api('results').then(async ({ results }) => { const r = results.find((x) => x.kind === 'metadata'); for (const f of ['json', 'csv', 'md', 'txt']) await sniffBackend.download(r.id, r.kind, f); });
    URL.createObjectURL = real; return (await Promise.all(out)).map((t) => t.includes('Christmas Canon')).join(); })()`)) === 'true,true,true,true');
  await js("document.getElementById('target').value = '4366'; document.getElementById('save-name').value='<b>Breeze</b>'; document.querySelector('#save-form button').click()");
  check('station saved as text', await until("document.querySelector('#saved .pick')?.textContent.startsWith('<b>Breeze')"));
  const before = await js("document.querySelectorAll('#history li').length");
  await openApp();
  check('history and stations survive a reload', await until(`document.querySelectorAll('#history li').length === ${before} && document.querySelectorAll('#saved .pick').length === 1`), before);
  await js("[...document.querySelectorAll('#history .pick')].at(-1).click()");
  check('an old result opens', await until("document.querySelector('.now .big')?.textContent.includes('Christmas Canon')"));

  // ---- Storage trouble ----
  await js("(async () => { for (const n of ['a', 'b']) sniffBackend.api('stations', 'POST', { name: n, target: 'https://radio.example/twice' }); })()");
  check('saving twice makes one station', await until("(async () => (await sniffBackend.api('stations')).stations.filter((s) => s.target.endsWith('/twice')).length === 1)()"));
  await cdp('Storage.clearDataForOrigin', { origin: ORIGIN, storageTypes: 'indexeddb' });
  check('works after the site data was cleared', await run('metadata', '4366') && (await until("document.querySelectorAll('#history .pick').length === 1")), await text('body'));
  // Writes fail as in a full browser until enough old results are gone.
  await js(`window.realPut = IDBObjectStore.prototype.put; window.room = 1;
    Object.defineProperty(IDBTransaction.prototype, 'error', { configurable: true, get() { return new DOMException('full', 'QuotaExceededError'); } });
    IDBObjectStore.prototype.put = function (v) { const t = this.transaction, n = this.count(); n.onsuccess = () => { if (n.result >= room) t.abort(); }; return realPut.call(this, v); }`);
  await run('station', '4366');
  check('a full browser drops the oldest result', await until("document.querySelectorAll('#history .pick').length === 1 && document.querySelector('#history .pick').textContent.includes('Station')"), await text('#history'));
  await js('window.room = 0');
  check('a result is shown when storage is full', await run('metadata', '4366') && (await text('#result .warnings')).includes('could not store the result') && (await text('.now .big')).includes('Christmas Canon'), await text('body'));
  check('a result in memory can be exported', (await js("(async () => { let t; const real = URL.createObjectURL; URL.createObjectURL = (b) => { t = b.text(); return real(b); }; const { results } = await sniffBackend.api('results'); await sniffBackend.download(results[0].id, 'metadata', 'txt'); URL.createObjectURL = real; return t; })()")).includes('Christmas Canon'));
  await js('IDBObjectStore.prototype.put = realPut; delete IDBTransaction.prototype.error');

  await run('monitor', '4366', "document.querySelector('#result tbody tr') && document.querySelector('#status button')?.textContent === 'Stop'");
  await js("document.querySelector('#status button').click()");
  check('monitor stops and keeps its changes', await until("document.querySelector('#result .exports') && document.querySelector('#result tbody tr')"));
  scenario = 'break';
  await run('metadata', '4366');
  check('ad shown', (await text('.now .big')).startsWith('Commercial'), await text('.now .big'));
  await size(390, 844, true); await sleep(200);
  check('no overflow on a phone', !(await overflow()));
  await shot('browser-phone');
  await size(1280, 900);
  await js("document.getElementById('clear').click(); document.getElementById('clear').click()");
  check('history clears', await until("document.querySelectorAll('#history .pick').length === 0"));

  // ---- The page with the program on this computer ----
  const start = (...extra) => new Promise((ok, bad) => {
    const p = spawn(exe, ['serve', '--port', '0', '--no-history', '--cache-file', join(dir, 'cache.json'), '--replay', join(import.meta.dirname, 'fixtures/song'), ...extra]);
    children.push(p);
    p.stdout.on('data', (d) => { const m = String(d).match(/http:\/\/127\.0\.0\.1:(\d+)/); if (m) ok(m[1]); });
    p.on('exit', () => bad(new Error('the program ended')));
  });
  const errors = problems.length;
  await js(`localStorage.setItem('sniff.where', 'program'); localStorage.setItem('sniff.port', '${await start()}')`);
  await open('app/');
  check('the program refuses pages by default', await until("document.getElementById('form-error').textContent.includes('--allow-origin https://radmageirl.github.io')"), await text('#form-error'));
  problems.length = errors;  // the refusal above is logged by Chrome
  await js(`localStorage.setItem('sniff.port', '${await start('--allow-origin', ORIGIN)}')`);
  await openApp();
  check('handshake through the program', await run('handshake', '4366') && (await js("document.querySelectorAll('#result tbody tr').length")) >= 2, await text('body'));
  check('export through the program', (await js("(async () => { let t; const real = URL.createObjectURL; URL.createObjectURL = (b) => { t = b.text(); return real(b); }; const { results } = await api('results'); await sniffBackend.download(results[0].id, 'handshake', 'txt'); URL.createObjectURL = real; return t; })()")).includes('handshake'));
  await shot('browser-with-program', false);
  check('a failed export says so', (await js("sniffBackend.download('0123456789abcdef', 'metadata', 'csv').then(() => 'saved', (e) => e.message)")).includes('no result'));
  await js("const p = document.getElementById('where'); p.value = 'browser'; p.dispatchEvent(new Event('change'))");
  check('back to the browser', await until("document.getElementById('where')?.value === 'browser' && document.querySelector('#version')?.textContent && !sniffBackend.base"));

  check('nothing missing on the site', notFound.length === 0, notFound.join());
  const real = problems.filter((p) => !/closed\.example|ERR_FAILED|0123456789abcdef/.test(p));  // refused on purpose above
  check('no page errors', real.length === 0, real.join(' | '));
} catch (e) { failures++; console.log('FAIL ' + e.stack); }
await close();
for (const c of children) c.kill();
server.close(); server.closeAllConnections();
console.log(failures ? `${failures} of ${checks} site checks failed` : `${checks} site checks passed`);
process.exit(failures ? 1 : 0);
