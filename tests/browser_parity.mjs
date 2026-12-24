// Runs the browser edition's WebAssembly module on recorded responses and checks
// that it reaches the same answers as the native program. No browser is needed.
// Usage: node tests/browser_parity.mjs <folder with sniff.js> <SniffIHeartRadio executable>
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import { Host, call } from '../web/browser/host.js';

const [folder, exe] = process.argv.slice(2);
const { default: createSniff } = await import(pathToFileURL(resolve(folder, 'sniff.js')));
let checks = 0, failures = 0;
const check = (name, ok, detail = '') => { checks++; if (!ok) { failures++; console.log('FAIL ' + name + ' ' + (typeof detail === 'string' ? detail : JSON.stringify(detail)).slice(0, 700)); } };

// Answers like a browser: follows redirects, and hides the reason for a failure.
function recorded(scenario) {
  const doc = JSON.parse(readFileSync(join(import.meta.dirname, 'fixtures', scenario, 'index.json'), 'utf8'));
  const hits = new Map(), asked = [];
  const answer = (url) => {
    const r = doc.routes.find((x) => (x.prefix ? url.startsWith(x.url) : url === x.url));
    if (!r?.sequence?.length) return r;
    const n = hits.get(r) || 0;
    hits.set(r, n + 1);
    return r.sequence[Math.min(n, r.sequence.length - 1)];
  };
  const request = async (url, init) => {
    asked.push({ url, init });
    let r = answer(url), redirected = false;
    for (let n = 0; r?.headers?.Location || r?.headers?.location; n++) {
      if (n > 5) throw new TypeError('Failed to fetch');
      url = new URL(r.headers.Location || r.headers.location, url).href;
      redirected = true;
      r = answer(url);
    }
    if (!r || r.error) throw new TypeError('Failed to fetch');
    const bytes = r.json ? Buffer.from(JSON.stringify(r.json)) : r.lines ? Buffer.from(r.lines.join('\n') + '\n') : r.hex ? Buffer.from(r.hex, 'hex') : Buffer.from(r.body || '');
    const chunks = [];
    for (let i = 0; i < bytes.length; i += 512) chunks.push(new Uint8Array(bytes.subarray(i, i + 512)));
    // Fetch reports a transfer that breaks off as an error of the body, after the headers were delivered.
    return { status: r.status ?? 200, headers: new Headers(r.headers || {}), url, redirected, body: new ReadableStream({ pull(c) { const x = chunks.shift(); if (x) c.enqueue(x); else if (r.cut) c.error(new TypeError('network error')); else c.close(); } }) };
  };
  return { request, asked, now: doc.now };
}
async function browser(scenario, body, setup = {}) {
  const r = recorded(scenario), events = [];
  const host = new Host({ request: setup.request || r.request, secure: setup.secure ?? true, now: () => r.now, wait: async () => {}, emit: (type, data) => { if (type === 'event') events.push(data); if (setup.emit) setup.emit(type, data, host); } });
  const module = await createSniff({ host });
  const d = JSON.parse(await call(module, 'sniff_run', [JSON.stringify(body)]));
  return { d, events, asked: r.asked, module };
}
const native = (scenario, args) => {
  try { return JSON.parse(execFileSync(exe, [...args, '--format', 'json', '--replay', join(import.meta.dirname, 'fixtures', scenario)], { maxBuffer: 1 << 28 })); }
  catch (e) { return JSON.parse(e.stdout); }  // no data and failures exit with a code of their own
};
// What a browser cannot see is removed from both sides; everything else must match.
const strip = (v) => {
  if (Array.isArray(v)) return v.map(strip);
  if (typeof v === 'string') return v.replace(/(could not be read, so [^.]* (?:was not checked|is not known)\.) .*/, '$1');  // the reason after it is worded for each edition
  if (!v || typeof v !== 'object') return v;
  // A browser reports every connection problem the same way.
  if (['dns', 'connect', 'tls', 'network', 'browser_blocked'].includes(v.code)) return { code: 'unreachable' };
  // The same goes for a segment without a recording. What a page says then is checked further down.
  if (v.reason === 'browser_blocked' || v.reason === 'unreadable') v = { ...v, reason: 'unread', result: 'unread' };
  if ('key_endpoint' in v) v = { ...v, browser_blocked: false, note: String(v.note).replace(/ ?The browser refused the request\. .*/, '') };
  return Object.fromEntries(Object.entries(v).filter(([k]) => !['timings', 'redirects', 'tool', 'duration_ms', 'warnings', 'exchanges', 'first_byte', 'total', 'remote_ip', 'observed_s', 'at', 'headers_hidden', 'seconds'].includes(k)).map(([k, x]) => [k, strip(x)]));
};
const difference = (a, b, path = '') => {
  if (isDeepStrictEqual(a, b)) return '';
  if (a && b && typeof a === 'object' && typeof b === 'object') for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) { const d = difference(a[k], b[k], path + '/' + k); if (d) return d; }
  return path + ': browser ' + JSON.stringify(a)?.slice(0, 200) + ' native ' + JSON.stringify(b)?.slice(0, 200);
};

const ICY = JSON.parse(readFileSync(join(import.meta.dirname, 'fixtures/icy/index.json'), 'utf8')).routes[0].url;
for (const [scenario, kind, target, options, args] of [
  ['song', 'metadata', '4366', {}, []], ['song', 'metadata', '4366', { id3: false, all_endpoints: true }, ['--no-id3', '--all-endpoints']],
  ['song', 'station', 'zc4366', {}, []], ['song', 'stream', '4366', {}, []], ['song', 'report', '4366', { samples: 2 }, ['--samples', '2']],
  ['song', 'latency', '4366', { samples: 3, interval: 2 }, ['--samples', '3', '--interval', '2']],
  ['break', 'metadata', '4366', {}, []], ['break', 'stream', '4366', {}, []],
  ['malformed', 'metadata', '4366', {}, []], ['malformed', 'station', '4366', {}, []], ['missing', 'metadata', '4366', {}, []], ['missing', 'station', '4366', {}, []],
  ['icy', 'stream', ICY, {}, []], ['icy', 'metadata', ICY, {}, []],
  ...['good', 'wrong', 'missing'].map((x) => ['separate', 'stream', `https://video.example/${x}.m3u8`, {}, []]),
  ...['open.m3u8', 'stated.m3u8', 'offset.m3u8', 'ranged.m3u8', 'late.m3u8', 'picture.m3u8', 'halfopen.m3u8', 'session.m3u8', 'boxed.m3u8', 'wrongkey.m3u8', 'login.m3u8', 'refused.m3u8', 'page.m3u8', 'untrue.m3u8', 'rotating.m3u8', 'sample.m3u8', 'fairplay.m3u8', 'multi.m3u8', 'unknown.m3u8', 'manifest.mpd'].map((x) => ['protected', 'stream', 'https://key.example/' + x, {}, []]),
  ...['live.m3u8', 'event.m3u8', 'recording.m3u8', 'vod.m3u8', 'window.m3u8', 'growing.m3u8', 'open-vod.m3u8', 'cut-segment.m3u8', 'cut.aac', 'cut-early.aac', 'cut.m3u8', 'cut-503', 'profile-wrong.m3u8', 'profile-right.m3u8'].map((x) => ['accuracy', 'stream', 'https://check.example/' + x, {}, []]),
  ['accuracy', 'metadata', 'https://check.example/recording.m3u8', {}, []], ['accuracy', 'latency', 'https://check.example/growing.m3u8', { samples: 3, interval: 2 }, ['--samples', '3', '--interval', '2']],
  ['accuracy', 'latency', 'https://check.example/recording.m3u8', { samples: 5, interval: 2 }, ['--samples', '5', '--interval', '2']],
]) {
  const name = scenario + ' ' + kind + ' ' + target.split('/').pop() + ' ' + JSON.stringify(options);
  const { d } = await browser(scenario, { kind, target, options }, { secure: !target.startsWith('http:') });
  const a = strip(d), b = strip(native(scenario, [kind, target, ...args]));
  check(name + ' matches the program', isDeepStrictEqual(a, b), difference(a, b));
  check(name + ' names its edition', d.tool.edition === 'browser');
  check(name + ' carries no token', !/rj-tok=(?!REDACTED)|FIXTURE(?!TOKEN|DIGITAL)|FIXTUREKEYTOKEN|666978747572652d|46495854555245|RklYVF/.test(JSON.stringify(d)));
}

// ---- What only a browser does -----------------------------------------------------
{
  const { d, asked } = await browser('song', { kind: 'metadata', target: '4366' });
  check('no cookies and no referrer', asked.every((x) => x.init.credentials === 'omit' && x.init.referrerPolicy === 'no-referrer'));
  check('only simple requests', asked.every((x) => Object.keys(x.init.headers).join() === 'Accept'), asked.map((x) => x.init.headers));
  const moved = d.exchanges.find((x) => x.redirects.length > 1);
  check('a followed redirect is shown as hidden', moved && moved.redirects[0].status === 0 && moved.final_url !== moved.url, moved?.redirects);
}
{
  const { d } = await browser('down', { kind: 'metadata', target: '4366' });
  check('an unreadable stream is not a format match', d.stream.audio.result === 'unsupported' && d.stream.audio.reason === 'browser_blocked', d.stream.audio);
  check('an unreadable server is a browser limit', d.status === 'failed' && d.sources.every((s) => !s.error || s.error.code === 'browser_blocked'), d.error);
}
{
  const { d } = await browser('accuracy', { kind: 'stream', target: 'https://check.example/cut.aac' }), x = d.exchanges[0];
  check('a transfer that broke off is not called a browser limit', d.error?.code === 'network' && x.outcome === 'interrupted' && x.failed_during === 'body' && x.interruption === 'unknown' && x.status === 200, [d.error, x]);
  check('and what arrived is counted', x.bytes === d.stream.partial.bytes && x.bytes > 0 && d.stream.audio.format === 'AAC in ADTS' && d.stream.audio.from_partial, [x.bytes, d.stream.partial]);
  const c = (await browser('accuracy', { kind: 'stream', target: 'https://check.example/certificate' })).d;
  check('a refused certificate is not named by a page', c.error?.code === 'browser_blocked' && c.exchanges[0].outcome === 'browser_blocked' && c.exchanges[0].tls === null && !/issuer|expired|authority/i.test(JSON.stringify(c)), [c.error, c.exchanges[0]]);
}
{
  const { d, asked } = await browser('song', { kind: 'stream', target: 'http://radio.example/live' });
  check('and the format counts as not inspected', d.stream.audio.result === 'unsupported' && d.stream.audio.reason === 'browser_blocked' && !d.stream.audio.declared.length, d.stream.audio);
  check('plain http is refused without a request', d.error?.code === 'browser_blocked' && asked.length === 0, d.error);
}
{
  const { d } = await browser('song', { kind: 'stream', target: 'https://192.168.1.4/live' });
  check('private addresses are refused', d.error?.code === 'blocked_destination', d.error);
}
{
  const request = async () => ({ status: 200, headers: new Headers({ 'content-type': 'audio/mpeg' }), redirected: true, url: 'https://10.0.0.8/x', body: null });
  const { d } = await browser('song', { kind: 'stream', target: 'https://radio.example/live' }, { request });
  check('a redirect to a private address is refused', d.error?.code === 'blocked_destination', d.error);
}
{
  let sent = 0;
  const request = async (url, init) => ({ status: 200, headers: new Headers({ 'content-type': 'audio/mpeg' }), redirected: false, url, body: new ReadableStream({ pull(c) { sent += 4096; c.enqueue(new Uint8Array(4096)); }, cancel() { sent = -sent; } }), init });
  const { d } = await browser('song', { kind: 'stream', target: 'https://radio.example/live' }, { request });
  check('an endless stream is cut off', d.status === 'ok' && sent !== 0 && Math.abs(sent) < 2e6, [d.status, d.error, sent]);
}
{
  const { d, events } = await browser('song', { kind: 'monitor', target: '4366', options: { interval: 5, duration: 3600 } }, { emit: (type, data, host) => { if (type === 'progress' && data.done >= 2) host.cancel(); } });
  check('a monitor reports and can be stopped', events.length === 1 && d.events.length === 1 && d.status === 'cancelled', [d.status, events.length]);
}
for (const at of [3, 4]) {  // stopped while a request runs, not between two of them
  const r = recorded('song');
  let n = 0, host;
  const { d, events } = await browser('song', { kind: 'monitor', target: '4366', options: { interval: 5, duration: 3600 } }, {
    emit: (t, x, h) => { host = h; },
    request: async (url, init) => { if (++n === at) { host.cancel(); throw new DOMException('stopped', 'AbortError'); } return r.request(url, init); } });
  check('stopping a monitor during request ' + at + ' is not an outage', n >= at && !JSON.stringify(events).includes('Not reachable') && !d.monitor?.failed_ticks, [n, events, d.monitor]);
}
{
  const late = (ms) => new Promise((done) => setTimeout(done, ms));
  const request = async (url, init) => { await late(60); if (init.headers['Icy-MetaData']) throw new TypeError('Failed to fetch'); return { status: 200, headers: new Headers({ 'content-type': 'audio/mpeg', 'icy-name': 'Radio M\u00c3\u00a1laga' }), redirected: false, url, body: new ReadableStream({ pull(c) { c.enqueue(new Uint8Array(4096)); } }) }; };
  const { d } = await browser('song', { kind: 'stream', target: 'https://radio.example/live' }, { request });
  const t = d.exchanges[0].timings;
  check('the first byte time covers one request', t.first_byte_ms >= 50 && t.first_byte_ms < 110 && t.total_ms >= t.first_byte_ms, t);
  check('header text keeps its accents', d.stream.icy.name === 'Radio M\u00e1laga', d.stream.icy.name);
  check('hidden headers are mentioned', /does not let web pages see it/.test(JSON.stringify(d.sources)), d.sources);
}
{
  const frame = Buffer.concat([Buffer.from([0xff, 0xf1, 0x50, 0x80, 0x2e, 0x7f, 0xfc]), Buffer.alloc(364, 0x61)]), audio = Buffer.concat(Array(40).fill(frame));  // ADTS, 44.1 kHz stereo
  const request = async (url) => ({ status: 200, headers: new Headers({ 'content-type': 'audio/mpeg' }), redirected: false, url, body: new Blob([audio]).stream() });
  const a = (await browser('song', { kind: 'stream', target: 'https://radio.example/live.mp3' }, { request })).d.stream.audio;
  check('a page identifies the format from the data', a.result === 'mismatch' && a.format === 'AAC in ADTS', a);
  const open = recorded('separate'), closed = async (url, init) => { if (/audio|a7/.test(url)) throw new TypeError('Failed to fetch'); return open.request(url, init); };
  const b = (await browser('separate', { kind: 'stream', target: 'https://video.example/good.m3u8' }, { request: closed })).d.stream.audio;
  check('an audio track closed to web pages is not verified', b.result === 'unsupported' && b.reason === 'browser_blocked' && b.declared[0].verdict === 'unverified' && b.format === '', b);
  check('a page says that declarations can be hidden', a.headers_hidden === true && a.declared_kbps === null, a);
}
{
  const open = recorded('protected'), without = (part) => async (url, init) => { if (url.includes(part)) throw new TypeError('Failed to fetch'); return open.request(url, init); };
  const p = async (name, part) => (await browser('protected', { kind: 'stream', target: `https://key.example/${name}.m3u8` }, { request: without(part) })).d.stream.protection;
  const key = await p('open', '/keys/'), data = await p('open', 'open-7'), clear = await p('untrue', '.m3u8');
  check('a key server closed to web pages is a browser limit', key.class === 'encrypted' && key.key_endpoint.state === 'browser_blocked' && key.browser_blocked && /says nothing about protection/.test(key.note), key);
  check('a closed segment leaves only the declaration', data.class === 'encrypted' && data.confidence === 'declared' && data.browser_blocked, data);
  const init = await p('noinit', 'gone-init');
  check('a closed initialization section is a browser limit', init.class === 'not_signaled' && init.browser_blocked, init);
  check('a closed stream is not called protected', clear.class === 'unchecked' && clear.browser_blocked, clear);
}
{
  const { module } = await browser('song', { kind: 'station', target: '4366' });
  const refused = async (body) => JSON.parse(await call(module, 'sniff_check', [JSON.stringify(body)])).refused;
  check('bad requests are refused', /Unknown diagnostic/.test(await refused({ kind: 'x', target: '1' })) && /Enter a station/.test(await refused({ kind: 'metadata', target: ' ' })));
  const doc = native('song', ['metadata', '4366']);
  for (const [f, a] of [['csv', 'csv'], ['md', 'md'], ['json', 'json']]) {
    let out = execFileSync(exe, ['metadata', '4366', '--format', a, '--replay', join(import.meta.dirname, 'fixtures/song')], { maxBuffer: 1 << 28 }).toString();
    const mine = await call(module, 'sniff_export', [f === 'json' ? out : JSON.stringify(doc), f]);
    if (f !== 'csv') out = out.replaceAll('\r\n', '\n');
    const still = (s) => s.replace(/\d+(\.\d+)? ms/g, 'N ms').replace(/"duration_ms": \d+/g, '');
    check(f + ' export is the same text', still(mine) === still(out), difference(still(mine).split('\n'), still(out).split('\n')));
  }
  check('a session token is not saved', /session token/.test(JSON.parse(await call(module, 'sniff_station', [JSON.stringify({ name: 'x', target: 'https://a.example/hls.m3u8?rj-tok=abc' })])).refused));
}
console.log(failures ? `${failures} of ${checks} browser parity checks failed` : `${checks} browser parity checks passed`);
process.exit(failures ? 1 : 0);
