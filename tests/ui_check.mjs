// Drives the web interface in headless Chrome and checks what a person would see.
// Usage: node tests/ui_check.mjs <SniffIHeartRadio executable> <scratch dir> [screenshot dir]
import { spawn } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { launch } from './chrome.mjs';

const [exe, scratch, shots] = process.argv.slice(2);
const dir = resolve(scratch, 'ui-' + process.pid);
mkdirSync(dir, { recursive: true });
const children = [];
let failures = 0, checks = 0;
const check = (name, ok, detail = '') => { checks++; if (!ok) { failures++; console.log('FAIL ' + name + ' ' + detail); } };
const { js, until, size, theme, shot, problems, sleep, cdp, close } = await launch(join(dir, 'chrome'), shots);

async function serve(scenario) {
  const p = spawn(exe, ['serve', '--port', '0', '--no-history', '--cache-file', join(dir, scenario + '-cache.json'), '--replay', join(import.meta.dirname, 'fixtures', scenario)]);
  children.push(p);
  return await new Promise((ok, bad) => {
    p.stdout.on('data', (d) => { const m = String(d).match(/http:\S+\//); if (m) ok(m[0]); });
    p.on('exit', () => bad(new Error('server ended')));
  });
}

const open = async (url) => { await cdp('Page.navigate', { url }); await until("document.readyState==='complete' && document.querySelector('#version')?.textContent"); };
const run = async (kind, target) => {
  await js(`document.getElementById('result').replaceChildren(); document.querySelector('#kinds input[value=${kind}]').click(); document.getElementById('target').value=${JSON.stringify(target)}; document.getElementById('go').click()`);
  return until("document.querySelector('#result .exports')");
};
const text = (sel) => js(`(document.querySelector(${JSON.stringify(sel)})||{}).innerText||''`);
const overflow = () => js('document.documentElement.scrollWidth > innerWidth');

try {
  await size(1280, 900); await theme('light');
  const song = await serve('song');
  await open(song);
  check('empty state', (await text('#result')).includes('Enter a station id'));
  await shot('start', false);
  await js("document.getElementById('go').click()");
  check('empty address refused', (await text('#form-error')).includes('Enter a station id'));

  check('metadata runs', await run('metadata', '4366'));
  check('song shown', (await text('.now .big')) === 'Trans-Siberian Orchestra - Christmas Canon', await text('.now .big'));
  check('confidence shown', (await text('.now .badge')) === 'Confirmed');
  check('station name', (await text('#result')).includes('92.5 The Breeze'));
  check('no raw objects', !/\[object|\bfalse\b|\bnull\b|undefined|NaN/.test(await text('body')));
  check('no overflow at 1280', !(await overflow()));
  await js("[...document.querySelectorAll('.requests > details')].find(d=>d.innerText.includes('application')||d.innerText.toLowerCase().includes('current track')).open=true");
  check('formatted body', await until("(document.querySelector('.requests pre')||{}).textContent?.includes('\\n  ')"));
  await js("[...document.querySelectorAll('.toggle button')].find(b=>b.textContent==='Raw').click()");
  check('raw body', !(await js("document.querySelector('.requests pre').textContent")).includes('\n  "'));
  await js("document.querySelectorAll('.requests > details').forEach(d=>d.open=false)");
  await shot('metadata-light');
  check('exports', (await js("Promise.all([...document.querySelectorAll('.exports a')].map(a=>fetch(a.href).then(r=>r.status)))")).join() === '200,200,200,200');
  await js("[...document.querySelectorAll('button')].find(b=>b.textContent==='Save to RE-MOCT cache').click()");
  check('cache save', await until("document.querySelector('#result').innerText.includes('Saved zc4366')"));
  await js("document.getElementById('open-cache').click()");
  check('cache dialog', await until("document.querySelector('#cache-body').innerText.includes('92.5 The Breeze')"));
  await js("document.getElementById('close-cache').click()");
  await js("document.getElementById('save-name').value='<img src=x onerror=alert(1)>'; document.querySelector('#save-form button').click()");
  check('saved station is text', await until("document.querySelector('#saved .pick')?.textContent.startsWith('<img')") && !(await js("!!document.querySelector('#saved img')")));
  await js("document.querySelector('#saved .drop').click()");
  check('saved station removed', await until("document.querySelector('#saved').innerText.includes('No saved')"));
  check('stream runs', await run('stream', '4366'));
  check('segments shown', (await js("document.querySelectorAll('.seg.song').length")) === 3);
  check('handshake runs', await run('handshake', '4366'));
  check('hops shown', (await js("document.querySelectorAll('#result tbody tr').length")) >= 2);

  await js("document.querySelector('#kinds input[value=monitor]').click(); document.querySelector('#options input[name=interval]').value='5'; document.getElementById('go').click()");
  check('monitor event', await until("document.querySelector('#result tbody tr') && document.querySelector('#status button')?.textContent==='Stop'"));
  const words = await text('body');
  check('no leaked values', !/\b(null|undefined|NaN)\b/.test(words), words);
  await shot('monitor', false);
  await open(song);
  check('a running monitor is listed after a reload', await until("document.querySelector('#active .pick')?.textContent.startsWith('Monitor is running')"));
  await js("document.querySelector('#active .pick').click()");
  check('it can be reopened', await until("document.querySelector('#status button')?.textContent==='Stop'"));
  await js("document.querySelector('#status button').click()");
  check('monitor stops', await until("document.querySelector('#result .exports') && document.getElementById('status').hidden"));
  check('history lists runs', (await js("document.querySelectorAll('#history li').length")) === 4, String(await js("document.querySelectorAll('#history li').length")));

  const apart = await serve('separate');
  await open(apart);
  for (const [name, words] of [['good', 'Confirmed match'], ['wrong', 'Confirmed mismatch: format'], ['missing', 'Declared but not verified']]) {
    await run('stream', `https://video.example/${name}.m3u8`);
    const t = await text('#result');
    check('separate audio track: ' + name, t.includes(words) && t.includes('Separate playlist, English, en') && (name !== 'missing' || !t.includes('Confirmed')), t);
    check('format section is clean: ' + name, !/\bnull|\bfalse\b|undefined|NaN|\[object/.test(t), t);
    if (name === 'wrong') { await shot('format-mismatch'); await size(390, 844, true); check('format section fits a phone', !(await overflow())); await size(1280, 900); }
  }

  const lock = await serve('protected');
  await open(lock);
  for (const [name, words] of [['open.m3u8', ['Ordinary encryption', 'Verified, audio came out', 'keys/open.key?REDACTED']], ['login.m3u8', ['Asks for a login (HTTP 401)', 'not DRM by itself']], ['multi.m3u8', ['DRM', 'Google Widevine (confirmed', 'Microsoft PlayReady']],
    ['picture.m3u8', ['Verified, a readable container came out', 'no audio was in the part']], ['rotating.m3u8', ['2 keys, 1 changes', '3 of 4 listed']], ['untrue.m3u8', ['Not encrypted']], ['manifest.mpd', ['DRM', 'DASH manifest']]]) {
    await run('stream', 'https://key.example/' + name);
    const t = await text('#result');
    check('protection: ' + name, words.every((w) => t.includes(w)), t);
    check('protection is clean: ' + name, !/\bnull|\bfalse\b|undefined|NaN|\[object|FIXTURE/.test(t), t);
    if (name === 'multi.m3u8') { await shot('protection-drm'); await size(390, 844, true); check('protection fits a phone', !(await overflow())); await size(1280, 900); }
    if (name === 'open.m3u8') await shot('protection-ordinary');
  }

  const life = await serve('accuracy');
  await open(life);
  for (const [name, words] of [['recording.m3u8', ['Probably a recording', 'start at 2.5 s (precise)', 'no change in', 'Nothing identified', 'Ended']], ['growing.m3u8', ['Contradictory', '1 added and 0 removed', 'it changed between two reads']], ['live.m3u8', ['Movement was not observed', 'Song 53']],
    ['window.m3u8', ['Probably the end of a stopped stream']], ['cut.aac', ['bytes arrived before the transfer broke off', 'HTTP 200, interrupted', 'Failed', 'AAC in ADTS']], ['cut-segment.m3u8', ['Broke off after', 'Partly complete']],
    ['profile-wrong.m3u8', ['Confirmed mismatch: profile', 'which is AAC LC, but the data is xHE-AAC', 'Declared profile: mismatch']], ['certificate', ['Refused, nothing was requested', 'The server may leave out an intermediate certificate.', 'Only the first problem']]]) {
    await run('stream', 'https://check.example/' + name);
    const t = await text('#result');
    check('accuracy: ' + name, words.every((w) => t.includes(w)), words.filter((w) => !t.includes(w)) + ' missing in ' + t);
    check('accuracy is clean: ' + name, !/\bnull|\bfalse\b|undefined|NaN|\[object/.test(t), t);
    if (['growing.m3u8', 'certificate', 'profile-wrong.m3u8', 'cut.aac'].includes(name)) { await shot('accuracy-' + name.split('.')[0]); await size(390, 844, true); check(name + ' fits a phone', !(await overflow())); await size(1280, 900); }
  }

  await js("document.getElementById('result').replaceChildren(); document.querySelector('#kinds input[value=latency]').click(); document.getElementById('target').value='https://check.example/recording.m3u8'; document.getElementById('go').click()");
  await until("document.querySelector('#result .exports')", 60000);
  { const t = await text('#result'); check('latency names a complete playlist', t.includes('Probably a recording') && t.includes('No movement, the playlist is complete') && !t.includes('Stalled'), t); }

  const brk = await serve('break');
  await theme('dark');
  await open(brk);
  await run('metadata', '4366');
  check('ad shown', (await text('.now .big')).startsWith('Commercial'), await text('.now .big'));
  check('stale shown', (await text('#result')).includes('Out of date'));
  await shot('metadata-dark');
  await size(390, 844, true);
  await sleep(300);
  check('no overflow at 390', !(await overflow()));
  await shot('metadata-phone');
  await size(1280, 900); await theme('light');

  const down = await serve('down');
  await open(down);
  await run('metadata', '4366');
  check('failure shown', (await text('#result .badge')) === 'Failed' && (await js("!!document.querySelector('#result .error')")), await text('#result'));
  check('failure has no leaked values', !/\bnull\b|undefined|NaN|\[object/.test(await text('body')));
  await shot('failure', false);
  await run('stream', 'http://127.0.0.1/admin');
  check('blocked address shown', /private|local|blocked/i.test(await text('#result .error')), await text('#result'));
  check('no page errors', problems.length === 0, problems.join(' | '));
} catch (e) { failures++; console.log('FAIL ' + e.stack); }
await close();
for (const c of children) c.kill();
console.log(failures ? `${failures} of ${checks} UI checks failed` : `${checks} UI checks passed`);
process.exit(failures ? 1 : 0);
