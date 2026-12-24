// Starts headless Chrome and wraps the few DevTools commands the page tests need.
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const chromePath = process.env.CHROME || ['C:/Program Files/Google/Chrome/Application/chrome.exe', '/usr/bin/google-chrome', '/usr/bin/chromium'].find(existsSync);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export async function launch(profile, shots, flags = []) {
  if (shots) mkdirSync(shots, { recursive: true });
  const chrome = spawn(chromePath, ['--headless=new', '--remote-debugging-port=0', '--user-data-dir=' + profile, '--no-first-run', '--hide-scrollbars', ...flags, 'about:blank'], { stdio: 'ignore' });
  const portFile = join(profile, 'DevToolsActivePort');
  for (let i = 0; i < 100 && !existsSync(portFile); i++) await sleep(100);
  await sleep(200);
  const port = readFileSync(portFile, 'utf8').split('\n')[0];
  const targets = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
  const ws = new WebSocket(targets.find((t) => t.type === 'page').webSocketDebuggerUrl);
  await new Promise((r) => { ws.onopen = r; });
  let seq = 0;
  const waiting = new Map(), problems = [];
  ws.onmessage = (m) => {
    const d = JSON.parse(m.data);
    if (d.id) { waiting.get(d.id)(d); waiting.delete(d.id); }
    if (d.method === 'Runtime.exceptionThrown') problems.push(d.params.exceptionDetails.exception?.description || d.params.exceptionDetails.text);
    if (d.method === 'Log.entryAdded' && d.params.entry.level === 'error') problems.push(d.params.entry.text + ' ' + (d.params.entry.url || ''));
  };
  const cdp = (method, params = {}) => new Promise((r) => { waiting.set(++seq, r); ws.send(JSON.stringify({ id: seq, method, params })); });
  const js = async (expression) => {
    const r = await cdp('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (r.result.exceptionDetails) throw new Error(expression + ': ' + r.result.exceptionDetails.exception?.description);
    return r.result.result.value;
  };
  const until = async (expression, ms = 15000) => { for (let t = 0; t < ms; t += 100) { if (await js(expression)) return true; await sleep(100); } return false; };
  const size = (width, height, mobile = false) => cdp('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: mobile ? 2 : 1, mobile });
  const theme = (v) => cdp('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: v }] });
  async function shot(name, full = true) {
    if (!shots) return;
    const h = full ? await js('Math.min(4000, document.documentElement.scrollHeight)') : 0;
    const w = await js('innerWidth');
    const r = await cdp('Page.captureScreenshot', { format: 'png', captureBeyondViewport: full, ...(full ? { clip: { x: 0, y: 0, width: w, height: h, scale: 1 } } : {}) });
    writeFileSync(join(shots, name + '.png'), Buffer.from(r.result.data, 'base64'));
  }
  // On Windows the started process can be a launcher, so killing it would leave the browser running.
  const close = async () => { await Promise.race([cdp('Browser.close'), new Promise((r) => { ws.onclose = r; }), sleep(3000)]); chrome.kill(); };
  await cdp('Page.enable'); await cdp('Runtime.enable'); await cdp('Log.enable');
  return { js, until, size, theme, shot, problems, sleep, cdp, close };
}
