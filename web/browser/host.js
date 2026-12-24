// Network access for the browser edition. src/browser/browser.cpp calls these
// functions, so the diagnostics see the same responses as in the program, within
// the limits a browser sets: no plain http from an https page, no redirect steps,
// and only servers that allow web pages to read them.
const NEEDS_PROGRAM = ' The SniffIHeartRadio program does not have this limit.';

export class Host {
  constructor({ request = (url, init) => fetch(url, init), secure = false, emit = () => {}, now = () => Date.now() / 1000, wait } = {}) {
    Object.assign(this, { request, secure, emit, now, cancelled: false });
    if (wait) this.sleep = wait;
    this.reset();
  }

  reset() { this.controllers = []; this.reader = null; this.error = null; this.timedOut = false; this.started = performance.now(); this.firstByte = -1; }

  async get(url, headers) {
    const c = new AbortController();
    this.controllers.push(c);
    // Nothing about the person goes along: no cookies, no referrer.
    const response = await this.request(url, { headers, signal: c.signal, cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer' });
    return { response, stop: () => c.abort() };
  }

  async open(url, headerText, timeout) {
    this.reset();
    const asked = JSON.parse(headerText);
    if (this.cancelled) return this.failed();
    if (this.secure && url.startsWith('http:')) {
      return JSON.stringify({ error: { code: 'browser_blocked', message: 'This page uses https, so the browser refuses addresses that start with http.' + NEEDS_PROGRAM } });
    }
    this.timer = setTimeout(() => { this.timedOut = true; this.abort(); }, timeout);
    // Accept is the only header sent at first. Any other one makes the browser ask the server for permission, which most refuse.
    const headers = asked.Accept ? { Accept: asked.Accept } : {};
    let got;
    try { got = await this.get(url, headers); } catch { return this.failed(); }
    // Only the plain request is timed. Asking for titles is extra work of the browser edition.
    this.firstByte = performance.now() - this.started;
    const type = got.response.headers.get('content-type') || '';
    if (asked['Icy-MetaData'] && /^audio\//i.test(type) && !/mpegurl|scpls/i.test(type) && !got.response.headers.get('icy-metaint')) {
      // An audio stream may offer titles when asked. If the question is refused, the plain answer still counts.
      try {
        const again = await this.get(url, { ...headers, 'Icy-MetaData': '1' });
        got.stop();
        got = again;
      } catch { if (this.cancelled || this.timedOut) return this.failed(); }
      this.started = performance.now() - this.firstByte;
    }
    const r = got.response;
    this.reader = r.body ? r.body.getReader() : null;
    return JSON.stringify({ status: r.status, url: r.redirected ? r.url : '', headers: Object.fromEntries(r.headers) });
  }

  // The next bytes, 0 at the end, or -1 after a failure.
  async read() {
    if (!this.reader) return 0;
    try {
      for (;;) {
        const { done, value } = await this.reader.read();
        if (done) return 0;
        if (value.length) return value;
      }
    } catch { this.failed(true); return -1; }
  }

  finish() {
    clearTimeout(this.timer);
    this.abort();
    return JSON.stringify({ first_byte: this.firstByte, total: performance.now() - this.started, error: this.error });
  }

  // `answered`: the headers had arrived, so the server was reached and lets this page read it.
  failed(answered = false) {
    clearTimeout(this.timer);
    this.error = this.cancelled ? { code: 'cancelled', message: 'Cancelled.' }
      : this.timedOut ? { code: 'timeout', message: 'The server did not answer in time.' }
        : answered ? { code: 'network', message: 'The server answered, but the transfer broke off. A browser does not say why.' }
        : { code: 'browser_blocked', message: 'The browser could not read this address. The server may be unreachable, or it does not let web pages read it. A browser does not say which.' + NEEDS_PROGRAM };
    return JSON.stringify({ error: this.error });
  }

  abort() { for (const c of this.controllers) c.abort(); }

  sleep(ms) {
    if (this.cancelled) return Promise.resolve();
    return new Promise((done) => {
      const t = setTimeout(done, ms);
      this.wake = () => { clearTimeout(t); done(); };
    });
  }

  cancel() { this.cancelled = true; this.abort(); if (this.wake) this.wake(); }
}

// Calls one exported function with text arguments and returns its text result.
export async function call(module, name, args) {
  const pointers = args.map((a) => module.stringToNewUTF8(a));
  try {
    const p = await module.ccall(name, 'number', args.map(() => 'number'), pointers, { async: name === 'sniff_run' });
    const text = module.UTF8ToString(p);
    module._free(p);
    return text;
  } finally { pointers.forEach((p) => module._free(p)); }
}
