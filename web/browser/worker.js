// Runs the diagnostics away from the page, so a long check never freezes it.
import createSniff from './sniff.js';
import { Host, call } from './host.js';

const host = new Host({ secure: location.protocol === 'https:', emit: (type, data) => postMessage({ type, data }) });
const ready = createSniff({ host });
onmessage = async ({ data }) => {
  if (data.cancel) { host.cancel(); return; }
  try { postMessage({ type: 'result', id: data.id, text: await call(await ready, data.name, data.args) }); }
  catch (e) { postMessage({ type: 'crash', id: data.id, message: String(e && e.message || e) }); }
};
