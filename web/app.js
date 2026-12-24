'use strict';
// All page content is built with textContent, never markup, because titles,
// headers and response bodies come from servers nobody here controls.
const $ = (id) => document.getElementById(id);
function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'class') n.className = v;
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else if (v === true) n.setAttribute(k, '');
    else if (v !== false && v != null) n.setAttribute(k, v);
  }
  for (const c of kids.flat(Infinity)) if (c != null && c !== '') n.append(c);
  return n;
}
// Replaces the content of a node. Missing parts are skipped, where replaceChildren would print them.
function fill(node, ...kids) { node.replaceChildren(...kids.flat(Infinity).filter((c) => c != null && c !== '')); }
// The hosted page provides a backend of its own (web/browser/browser.js). Without one, the local service answers.
const backend = window.sniffBackend || {};
async function api(path, method = 'GET', data) {
  if (backend.api) return backend.api(path, method, data);
  const init = { method, headers: {} };
  if (method !== 'GET') init.headers['X-Sniff-Request'] = '1';
  if (data) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(data); }
  let r;
  try { r = await fetch((backend.base || '') + '/api/v1/' + path, init); } catch { throw new Error(backend.offline || 'The local service is not answering. Check that it is still running.'); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error ? j.error.message : 'The request failed (HTTP ' + r.status + ').');
  return j;
}

const KINDS = {
  metadata: ['Now playing', 'Compares every source that says what is on air and ranks the answers.', ['id3', 'all_endpoints']],
  stream: ['Stream', 'Follows redirects, then reads the playlist, segments, audio format, and ICY or ID3 metadata.', ['id3']],
  latency: ['Latency', 'Times repeated requests and checks that the live edge keeps moving.', ['samples', 'interval', 'compare']],
  handshake: ['Handshake', 'Shows each redirect between the address and the stream.', ['player_params']],
  monitor: ['Monitor', 'Watches the station and lists each change until you stop it.', ['interval', 'duration']],
  station: ['Station', 'Looks up station details by id.', []],
  report: ['Full report', 'Runs the now-playing, stream and latency checks together.', ['id3', 'samples']],
};
const OPTIONS = {
  id3: ['Read the newest segment (ID3 tags and audio format)', 'checkbox', true],
  all_endpoints: ['Also try alternate API addresses', 'checkbox', false],
  player_params: ['Also send web player parameters with random ids', 'checkbox', false],
  samples: ['Samples', 'number', 5, 1, 30],
  interval: ['Seconds between checks', 'number', 5, 2, 300],
  duration: ['Stop after seconds', 'number', 600, 10, 3600],
  compare: ['Compare with another playlist (optional)', 'text', ''],
};
const LABEL = {
  confirmed: 'Confirmed', heuristic: 'Best guess', stale: 'Out of date', unavailable: 'Unavailable', ok: 'Complete', partial: 'Partly complete',
  no_data: 'No data found', failed: 'Failed', cancelled: 'Cancelled', error: 'Error', none: 'Nothing',
};
const badge = (k, text) => el('span', { class: 'badge ' + k }, text || LABEL[k] || k);
let current = null;   // id of the job on screen
let timer = 0;
let info = {};

// ---- Form -------------------------------------------------------------------
const lacks = (what) => info.missing && info.missing[what];  // the reason this edition cannot do something
const kind = () => document.querySelector('#kinds input:checked').value;
function drawOptions() {
  const k = kind(), why = lacks(k);
  fill($('kind-help'), why || KINDS[k][1], why && backend.help ? [' ', el('a', { href: backend.help }, 'What each edition can do')] : null);
  $('go').disabled = Boolean(why);
  fill($('options'), ...(why ? [] : KINDS[k][2]).map((name) => {
    let [label, type, def, min, max] = OPTIONS[name];
    if (k === 'monitor' && name === 'interval') { def = 15; min = 5; }
    if (k === 'report' && name === 'samples') def = 3;
    const input = el('input', { type, name, min, max, checked: type === 'checkbox' && def, value: type === 'checkbox' ? null : def, maxlength: type === 'text' ? 4096 : null, spellcheck: 'false' });
    return type === 'checkbox' ? el('label', {}, input, label) : el('label', { class: type === 'text' ? 'wide' : '' }, label, input);
  }));
}
function showError(id, message) { $(id).textContent = message || ''; $(id).hidden = !message; }
async function start() {
  showError('form-error');
  const target = $('target').value.trim();
  if (!target) { showError('form-error', 'Enter a station id or a stream address.'); $('target').focus(); return; }
  const options = {};
  for (const i of $('options').querySelectorAll('input')) {
    if (i.type === 'checkbox') options[i.name] = i.checked;
    else if (i.type === 'number') options[i.name] = Number(i.value);
    else if (i.value.trim()) options[i.name] = i.value.trim();
  }
  $('go').disabled = true;
  try {
    const { id } = await api('jobs', 'POST', { kind: kind(), target, options });
    fill($('result'));
    watch(id);
    loadHistory();
  } catch (e) { showError('form-error', e.message); }
  $('go').disabled = Boolean(lacks(kind()));
}

// ---- Running job --------------------------------------------------------------
function watch(id) {
  current = id;
  clearTimeout(timer);
  let misses = 0;
  const tick = async () => {
    let j;
    try { j = await api('jobs/' + id); misses = 0; } catch (e) {
      if (current !== id) return;
      if (++misses < 5) { timer = setTimeout(tick, 1500); return; }
      drawStatus(null, e.message);
      return;
    }
    if (current !== id) return;
    if (j.state === 'queued' || j.state === 'running') {
      drawStatus(j);
      if (j.events.length) fill($('result'), eventsView(j.events));
      timer = setTimeout(tick, j.kind === 'monitor' ? 1500 : 400);
      return;
    }
    $('status').hidden = true;
    loadHistory();
    try { showResult(id, await api('results/' + id)); }
    catch { fill($('result'), el('div', { class: 'empty' }, badge(j.state), j.error ? j.error.message : 'The diagnostic was cancelled before it started.')); }
  };
  tick();
}
function drawStatus(j, error) {
  $('status').hidden = false;
  if (!j) { fill($('status'), el('p', { class: 'error' }, error)); return; }
  const stop = el('button', { type: 'button', onclick: async () => { stop.disabled = true; stop.textContent = 'Stopping'; try { await api('jobs/' + j.id + '/cancel', 'POST'); } catch { /* the next poll reports the state */ } } }, j.kind === 'monitor' ? 'Stop' : 'Cancel');
  const old = $('status').querySelector('button');
  const text = j.state === 'queued' ? 'Waiting for a free slot' : j.kind === 'monitor' ? 'Watching, ' + j.done + (j.done === 1 ? ' check so far' : ' checks so far') : j.stage || 'Starting';
  fill($('status'), 
    el('div', { class: 'status-row' }, el('span', { class: 'spin' }), el('span', {}, text), old && old.disabled ? old : stop),
    j.total > 0 ? el('progress', { max: j.total, value: j.done, 'aria-label': 'Progress' }) : null);
}

// ---- Result views -------------------------------------------------------------
const section = (title, ...kids) => el('section', {}, el('h3', {}, title), ...kids);
function facts(rows) {
  const used = rows.filter(([, v]) => v !== '' && v != null);
  return used.length ? el('dl', { class: 'facts' }, used.map(([k, v]) => [el('dt', {}, k), el('dd', {}, v)])) : null;
}
function table(head, rows) {
  return el('div', { class: 'table', tabindex: '0', role: 'region', 'aria-label': head[0].t || head[0] }, el('table', {},
    el('thead', {}, el('tr', {}, head.map((h) => el('th', { class: h.num ? 'num' : '', scope: 'col' }, h.t || h)))),
    el('tbody', {}, rows.map((r) => el('tr', {}, r.map((c, i) => el('td', { class: head[i].num ? 'num' : '' }, head[i].num ? (c ?? '') + '' : el('div', { class: 'wrap' }, c ?? ''))))))));
}
const num = (t) => ({ t, num: true });
const time = (iso) => { const d = new Date(iso); return isNaN(d) ? '' : d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' }); };
function nowText(n) {
  const label = n.artist && n.artist === n.title ? n.title : n.display;
  switch (n.state) {
    case 'song': return n.display;
    case 'ad': return 'Commercial' + (label ? ': ' + label : '');
    case 'promo': return 'Station promo' + (label ? ': ' + label : '');
    case 'boundary': return 'Between items';
    case 'unavailable': return 'Not reachable';
    default: return 'Nothing identified';
  }
}
const NAMES = { id3: 'Segment ID3 tags', manifest: 'Playlist', icy: 'ICY metadata', current_track: 'Current track API', track_history: 'Track history API' };
const SOURCE = { id3: 'segment ID3 tags', manifest: 'the playlist', icy: 'ICY metadata', current_track: 'the current track API', track_history: 'the track history API' };
function nowView(n) {
  const agree = { all: 'All sources agree', mixed: 'Sources disagree', single: 'One source' }[n.agreement];
  return el('div', { class: 'now' },
    el('div', { class: 'big' }, nowText(n)),
    el('div', { class: 'now-meta' }, badge(n.confidence), n.source ? el('span', {}, 'From ' + (SOURCE[n.source] || n.source)) : null, agree ? el('span', { class: 'quiet' }, agree) : null),
    n.note ? el('p', { class: 'quiet' }, n.note) : null,
    n.source && !n.audio_aligned ? el('p', { class: 'quiet' }, 'This follows the web player timeline and can run ahead of the broadcast stream.') : null);
}
function sourcesView(list) {
  return section('Sources', table(['Source', 'Reports', 'Confidence', 'Note'], list.map((s) => [
    s.label, s.state === 'none' ? '' : nowText({ ...s, display: [s.artist, s.title].filter(Boolean).join(' - ') }), s.error ? badge('error') : badge(s.confidence),
    s.error ? s.error.message : s.note])));
}
function stationView(s, id) {
  const out = el('p', { class: 'quiet', role: 'status' });
  const save = el('button', { type: 'button', onclick: async () => {
    try { const r = await api('cache', 'POST', { result: id }); out.textContent = 'Saved ' + r.saved + ' to ' + r.path; } catch (e) { out.textContent = e.message; }
  } }, 'Save to RE-MOCT cache');
  return section('Station', facts([
    ['Name', s.name], ['Identity', badge(s.confidence)], ['Id', String(s.id)], ['Description', s.description], ['Call letters', s.call_letters],
    ['Frequency', [s.frequency, s.band].filter(Boolean).join(' ')], ['Market', [s.city, s.state].filter(Boolean).join(', ')], ['Genre', s.genre],
    ['Website', s.website], ['Stream', el('span', { class: 'mono' }, s.stream_url)], ['Problem', s.error ? s.error.message : '']]),
  s.id_confirmed && id && !lacks('cache') ? el('p', { class: 'bar below' }, save, out) : null);
}
const FORMAT_RESULT = { match: ['ok', 'Confirmed match'], mismatch: ['error', 'Confirmed mismatch'], unverified: ['heuristic', 'Declared but not verified'],
  insufficient: ['unavailable', 'Insufficient evidence'], unsupported: ['unavailable', 'Inspection not supported'], undeclared: ['no_data', 'Identified, no format declared'] };
const FORMAT_VERDICT = { match: 'match', mismatch: 'mismatch', unverified: 'not verified' };
function audioView(a) {
  const f = a.detected, t = a.track, [look, words] = FORMAT_RESULT[a.result] || ['unavailable', a.result];
  return section('Audio format',
    el('p', { class: 'now-meta' }, badge(look, words + (a.mismatched.length ? ': ' + a.mismatched.join(', ').replace('_', ' ') : '')),
      a.format ? el('span', {}, a.format + (f.profile ? ', ' + f.profile : '') + (f.confidence === 'confirmed' ? '' : ' (audio not confirmed)')) : null),
    a.conflicts.map((c) => el('p', { class: c.hint ? 'quiet' : 'error' }, c.message)), a.note ? el('p', { class: 'quiet' }, a.note) : null,
    facts([['AAC profile', profileText(a)], ['Profile note', a.profile && a.profile.note], ['Video', f.video ? 'Yes' : ''], ['Audio track', t && ['Separate playlist', t.name, t.language].filter(Boolean).join(', ')],
      ['Sample rate', f.sample_rate && f.sample_rate + (f.core_only ? ' Hz (AAC core)' : ' Hz')], ['Channels', f.channels && String(f.channels)], ['Bitrate in the frames', f.header_kbps && f.header_kbps + ' kbps'],
      ['Bitrate measured', f.measured_kbps && f.measured_kbps + ' kbps over ' + f.measured_seconds + ' s of audio'], ['Bitrate declared', a.declared_kbps && a.declared_kbps + ' kbps'],
      ['Evidence', f.evidence], ['Encryption', a.encrypted], ...a.inferred.map((i) => ['Inferred', i.value + ', because ' + i.basis])]),
    a.declared.length ? table(['Declared by', 'Value', 'Means', 'Checked against the data'], a.declared.map((d) => [d.label + (d.kind === 'hint' ? ' (hint)' : ''), d.value, d.means, FORMAT_VERDICT[d.verdict] || 'names no format'])) : null,
    a.headers_hidden ? el('p', { class: 'quiet' }, 'A browser hides some headers from web pages, so a declaration can be missing here.') : null);
}
const PROTECTION = { clear: ['ok', 'Not encrypted'], encrypted: ['heuristic', 'Ordinary encryption'], drm: ['error', 'DRM'], unidentified: ['heuristic', 'Protected, kind not known'],
  unchecked: ['unavailable', 'Not checked'], not_signaled: ['unavailable', 'No sign of protection, which is not proof'] };
const KEY_SERVER = { not_applicable: '', not_checked: 'Not checked', accessible: 'Answers without a login', authorization_required: 'Asks for a login', refused: 'Refused', unreachable: 'Unreachable',
  browser_blocked: 'Blocked by the browser', unusable: 'Answers, but not with a key' };
const IV = { explicit: 'Stated in the playlist', derived: 'Taken from the segment number', in_container: 'Inside the media data', not_stated: 'Not stated', invalid: 'Stated, but not usable' };
const INSPECTION = { clear: 'Possible, the data is readable', decrypted: 'Possible after decryption', container_only: 'Decryption works, but no audio was in the part that was read', headers_only: 'Only headers and labels are readable', none: 'Not possible' };
function protectionView(p) {
  const [look, words] = PROTECTION[p.class] || ['unavailable', p.class], e = p.key_endpoint, d = p.decryption, g = p.segments, listed = ' in the listed segments';
  return section('Protection',
    el('p', { class: 'now-meta' }, badge(look, words), p.confidence === 'unavailable' ? null : el('span', { class: 'quiet' }, p.confidence)), el('p', { class: 'quiet' }, p.note),
    p.browser_blocked ? el('p', { class: 'quiet' }, 'The native program is not limited this way.') : null,
    facts([['Method', p.methods.join(', ')], ['Common Encryption scheme', p.scheme], ...p.systems.map((s) => ['Key system', s.name + ' (' + s.confidence + ', ' + s.via.join(', ') + ')']),
      ...p.keys.flatMap((k) => [['Key format', k.format + (k.format_stated ? '' : ' (default, not stated)') + (k.versions ? ', version ' + k.versions : '')], ['Key address', k.address && el('span', { class: 'mono' }, k.address)]]),
      ['Initialization vector', IV[p.iv]], ['Key server', (KEY_SERVER[e.state] ?? e.state) + (e.status ? ' (HTTP ' + e.status + ')' : '')], ['Key note', e.note],
      ['Decryption', d.attempted ? (!d.verified ? 'Tried, no known audio came out' : d.iv_fits === false ? 'Verified, but the start of the segment is damaged, so the initialization vector may not fit' : p.inspection.how === 'container_only' ? 'Verified, a readable container came out' : 'Verified, audio came out') : ''],
      ...(g.rotating === null ? [] : [['Segments marked encrypted', g.encrypted + ' of ' + (g.encrypted + g.clear) + ' listed'], ['Key rotation', g.rotating ? g.distinct_keys + ' keys, ' + g.key_changes + ' changes' + listed : 'None' + listed],
        ['Encryption changes', (g.encryption_changes || 'None') + listed]]),
      ['Audio inspection', INSPECTION[p.inspection.how]],
      ...p.authorization.map((a) => ['HTTP authorization', a.where + ': HTTP ' + a.status + (a.scheme ? ', ' + a.scheme : '') + (a.required ? ', a login is required' : ', refused without a stated reason')]),
      ...p.tokens.map((t) => ['Token in the address', t.where + ': ' + t.parameters.join(', ') + (t.lifetime_s ? ', valid for ' + t.lifetime_s + ' s' : '') + (t.expires_at ? ', until ' + time(t.expires_at) : '') + '. A token is access control, not DRM.'])]),
    p.evidence.length ? table(['Evidence', 'Source', 'Details'], p.evidence.map((x) => [x.kind, x.source, x.text])) : null,
    p.headers_hidden && !p.browser_blocked ? el('p', { class: 'quiet' }, 'A browser hides some headers from web pages.') : null);
}
const LIFE = { live: ['ok', 'Live'], event: ['ok', 'Growing event'], stalled: ['error', 'Stalled'], recording: ['no_data', 'Probably a recording'], final_window: ['no_data', 'Probably the end of a stopped stream'],
  ended: ['no_data', 'Complete, kind not known'], contradictory: ['heuristic', 'Contradictory'] };
// `m` holds what the playlist declares, what was observed and the conclusion. Results of older versions have none of it.
function lifeView(m) {
  const l = m.lifecycle, d = m.declared, o = m.observed;
  if (!l) return null;
  const [look, words] = LIFE[l.state] || ['unavailable', l.state], start = d.start;
  return section('Playlist state', el('p', { class: 'now-meta' }, badge(look, words), el('span', { class: 'quiet' }, l.basis)), l.contradictions.map((c) => el('p', { class: 'error' }, c)), el('p', { class: 'quiet' }, l.note),
    facts([['Declared', [d.playlist_type ? 'Type ' + d.playlist_type : 'No type', d.end_tag ? 'end tag' : 'no end tag', start && 'start at ' + start.time_offset + ' s' + (start.precise ? ' (precise)' : '')].filter(Boolean).join(', ')],
      ['Observed', o.segment_count + ' segments, ' + o.duration_s + ' s in total' + (o.changed === null ? '' : o.changed ? '; ' + o.segments_added + ' added and ' + o.segments_removed + ' removed in ' + o.seconds + ' s' : '; no change in ' + o.seconds + ' s') +
        (o.went_back ? '; the numbering went back once' : '')]]));
}
function certificateView(exchanges) {
  const x = exchanges.find((e) => e.tls && (e.tls.refused || e.tls.issuer_sent === false)), t = x && x.tls;
  return t ? section('Certificate', el('p', { class: 'now-meta' }, badge(t.refused ? 'error' : 'ok', t.refused ? 'Refused, nothing was requested' : 'Accepted')),
    facts([...t.causes.map((c) => ['Cause', c.text]), ['Cause', t.refused && !t.causes.length ? 'Could not be determined' : ''], ...t.possible.map((c) => ['Possible explanation', c.text]),
      ['Limit', t.first_problem_only ? 'Only the first problem is reported. There can be others.' : ''], ['Not checked', t.not_checked.map((c) => c === 'hostname' ? 'the host name' : c).join(', ')],
      ['Added by this computer', t.issuer_sent === false ? 'The certificate that issued the server\'s own, which the server did not send' : ''], ['Reported by', t.backend + (t.code ? ', code ' + t.code : '')]])) : null;
}
function profileText(a) {
  const f = a.detected, q = a.profile;
  if (f.codec !== 'aac' || !q) return '';
  return (f.profile ? f.profile + (f.profile_basis === 'core' ? ' in the frame headers' : ', stated in the configuration') : 'Not known') + (q.verdict ? '. Declared profile: ' + FORMAT_VERDICT[q.verdict] : '');
}
function streamView(s) {
  const out = [section('Stream', facts([
    ['Type', { hls: 'HLS', icy: 'Shoutcast or Icecast', audio: 'Plain audio', unknown: 'Not recognized' }[s.kind] || s.kind],
    ['Address', el('span', { class: 'mono' }, s.url)], ['Final address', s.final_url !== s.url ? el('span', { class: 'mono' }, s.final_url) : ''],
    ['Content type', s.content_type], ['ICY name', s.icy && s.icy.name], ['Genre', s.icy && s.icy.genre], ['Declared bitrate', s.icy && s.icy.bitrate && s.icy.bitrate + ' kbps'],
    ['StreamTitle', s.icy && s.icy.stream_title], ['Title encoding', s.icy && s.icy.encoding], ['ICY metadata', s.icy ? (s.icy.metaint ? s.icy.blocks + ' blocks read, one every ' + s.icy.metaint + ' bytes' : backend.api ? 'Not offered, or hidden from web pages' : 'Not offered') : '']]))];
  if (s.partial) out.push(section('Incomplete answer', el('p', {}, s.partial.bytes + ' bytes arrived before the transfer broke off.' + ({ playlist: ' They look like a playlist' + (s.partial.segments === null ? '.' : ' with ' + s.partial.segments + ' segments so far.'),
    audio: ' They look like audio.', 'web page': ' They look like a web page.', text: ' They look like text.' }[s.partial.looks_like] || ''))));
  if (s.audio) out.push(audioView(s.audio));
  if (s.protection) out.push(protectionView(s.protection));
  if (s.media) {
    const m = s.media, last = m.segments.slice(-12);
    out.push(lifeView(m), section('Playlist, newest segment last',
      el('div', { class: 'strip' }, last.map((x) => el('div', { class: 'seg ' + x.class }, el('b', {}, { song: 'Song', ad: 'Ad', promo: 'Promo', boundary: 'Boundary', unknown: 'Untagged' }[x.class]),
        el('span', {}, [x.artist, x.artist === x.title ? '' : x.title].filter(Boolean).join(' - ')), el('span', { class: 'mono' }, '#' + (x.file_number >= 0 ? x.file_number : x.sequence) + ', ' + x.duration + ' s' + (x.encryption ? ', ' + x.encryption : ''))))),
    ), facts([['Playback', m.live ? 'Live' : 'Ended'], ['Target duration', m.target_duration >= 0 ? m.target_duration + ' s' : 'Missing'], ['Media sequence', m.media_sequence >= 0 ? String(m.media_sequence) : 'Missing'],
      ['Segments listed', String(m.segment_count)], ['Codecs', s.master && s.master.variants.map((v) => v.codecs + (v.bandwidth ? ' at ' + Math.round(v.bandwidth / 1000) + ' kbps' : '')).join(', ')]]));
  }
  if (s.segment) {
    const g = s.segment;
    out.push(section('Newest segment', g.error ? el('p', { class: 'error' }, (g.partial_bytes == null ? '' : 'Broke off after ' + g.partial_bytes + ' bytes. ') + g.error.message) : facts([
      ['Container', g.container], ['ID3 tags', g.id3.present ? String(g.id3.tags) + (g.id3.complete ? '' : ', cut short') : 'None'], ['Title', g.id3.title], ['Artist', g.id3.artist],
      ['Frames', g.id3.frames.join(', ')], ['Timestamp', g.id3.timestamp_90khz != null ? (g.id3.timestamp_90khz / 90000).toFixed(3) + ' s' : '']])));
  }
  return out;
}
function tip(text) {
  return { onpointermove: (e) => { const t = $('tip'); t.textContent = text; t.hidden = false; t.style.left = Math.min(e.clientX + 12, innerWidth - t.offsetWidth - 8) + 'px'; t.style.top = e.clientY + 14 + 'px'; }, onpointerleave: () => { $('tip').hidden = true; } };
}
const PHASES = [['dns_ms', 'DNS'], ['connect_ms', 'Connect'], ['tls_ms', 'TLS'], ['wait', 'Wait for first byte']];
function setupText(exchanges) {
  const t = exchanges.length ? exchanges[0].timings : {};
  return t.connect_ms == null ? '' : ['DNS ' + t.dns_ms, 'connect ' + t.connect_ms, t.tls_ms == null ? '' : 'TLS ' + t.tls_ms].filter(Boolean).join(' ms, ') + ' ms on the first request';
}
function latencyView(d, exchanges) {
  const rows = d.samples.map((s) => {
    const t = s.timings, spent = (t.dns_ms || 0) + (t.connect_ms || 0) + (t.tls_ms || 0);
    return { s, parts: { ...t, wait: t.first_byte_ms == null ? null : Math.max(0, t.first_byte_ms - spent) } };
  });
  const max = Math.max(1, ...rows.map((r) => r.s.timings.first_byte_ms || 0));
  const measured = rows.some((r) => r.s.timings.first_byte_ms != null);
  const shown = PHASES.map((p, i) => [...p, i]).filter(([k]) => rows.some((r) => r.parts[k] > 0));
  const setup = PHASES.slice(0, 3).filter(([k]) => d.samples.some((s) => s.timings[k] != null));
  const st = d.first_byte, e = d.live_edge;
  return [d.kind === 'latency' && d.playlist ? lifeView(d.playlist) : null, section('Time to first byte',
    facts([['Median', st && st.median != null ? st.median + ' ms' : 'Not measured'], ['Range', st && st.min != null ? st.min + ' to ' + st.max + ' ms' : ''],
      ['Connection setup', setupText(exchanges)],
      ['Live edge', e ? (e.complete ? 'No movement, the playlist is complete' : e.stalled ? 'Stalled: no new segment in ' + e.observed_s + ' s' : 'Moved ' + e.advanced_s + ' s of audio in ' + e.observed_s + ' s') : ''],
      ['Mean offset', d.mean_offset_s != null ? (d.mean_offset_s >= 0 ? d.mean_offset_s + ' s ahead of this stream' : -d.mean_offset_s + ' s behind this stream') : '']])),
  measured ? el('div', { class: 'chart' },
    shown.length > 1 ? el('div', { class: 'legend' }, shown.map(([, n, i]) => el('span', {}, el('i', { class: 'f' + (i + 1) }), n))) : null,
    el('div', { class: 'bars' }, rows.map((r) => {
      const track = el('div', { class: 'track' });
      PHASES.forEach(([k, n], i) => {
        if (!(r.parts[k] > 0)) return;
        const p = el('div', { class: 'f' + (i + 1), ...tip('Sample ' + r.s.index + ', ' + n + ': ' + Math.round(r.parts[k] * 10) / 10 + ' ms') });
        p.style.width = (100 * r.parts[k]) / max + '%';
        track.append(p);
      });
      return [el('span', { class: 'quiet' }, 'Sample ' + r.s.index), track, el('span', { class: 'mono' }, r.s.error ? 'failed' : r.s.timings.first_byte_ms + ' ms')];
    }))) : null,
  table([num('Sample'), ...setup.map(([, n]) => num(n)), num('First byte'), num('Total'), num('Edge segment'), num('Offset'), 'Note'], d.samples.map((s) => [
    s.index, ...setup.map(([k]) => s.timings[k]), s.timings.first_byte_ms, s.timings.total_ms, s.edge_number >= 0 ? s.edge_number : '', s.offset_s,
    s.error ? s.error.message : s.compare_error ? 'Comparison: ' + s.compare_error.message : s.timings.reused ? 'Reused connection' : '']))];
}
function chainsView(d) {
  return [el('p', {}, d.verdict), ...d.chains.map((c) => section(c.label,
    el('p', { class: 'now-meta' }, badge(c.reached ? 'ok' : 'error', c.reached ? 'Reached the stream' : 'Did not reach the stream'), el('span', { class: 'quiet' }, c.token_issued ? 'Session token issued' : 'No session token')),
    c.error ? el('p', { class: 'error' }, c.error.message) : null,
    c.hops.length ? table([num('Hop'), num('Status'), 'Address'], c.hops.map((h, i) => [i + 1, h.status, el('span', { class: 'mono' }, h.url)])) : null))];
}
function eventsView(events) {
  const e = [...events].reverse();
  return section('Changes, newest first', table(['Time', 'On air', 'Confidence', 'Source'], e.map((x) => [time(x.at), nowText(x), badge(x.confidence), x.source ? NAMES[x.source] || x.source : x.note])));
}
function pretty(text) { try { return JSON.stringify(JSON.parse(text), null, 2); } catch { return null; } }
function requestView(x) {
  const body = el('pre', { tabindex: '0' });
  const formatted = x.body ? pretty(x.body) : null;
  const inside = el('div', { class: 'inside' });
  const d = el('details', {}, el('summary', {}, el('span', {}, x.label), el('span', { class: 'mono' },
    [x.outcome === 'interrupted' ? 'HTTP ' + x.status + ', interrupted' : x.error ? x.error.code : 'HTTP ' + x.status, x.bytes + ' bytes' + (x.truncated ? ' read' : ''), x.timings.total_ms != null ? x.timings.total_ms + ' ms' : ''].filter(Boolean).join('  '))), inside);
  d.addEventListener('toggle', () => {
    if (!d.open || inside.childNodes.length) return;
    inside.append(facts([['Address', el('span', { class: 'mono' }, x.url)], ['Final address', x.final_url !== x.url ? el('span', { class: 'mono' }, x.final_url) : ''], ['Server address', x.remote_ip],
      ['Problem', x.error ? x.error.message : ''], ['Failed during', x.failed_during && x.failed_during.replace('_', ' ')], ['Addresses tried', x.addresses_tried && x.addresses_tried.length > 1 && x.addresses_tried.join(', ')],
      ['End of the answer', x.end_seen === false ? 'Not verifiable. The server gave no length, so a cut would look the same.' : '']]));
    if (x.redirects.length > 1) inside.append(table([num('Hop'), num('Status'), 'Address'], x.redirects.map((h, i) => [i + 1, h.status || 'hidden', el('span', { class: 'mono' }, h.url)])));
    if (x.body) {
      body.textContent = formatted || x.body;
      if (formatted) {
        const set = (raw) => { body.textContent = raw ? x.body : formatted; a.setAttribute('aria-pressed', !raw); b.setAttribute('aria-pressed', raw); };
        const a = el('button', { type: 'button', 'aria-pressed': 'true', onclick: () => set(false) }, 'Formatted');
        const b = el('button', { type: 'button', 'aria-pressed': 'false', onclick: () => set(true) }, 'Raw');
        inside.append(el('div', { class: 'toggle' }, a, b));
      }
      inside.append(body);
      if (x.body_clipped) inside.append(el('p', { class: 'quiet' }, 'Only the first 64 KB is kept.'));
    } else if (x.body_hex) {
      body.textContent = x.body_hex.match(/.{1,32}/g).map((l, i) => (i * 16).toString(16).padStart(4, '0') + '  ' + l.match(/../g).join(' ').padEnd(49) +
        l.match(/../g).map((h) => { const c = parseInt(h, 16); return c > 31 && c < 127 ? String.fromCharCode(c) : '.'; }).join('')).join('\n');
      inside.append(el('p', { class: 'quiet' }, 'Binary data. The first 256 bytes:'), body);
    }
    const h = Object.entries(x.headers);
    if (h.length) inside.append(el('details', {}, el('summary', {}, 'Response headers'), el('div', { class: 'inside' }, facts(h))));
  });
  return d;
}
function showResult(id, d) {
  current = id;
  clearTimeout(timer);
  $('status').hidden = true;
  const parts = [el('div', { class: 'bar' }, badge(d.status), el('span', {}, KINDS[d.kind] ? KINDS[d.kind][0] : d.kind), el('span', { class: 'mono quiet' }, d.target), el('span', { class: 'quiet' }, time(d.started_at)),
    el('span', { class: 'exports' }, 'Export', [['json', 'JSON'], ['csv', 'CSV'], ['md', 'Report'], ['txt', 'Text']].map(([f, n]) => backend.download
      ? el('button', { type: 'button', onclick: () => backend.download(id, d.kind, f).catch((e) => showError('form-error', e.message)) }, n)
      : el('a', { href: '/api/v1/results/' + id + '/export?format=' + f, download: true }, n))))];
  if (d.error) parts.push(el('p', { class: 'error' }, d.error.message));
  if (d.now_playing && !(d.status === 'failed' && !d.now_playing.source)) parts.push(nowView(d.now_playing));
  if (d.warnings.length) parts.push(el('ul', { class: 'warnings' }, d.warnings.map((w) => el('li', {}, w))));
  parts.push(certificateView(d.exchanges));
  if (d.events) parts.push(d.events.length ? eventsView(d.events) : el('p', { class: 'quiet' }, 'No changes were recorded.'));
  if (d.sources && d.sources.length) parts.push(sourcesView(d.sources));
  if (d.station) parts.push(stationView(d.station, id));
  if (d.chains && d.chains.length) parts.push(...chainsView(d));
  if (d.kind === 'latency' && d.samples.length) parts.push(...latencyView(d, d.exchanges));
  if (d.latency) parts.push(...latencyView(d.latency, d.exchanges));
  if (d.stream) parts.push(...streamView(d.stream));
  if (d.exchanges.length) parts.push(section('Requests', el('div', { class: 'requests' }, d.exchanges.map(requestView))));
  fill($('result'), ...parts);
  $('result').focus({ preventScroll: true });
}
function emptyView() {
  fill($('result'), el('div', { class: 'empty' }, el('p', {}, 'Enter a station id or a stream address, choose a diagnostic, and run it. Results appear here.'),
    el('button', { type: 'button', onclick: () => { $('target').value = '4366'; $('target').focus(); } }, 'Use station 4366 as an example')));
}

// ---- Side lists -----------------------------------------------------------------
async function loadHistory() {
  try {
    const [{ results }, { jobs }] = await Promise.all([api('results'), api('jobs')]);
    const active = jobs.filter((j) => j.state === 'running' || j.state === 'queued');
    $('active').hidden = !active.length;
    fill($('active'), active.map((j) => el('li', {}, el('button', { type: 'button', class: 'pick', onclick: () => { fill($('result')); watch(j.id); } },
      KINDS[j.kind][0] + ' is ' + j.state, el('small', {}, j.target)))));
    $('clear').hidden = !results.length;
    fill($('history'), ...(results.length ? results.map((r) => el('li', {},
      el('button', { type: 'button', class: 'pick', onclick: async () => {
        try { const d = await api('results/' + r.id); $('target').value = d.target.includes('REDACTED') ? '' : d.target; showResult(r.id, d); } catch (e) { showError('form-error', e.message); loadHistory(); }
      } }, r.station || r.target, el('small', {}, (KINDS[r.kind] ? KINDS[r.kind][0] : r.kind) + ', ' + time(r.started_at)), r.summary ? el('small', {}, r.summary) : null),
      el('button', { type: 'button', class: 'drop', 'aria-label': 'Delete this result', title: 'Delete', onclick: async () => { try { await api('results/' + r.id, 'DELETE'); } catch { /* already gone */ } loadHistory(); } }, '\u00d7')))
      : [el('li', { class: 'none' }, info.history === false ? (backend.api ? 'Results are kept until you close this page.' : 'Results are kept until the service stops.') : 'Finished diagnostics are listed here.')]));
  } catch (e) { fill($('history'), el('li', { class: 'none' }, e.message)); }
}
async function loadSaved() {
  try {
    const { stations } = await api('stations');
    fill($('saved'), ...(stations.length ? stations.map((s) => el('li', {},
      el('button', { type: 'button', class: 'pick', onclick: () => { $('target').value = s.target; $('target').focus(); } }, s.name, el('small', {}, s.target)),
      el('button', { type: 'button', class: 'drop', 'aria-label': 'Remove ' + s.name, title: 'Remove', onclick: async () => { try { await api('stations/' + s.id, 'DELETE'); } catch { /* already gone */ } loadSaved(); } }, '\u00d7')))
      : [el('li', { class: 'none' }, 'No saved stations.')]));
  } catch (e) { fill($('saved'), el('li', { class: 'none' }, e.message)); }
}
async function openCache() {
  const box = $('cache-body');
  fill(box, el('p', { class: 'quiet' }, 'Loading'));
  $('cache').showModal();
  try {
    const c = await api('cache');
    fill(box, el('p', { class: 'mono quiet' }, c.target), c.error ? el('p', { class: 'error' }, c.error.message) : null,
      c.entries.length ? table(['Token', 'Name', 'Name from', 'Resolved', 'Problem'], c.entries.map((e) => [e.token, e.name, e.name_source === 'user' ? 'You' : e.name_source === 'iheart' ? 'iHeart' : '', e.resolved_at.replace('T', ' '),
        e.problem ? el('span', { class: 'error' }, e.problem) : ''])) : c.error ? '' : el('p', {}, 'The cache is empty. RE-MOCT or this tool adds stations when they are confirmed.'));
  } catch (e) { fill(box, el('p', { class: 'error' }, e.message)); }
}

// ---- Start ----------------------------------------------------------------------
$('kinds').append(...Object.entries(KINDS).map(([k, [n]], i) => el('label', {}, el('input', { type: 'radio', name: 'kind', value: k, checked: i === 0 }), el('span', {}, n))));
$('kinds').addEventListener('change', drawOptions);
$('run').addEventListener('submit', (e) => { e.preventDefault(); start(); });
$('save-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  showError('save-error');
  try { await api('stations', 'POST', { name: $('save-name').value, target: $('target').value }); $('save-name').value = ''; loadSaved(); } catch (x) { showError('save-error', x.message); }
});
$('clear').addEventListener('click', async () => {
  if ($('clear').dataset.sure !== '1') {
    $('clear').dataset.sure = '1'; $('clear').textContent = 'Delete all results?';
    setTimeout(() => { delete $('clear').dataset.sure; $('clear').textContent = 'Clear all'; }, 4000);
    return;
  }
  try { await api('results', 'DELETE'); } catch { /* the reload shows the state */ }
  loadHistory();
});
$('open-cache').addEventListener('click', openCache);
$('close-cache').addEventListener('click', () => $('cache').close());
drawOptions();
emptyView();
api('info').then((i) => {
  info = i;
  $('version').textContent = i.version;
  if (i.missing) {
    for (const x of document.querySelectorAll('#kinds input')) if (i.missing[x.value]) x.parentNode.classList.add('off');
    $('open-cache').hidden = Boolean(i.missing.cache);
    drawOptions();
  }
  if (i.replay) { $('mode').textContent = 'Recorded responses, not live'; $('mode').hidden = false; }
  if (i.damaged_stations) showError('save-error', 'The saved station file was damaged. A copy was kept at ' + i.damaged_stations);
  loadHistory();
}).catch((e) => showError('form-error', e.message));
loadSaved();
