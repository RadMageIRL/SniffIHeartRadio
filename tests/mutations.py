"""Targeted mutation tests. Each mutant changes one decision in a scratch copy of
the project, and at least one suite must fail. The working tree is never touched.
Usage: python tests/mutations.py <scratch dir> [first letters of mutant names, or 1/2 and 2/2 to split the run]
Set SNIFF_WASM to the folder with sniff.js to include the browser edition's scripts, and SNIFF_CURL_PREFIX
to test with the libcurl of the release. With SNIFF_WASM_BUILD=1 the script builds the WebAssembly module itself
(emcmake must be on the path) and builds it again for each mutant of src/browser. Those are skipped otherwise."""
import hashlib
import os
import pathlib
import shutil
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf8", errors="replace")  # failure texts can hold any character
ROOT = pathlib.Path(__file__).resolve().parent.parent
WORK = pathlib.Path(sys.argv[1]).resolve() / "mutation"
ONLY = sys.argv[2] if len(sys.argv) > 2 else ""
WASM = os.environ.get("SNIFF_WASM", "")
OWN_WASM = os.environ.get("SNIFF_WASM_BUILD", "") == "1"
JOBS = os.environ.get("JOBS", "6")
C, W, L = "src/core/", "src/web/", "src/cli/"
MUTANTS = [  # name, file, original text, changed text
    ("private 10/8 allowed", C + "net.cpp", "b[0] == 10 || ", ""),
    ("172.16/12 mask", C + "net.cpp", "(b[1] & 0xF0) == 16", "b[1] == 16"),
    ("mapped IPv6 allowed", C + "net.cpp", "!std::memcmp(b, mapped, 12) || ", ""),
    ("socket check removed", C + "curl_transport.cpp", "if (!ok) { st.blocked = true; return CURL_SOCKET_BAD; }", ""),
    ("literal check removed", C + "net.cpp", "const bool v6 = u.host.front() == '[';", "const bool v6 = u.host.front() == '['; if (true) return {};"),
    ("redirect policy skipped", C + "net.cpp", "if (Error e = policy.check(cur))", "if (Error e = n ? Error{} : policy.check(cur))"),
    ("redirect limit 6", C + "net.cpp", "kMaxRedirects = 5", "kMaxRedirects = 6"),
    ("redirect limit 4", C + "net.cpp", "kMaxRedirects = 5", "kMaxRedirects = 4"),
    ("proxy allowed ports", C + "net.cpp", "u.port < 1024", "u.port < 1023"),
    ("body limit ignored", C + "curl_transport.cpp", "if (len > room) { st.overflow = true;", "if (false) { st.overflow = true;"),
    ("truncated playlist accepted", C + "diagnostics.cpp", "if (p.valid && r.response.truncated)", "if (false)"),
    ("grace 151", C + "../../include/sniff/parse.h", "kHistoryGrace = 150", "kHistoryGrace = 151"),
    ("grace 149", C + "../../include/sniff/parse.h", "kHistoryGrace = 150", "kHistoryGrace = 149"),
    ("future skew 59", C + "parse.cpp", "now + 60", "now + 59"),
    ("oldest track chosen", C + "parse.cpp", "t.start > best->start", "t.start < best->start"),
    ("milliseconds kept", C + "parse.cpp", "v > 100000000000LL ? v / 1000 : v", "v"),
    ("promo counted as ad", C + "parse.cpp", 'if (spot == "T" && inst == "-1") return SegmentClass::Promo;', ""),
    ("first ID3 tag only", C + "parse.cpp", "while (r.tags < 8", "while (r.tags < 1"),
    ("ID3 v2.4 size", C + "parse.cpp", "ver == 4 ? syncsafe(b, 4) : plain(b, 4)", "ver == 3 ? syncsafe(b, 4) : plain(b, 4)"),
    ("oldest segments kept", C + "parse.cpp", "if (p.segments.size() > kListLimit) p.segments.erase(p.segments.begin(), p.segments.end() - kListLimit);", "if (p.segments.size() > kListLimit) p.segments.resize(kListLimit);"),
    ("ICY apostrophe", C + "parse.cpp", 'r.raw.find("\';", v)', 'r.raw.find("\'", v)'),
    ("ended API song beats promo", C + "diagnostics.cpp", 's.state == "song" && s.confidence == Confidence::Confirmed;', 's.state == "song" && fresh(s);'),
    ("API song beats the audio", C + "diagnostics.cpp", 'return s.audio_aligned && s.state == "song" && fresh(s);', 'return !s.audio_aligned && s.state == "song" && fresh(s);'),
    ("id not required", C + "diagnostics.cpp", "if (s.info && s.info->id != id)", "if (s.info && s.info->id != 0 && s.info->id != id)"),
    ("final redaction removed", C + "diagnostics.cpp", 'if (k != "exchanges") hideSecrets(v);', "(void)v;"),
    ("header redaction removed", C + "diagnostics.cpp", 'secretName(k) ? "REDACTED" : redact(clip(v, 2048))', "clip(v, 2048)"),
    ("encoded tokens shown", C + "result.cpp", 'const bool encoded = code(v, "3d");', "const bool encoded = false;"),
    ("C1 controls printed", C + "result.cpp", "if (c == 0xC2 && i + 1 < s.size() && static_cast<unsigned char>(s[i + 1]) < 0xA0)", "if (false)"),
    ("JSON depth unlimited", C + "result.cpp", "64", "6400"),
    ("user name overwritten", C + "cache.cpp", "if (!user && !name.empty())", "if (!name.empty())"),
    ("cache lock removed", C + "cache.cpp", "const FileLock lock(path_);", 'const FileLock lock(path_ + randomHex(8));'),
    ("damaged cache not kept", C + "cache.cpp", "if (const Error k = keepDamaged(path_, preserved_)) return k;", ""),
    ("cache uses currentTrackMeta", C + "cache.cpp", 'entry["meta_url"] = historyUrl(id);', 'entry["meta_url"] = stationEndpoints(id, false)[1].url;'),
    ("replace without force", C + "files.cpp", "if (!replace && fs::exists(path, ec))", "if (false)"),
    ("CSV formula", C + "render.cpp", 'std::strchr("=+-@", v[0])', 'std::strchr("+-@", v[0])'),
    ("Markdown escape", C + "render.cpp", 'std::strchr("\\\\`*_[]<>|#", c)', 'std::strchr("\\\\`*_[]>|#", c)'),
    ("host check removed", W + "server.cpp", "if (!hostAllowed(host))", "if (false)"),
    ("origin check removed", W + "server.cpp", 'if (!origin.empty() && origin != "http://" + host)', "if (false)"),
    ("write header not required", W + "server.cpp", 'req.get_header_value("X-Sniff-Request") == "1"', "true"),
    ("content type ignored", W + "server.cpp", 'req.get_header_value("Content-Type").rfind("application/json", 0) != 0', "false"),
    ("any bind address", W + "server.cpp", 'if (!v4 && o.bind != "::1")', "if (false)"),
    ("id check removed", W + "jobs.cpp", 'return id.size() == 16 && ', "return "),
    ("rate limit 31", W + "jobs.h", "kPerMinute = 30", "kPerMinute = 31"),
    ("three monitors", W + "jobs.cpp", "if (n >= Limits::kMonitors)", "if (n > Limits::kMonitors)"),
    ("queue limit off by one", W + "jobs.cpp", "queue_.size() >= static_cast<size_t>(Limits::kQueue)", "queue_.size() > static_cast<size_t>(Limits::kQueue)"),
    ("pruning removed", W + "jobs.cpp", "items_.size() > Limits::kKeepResults || ", ""),
    ("damaged stations dropped", W + "jobs.cpp", "blocked_ = keepDamaged(file_, copy_);", ""),
    ("cancel ignores the queue", W + "jobs.cpp", "queue_.erase(q);", ""),
    ("timeout exit code", L + "main.cpp", 'if (c == "timeout") return kTimeout;', ""),
    ("force ignored", L + "main.cpp", '!opt.count("force")', "false"),
    ("unconfirmed station saved", L + "main.cpp", 'if (d["station"]["id_confirmed"] == true)', "if (true)"),
    ("legacy caches unconfirmed", L + "legacy.cpp", "if (info && info->id != ref->id) info.reset();", "if (!info) info.emplace();"),
    ("hidden redirect not checked", C + "net.cpp", "if (!e) e = policy.check(end);", ""),
    ("tags that disagree are confirmed", C + "diagnostics.cpp", "if (split) {", "if (false) {"),
    ("every site allowed", W + "server.cpp", "origin == o.allow_origin", "!origin.empty()"),
    ("allowed origin with a path", W + "server.cpp", 'u.path != "/" || ', ""),
    ("browser sends cookies", "web/browser/host.js", "credentials: 'omit'", "credentials: 'include'"),
    ("browser tries plain http", "web/browser/host.js", "this.secure && url.startsWith('http:')", "false"),
    ("browser monitor ignores stop", "web/browser/host.js", "cancel() { this.cancelled = true;", "cancel() {"),
    ("legacy log keeps tokens", L + "legacy.cpp", "const std::string r = redact(toUtf8(s));", "const std::string r = toUtf8(s);"),
    ("format: two headers are certain", C + "audio.cpp", "kRun = 4", "kRun = 2"),
    ("format: rate may change", C + "audio.cpp", "else if (b.rate != a.rate) break;", ""),
    ("format: short run wins", C + "audio.cpp", "if (f.certain) return true;", "return true;"),
    ("format: ID3 not skipped", C + "audio.cpp", 'd.substr(0, 3) == "ID3"; ++i', 'd.substr(0, 3) == "xxx"; ++i'),
    ("format: ADTS layer bits ignored", C + "audio.cpp", "(u8(d, 1) & 0xF6) != 0xF0", "(u8(d, 1) & 0xF0) != 0xF0"),
    ("format: half rate ignored", C + "audio.cpp", "ver == 2 ? 1 : 2)", "ver == 2 ? 1 : 1)"),
    ('format: program map ignored', 'src/core/audio.cpp', 'f.codec = type == 0x0F || type == 0x11 || type == 0xCF ? "aac"', 'f.codec = type == 0x99 ? "aac"'),
    ("format: MP2 is a mismatch", C + "audio.cpp", '(c.codec == "mp3" && (f.codec == "mp2" || f.codec == "mp1"))', "false"),
    ("format: host names are hints", C + "audio.cpp", "p = host == std::string::npos ? p : p.substr", "p = true ? p : p.substr"),
    ("format: ICY blocks stay in", C + "audio.cpp", "if (metaint == 0) return", "if (true) return"),
    ('format: encrypted data judged', 'src/core/diagnostics.cpp', 'if (whole && !s.raw.codec_certain) s.raw = s.format = {};', ''),
    ('format: no initialization section', 'src/core/diagnostics.cpp', '            s.format = init;\n', '\n'),
    ("format: hints raise warnings", C + "diagnostics.cpp", "if (hint) return;\n        run.warn(message);", "run.warn(message);\n        if (hint) return;"),
    ("format: hints decide the result", C + "diagnostics.cpp", "if (hint) return;", ""),
    ("format: HE-AAC rate is a mismatch", C + "diagnostics.cpp", "bool he = core && rate == 2 * f.sample_rate;", "bool he = false;"),
    ("format: core rate not labeled", C + "diagnostics.cpp", '{"core_only", core}', '{"core_only", false}'),
    ("format: web page accepted", C + "diagnostics.cpp", 'if (declared && f.other == "web page")', "if (false)"),
    ('format: KEY NONE ignored', 'src/core/parse.cpp', 'k.method == "NONE") {\n                active.clear();', 'k.method == "NONE") {\n                (void)active;'),
    ('verdict: container alone confirms', C + 'audio.cpp', 'if (!f.codec_certain) return Verdict::Unverified;', 'if (!f.certain) return Verdict::Unverified;'),
    ('verdict: wrong container unnoticed', C + 'audio.cpp', 'if (f.certain && !c.container.empty() && c.container != f.container) return Verdict::Mismatch;', ''),
    ('verdict: program map is audio', C + 'audio.cpp', '} else if (!f.codec.empty()) f.evidence =', '} else if (!f.codec.empty()) f.codec_certain = true, f.evidence ='),
    ('verdict: map and frames disagree', C + 'audio.cpp', 'in.codec_certain = in.codec_certain || in.codec == f.codec;', 'in.codec_certain = true;'),
    ('verdict: text is unverified', C + 'audio.cpp', 'if (!f.other.empty()) return Verdict::Mismatch;', ''),
    ('verdict: hints confirm', C + 'diagnostics.cpp', 'if (!d.hint) fits = fits || v == Verdict::Match;', 'fits = fits || v == Verdict::Match;'),
    ('verdict: nothing declared is a match', C + 'diagnostics.cpp', '(fits ? "match" : "undeclared")', '"match"'),
    ('verdict: claims without evidence match', C + 'diagnostics.cpp', ': claimed ? "unverified" : "insufficient"', ': claimed ? "match" : "insufficient"'),
    ('verdict: nothing declared is unverified', C + 'diagnostics.cpp', ': claimed ? "unverified" : "insufficient"', ': "unverified"'),
    ('verdict: browser block hidden', C + 'diagnostics.cpp', 'if (st.error.code == ErrorCode::BrowserBlocked) notRead(', 'if (false) notRead('),
    ('verdict: browser block is only unread', C + 'diagnostics.cpp', 'if (e.code == ErrorCode::BrowserBlocked) return {"browser_blocked", what', 'if (false) return {"browser_blocked", what'),
    ('verdict: encryption is only unread', 'src/core/diagnostics.cpp', '" " + why.note), true};', '" " + why.note)};'),
    ('verdict: HE-AAC rate confirmed', C + 'diagnostics.cpp', '!(he && rate != f.sample_rate) && f.codec', 'f.codec'),
    ('verdict: numbers of guessed audio count', C + 'diagnostics.cpp', 'const Verdict v = !f.codec_certain || real <= 0', 'const Verdict v = real <= 0'),
    ('verdict: skipped segment not mentioned', 'src/core/diagnostics.cpp', '            notRead({"not_inspected"', '            if (false) notRead({"not_inspected"'),
    ('track: separate sound ignored', C + 'diagnostics.cpp', 'if (const AudioTrack* t = audioTrackFor(p, p.variants[0])) st.track = *t;', ''),
    ('track: failure not reported', C + 'diagnostics.cpp', 'a.error, "The sound is in a separate track that"));\n            run.warn(', 'a.error, "The sound is in a separate track that"));\n            (void)('),
    ('track: any group', C + 'parse.cpp', '!v.audio.empty() && t.group == v.audio && ', '!v.audio.empty() && '),
    ('track: default not preferred', C + 'parse.cpp', '(t.preset && !pick->preset)', 'false'),
    ('track: subtitles taken for sound', C + 'parse.cpp', 'lookup(a, "TYPE") == "AUDIO" && ', ''),
    ('track: sound inside the variant opened again', C + 'parse.cpp', ' && pick->uri != v.uri ? pick', ' ? pick'),
    ("tags: marker is a song", C + "diagnostics.cpp", "takeTagged(readTagged(id3.title, id3.artist, id3.url_text), s);", ""),
    ("tags: raw ICY fields shown", C + "diagnostics.cpp", "if (takeTagged(readTaggedIcy(i.stream_title), s) && s.note.empty())", "if (false)"),
    ("tags: second ICY form shown raw", C + "parse.cpp", 'if (s.rfind("title=\\"", 0) == 0 && a', 'if (false && a'),
    ("tags: M or F is enough for a song", C + "parse.cpp", "return spot.empty() || (", "return !spot.empty() ? SegmentClass::Song : spot.empty() || ("),
    ("tags: old ID3 wins", C + "diagnostics.cpp", "    checkId3Age(run, sources);", ""),
    ("tags: ID3 called old too early", C + "diagnostics.cpp", "if (end == 0 || ago <= kHistoryGrace) return;", "if (end == 0) return;"),
    ("tags: unproven ID3 called old", C + "diagnostics.cpp", "if (end == 0 || ago <= kHistoryGrace) return;", "if (end != 0 && ago <= kHistoryGrace) return;"),
    ("tags: same song called old", C + "diagnostics.cpp", '(list->state == "song" && squash(list->track.title) == title)', "false"),
    ("tags: wrong type is confirmed", C + "diagnostics.cpp", "if (!t.odd || c != Confidence::Confirmed) return c;", "return c;"),
    ("text: damaged UTF-8 read as 1252", C + "result.cpp", "const size_t n = good >= bad ?", "const size_t n = false ?"),
    ("text: 1252 read as Latin-1", C + "result.cpp", "c < 0xA0 ? k1252[c - 0x80] : c;", "c;"),
    ("text: encoding not named", C + "diagnostics.cpp", 'if (std::string_view(i.encoding) == "not utf-8") run.warn(', 'if (false) run.warn('),
    ("files: no second try", C + "files.cpp", "i < 25 && ec", "i < 0 && ec"),
    ('protect: wrong row shift', 'src/core/protect.cpp', 't[(i + 4 * (i % 4)) % 16]', 't[i]'),
    ('protect: chaining dropped', 'src/core/protect.cpp', 'static_cast<std::uint8_t>(i ? data[i + k - 16] : iv[k])', 'static_cast<std::uint8_t>(iv[k])'),
    ('protect: IV not from the segment number', 'src/core/protect.cpp', 'iv[15 - i] = static_cast<char>(', 'iv[i] = static_cast<char>('),
    ('protect: damaged IV accepted', 'src/core/protect.cpp', 'if (a < 0 || b < 0) return {};', ''),
    ('protect: every key format is an ordinary key', 'src/core/protect.cpp', '    return {};\n}\n\nstd::string safeKeyUri', '    return {"identity", "identity", false};\n}\n\nstd::string safeKeyUri'),
    ('protect: Clear Key is DRM', 'src/core/protect.cpp', '{"org.w3.clearkey", {"clearkey", "W3C Clear Key", false}}', '{"org.w3.clearkey", {"clearkey", "W3C Clear Key", true}}'),
    ('protect: embedded key shown', 'src/core/protect.cpp', 'if (l == "data") return', 'if (false) return'),
    ('protect: asset name shown', 'src/core/protect.cpp', 'if (l == "skd") return', 'if (false) return'),
    ('protect: key address keeps its query', 'src/core/protect.cpp', 'uri.substr(0, q) + "?REDACTED"', 'uri'),
    ('protect: account in a key address shown', 'src/core/protect.cpp', "at < s.find('/', host + 3)) s =", "at < s.find('/', host + 3) && false) s ="),
    ('protect: key addresses stay in the playlist text', 'src/core/diagnostics.cpp', 'redact(clip(hideKeyUris(toUtf8(clip(shown, kBodyKeep))), kBodyKeep))', 'redact(clip(toUtf8(clip(shown, kBodyKeep)), kBodyKeep))'),
    ('protect: key bytes recorded', 'src/core/diagnostics.cpp', '            return x;\n        }\n        if (!opt.bodies', '        }\n        if (!opt.bodies'),
    ('protect: login challenge shown', 'src/core/diagnostics.cpp', 'h[k] = schemeOf(v) + " REDACTED"', 'h[k] = v'),
    ('protect: license address asked', 'src/core/diagnostics.cpp', 'if (named || std::any_of(p.keys.begin(), p.keys.end(), other)) {', 'if (false) {'),
    ('protect: key asked for unknown methods', 'src/core/diagnostics.cpp', 'if (key->method != "AES-128" && key->method != "SAMPLE-AES"', 'if (false && key->method != "SAMPLE-AES"'),
    ('protect: login is a refusal', 'src/core/diagnostics.cpp', 'check.status == 401 || check.status == 407', 'false'),
    ('protect: refusal is an outage', 'src/core/diagnostics.cpp', 'else if (check.status == 403)', 'else if (false)'),
    ('protect: any answer is a key', 'src/core/diagnostics.cpp', 'else if (r.response.body.size() != 16)', 'else if (false)'),
    ('protect: browser block is an outage', 'src/core/diagnostics.cpp', 'if (e.code == ErrorCode::BrowserBlocked) { check.state', 'if (false) { check.state'),
    ('protect: decryption claimed without audio', 'src/core/diagnostics.cpp', 's.decrypted = s.attempted && (', 's.decrypted = s.attempted || ('),
    ('protect: a readable container proves no key', 'src/core/diagnostics.cpp', ' || (s.format.container == "mpeg-ts" && (s.format.video || !s.format.codec.empty()))', ''),
    ('protect: container taken for audio', 'src/core/diagnostics.cpp', 'st.seen.heard = s.format.codec_certain;', 'st.seen.heard = true;'),
    ('protect: opened data called unreadable', 'src/core/diagnostics.cpp', 'else if (!encrypted.empty() && !opened)', 'else if (!encrypted.empty())'),
    ('protect: late sound not looked for', 'src/core/diagnostics.cpp', 'if (s.format.container == "mpeg-ts" && !s.format.codec.empty() && !s.format.codec_certain', 'if (false && !s.format.codec_certain'),
    ('protect: short segments read twice', 'src/core/diagnostics.cpp', ' && s.response.body.size() >= 16384 && !run.cancelled()', ''),
    ('protect: wrong IV not noticed', 'src/core/diagnostics.cpp', 's.iv_fits = usable && (s.format.certain ?', 's.iv_fits = true || (s.format.certain ?'),
    ('protect: tags of a decrypted segment ignored', 'src/core/diagnostics.cpp', 'main.plain.empty() ? main.response.body : main.plain', 'main.response.body'),
    ('protect: segment numbers ignored', 'src/core/diagnostics.cpp', 'seg.sequence >= 0 ? seg.sequence : p.segment_total - 1', '0'),
    ('protect: closed stream not mentioned', 'src/core/diagnostics.cpp', 'st.seen.blocked = "The stream could not be read', 'if (false) st.seen.blocked = "The stream could not be read'),
    ('protect: unknown system is DRM', 'src/core/protect.cpp', 'return s.system.drm; });\n    const bool unknown', 'return s.system.drm || s.system.id.empty(); });\n    const bool unknown'),
    ('protect: any encryption is DRM', 'src/core/protect.cpp', '    } else if (drm) {', '    } else if (drm || !active.empty()) {'),
    ('protect: declared DRM is confirmed', 'src/core/protect.cpp', 'confidence = data ? "confirmed" : address', 'confidence = drm ? "confirmed" : address'),
    ('protect: skd address not noticed', 'src/core/protect.cpp', 'const bool skd = lower(k.uri.substr(0, 4)) == "skd:";', 'const bool skd = false;'),
    ('protect: declared encryption is confirmed', 'src/core/protect.cpp', 'confidence = in.decrypted || observed ? "confirmed" : "declared";', 'confidence = "confirmed";'),
    ('protect: no sign means clear', 'src/core/protect.cpp', 'kind = "not_signaled";', 'kind = "clear";'),
    ('protect: playlist believed over the data', 'src/core/protect.cpp', 'if (contradicts && !drm) {', 'if (false) {'),
    ('protect: sample encryption is readable', 'src/core/protect.cpp', '(active.empty() || newest_clear || whole)', 'true'),
    ('protect: key changes not counted', 'src/core/protect.cpp', 'else if (uri(*before) != uri(s)) ++key_changes;', ''),
    ('protect: encryption changes not counted', 'src/core/protect.cpp', 'if (method(*before) != method(s)) ++method_changes;\n                else ', ''),
    ('protect: token values reported', 'src/core/protect.cpp', 't.names.push_back(name);', 't.names.push_back(pair);'),
    ('protect: a number alone is a token', 'src/core/protect.cpp', 'if (t.names.empty()) t.expires = t.lifetime = 0;', ''),
    ('protect: refusal means a login', 'src/core/protect.cpp', 'a.status == 401 ? json(true)', 'a.status > 0 ? json(true)'),
    ('protect: pssh box ignored', 'src/core/audio.cpp', 'if (type == "pssh" &&', 'if (type == "xxxx" &&'),
    ('protect: unprotected track called encrypted', 'src/core/audio.cpp', 'f.protection.encrypted = u8(in, 6) != 0;', ''),
    ('protect: scrambled packets read', 'src/core/audio.cpp', 'if (id == pid && u8(p, 3) & 0xC0) { f.protection.scrambled = true; continue; }', ''),
    ('protect: sample encryption type unknown', 'src/core/audio.cpp', 'f.protection.sample_aes = type == 0xCF', 'f.protection.sample_aes = type == 0x99'),
    ('protect: one key for all formats', 'src/core/parse.cpp', 'if (same != active.end()) *same = at;', 'if (!active.empty()) active.front() = at;'),
    ('protect: range ignored', 'src/core/diagnostics.cpp', '"bytes=" + std::to_string(from)', '"bytes=" + std::to_string(0 * from)'),
    ('protect: range start ignored for the IV', 'src/core/diagnostics.cpp', 'if (s.elsewhere) s.iv_fits = true;', ''),
    ('protect: CSV leaves protection out', 'src/core/render.cpp', 'row(with(r, values));', 'row(r);'),
    ('protect: DASH entries not read', 'src/core/protect.cpp', 'm.dash = s.substr(0, 4096).find("<MPD") != std::string::npos;', 'm.dash = false;'),
    ('protect: signed addresses not hidden', 'src/core/result.cpp', 'bool hide = tokenName(word);', 'bool hide = false;'),
    ('protect: other key schemes shown', 'src/core/protect.cpp', 'if (l != "http" && l != "https") return', 'if (false) return'),
    ('protect: only the first key address hidden', 'src/core/protect.cpp', '            done = to;\n        }', '            done = to;\n            break;\n        }'),
    ('protect: manifest read again and again', 'src/core/protect.cpp', '        i = e;  // never look at the same text twice\n', ''),
    ('protect: manifest body shown', 'src/core/diagnostics.cpp', 'if (body.find("ContentProtection") != std::string::npos ||', 'if (false && body.find("ContentProtection") != std::string::npos ||'),
    ('protect: license data shown as hex', 'src/core/diagnostics.cpp', 'body.substr(0, 320).find("pssh") == std::string::npos && ', ''),
    ('protect: key asked although the master names DRM', 'src/core/diagnostics.cpp', '(master && std::any_of(', '(false && std::any_of('),
    ('protect: key asked although the data names DRM', 'src/core/diagnostics.cpp', 'if (init_read && !s.raw.codec_certain) adopt(detectAudio(init_data.body));', ''),
    ('protect: open start taken for an open segment', 'src/core/diagnostics.cpp', 'if (open_start) s.raw = s.format = {};', ''),
    ('protect: tags of another part used', 'src/core/diagnostics.cpp', 'main.elsewhere ? Id3Info{} : ', ''),
    ('protect: missing initialization section not mentioned', 'src/core/diagnostics.cpp', 'if (why.reason.empty() && s.init_error && !s.format.codec_certain) why =', 'if (false) why ='),
    ('protect: blocked initialization section not named', 'src/core/diagnostics.cpp', 'if (s.init_error.code == ErrorCode::BrowserBlocked) st.seen.by_browser = true;', ''),
    ('protect: range of the initialization section ignored', 'src/core/diagnostics.cpp', 'seg.map_from > 0 && init_data.status != 206', 'false'),
    ('protect: mono core contradicts stereo', 'src/core/diagnostics.cpp', '!(core && f.channels == 1 && channels == 2)', 'true'),
    ('protect: endless ranges accepted', 'src/core/parse.cpp', 'if (length > kFar || from > kFar) {', 'if (false) {'),
    ('protect: sum of ranges unchecked', 'src/core/parse.cpp', 'if (seg.range_from > kFar) {', 'if (false) {'),
    ('engine: page does not count bytes', 'src/browser/browser.cpp', 'r.received += static_cast<size_t>(n);', ''),
    ('engine: page loses the part', 'src/browser/browser.cpp', 'r.partial = std::move(r.body);', ''),
    ('engine: page does not mark the break', 'src/browser/browser.cpp', 'r.phase = "body";', ''),
    ('rc3: interruption is a plain failure', C + 'net.cpp', 'default: return r.interrupted() ? "interrupted" :', 'default: return false ? "interrupted" :'),
    ('rc3: received bytes not counted', C + 'curl_transport.cpp', 'st.res.received += len;', ''),
    # Not listed, because nothing can tell it apart: 'r.partial = r.body;' in place of the move in curl_transport.cpp.
    # The next statement there is fail(), which always empties the body.
    ('rc3: broken body dropped', C + 'curl_transport.cpp', 'r.partial = std::move(r.body);', 'r.body.clear();'),
    ('rc3: end of the headers not noticed', C + 'curl_transport.cpp', '{ st.res.answered = true; return s * n; }', '{ return s * n; }'),
    ('rc3: reset not told apart', C + 'curl_transport.cpp', 'code == kReset ? "reset"', 'false ? "reset"'),
    ('rc3: early end not told apart', C + 'curl_transport.cpp', 'rc == CURLE_PARTIAL_FILE ? "short"', 'false ? "short"'),
    ('rc3: unverifiable end taken as seen', C + 'curl_transport.cpp', 'r.end_seen = version >= CURL_HTTP_VERSION_2_0 ||', 'r.end_seen = true ||'),
    ('rc3: headers without an end accepted', C + 'curl_transport.cpp', 'if (rc == CURLE_OK && (r.answered || r.status == 0)) return;', 'if (rc == CURLE_OK) return;'),
    ('rc3: addresses not recorded', C + 'curl_transport.cpp', 'st.res.tried.push_back(text);', ';'),
    ('rc3: redirect of a broken answer lost', C + 'net.cpp', '(!r.response.error || r.response.interrupted()) && !hop.location.empty()', '!r.response.error && !hop.location.empty()'),
    ('rc3: broken error page is a network failure', C + 'diagnostics.cpp', 'if (r.interrupted() && r.status >= 400) return', 'if (false) return'),
    ('rc3: part of a stream not examined', C + 'diagnostics.cpp', 'if (r.response.interrupted() && r.response.status < 400) keepPart(run, st, r.response, url);', ''),
    ('rc3: part of a segment not examined', C + 'diagnostics.cpp', 'if (AudioFormat f = detectAudio(s.response.partial); f.codec_certain) s.format = std::move(f);', ''),
    ('rc3: encrypted part read as audio', C + 'diagnostics.cpp', 's.response.status < 400 && seg.keys.empty() && ', 's.response.status < 400 && '),
    ('rc3: part of another range used', C + 'diagnostics.cpp', '&& (from <= 0 || s.response.status == 206))\n            if (AudioFormat', '&& true)\n            if (AudioFormat'),
    ('rc3: broken segment is complete', C + 'diagnostics.cpp', 'st.broken ? "partial" : "ok"', 'false ? "partial" : "ok"'),
    ('rc3: part not marked', C + 'diagnostics.cpp', '{"from_partial", part && f.codec_certain}', '{"from_partial", false}'),
    ('rc3: last line of a part shown', C + 'diagnostics.cpp', "s.interrupted() ? body.substr(0, body.rfind('\\n') == std::string::npos ? 0 : body.rfind('\\n') + 1) : body", 'body'),
    ('rc3: slow connection not explained', C + 'diagnostics.cpp', 'r.tried.size() > 1 && r.timings.connect >= 1000', 'false'),
    ('rc3: fast connection blamed', C + 'diagnostics.cpp', 'r.timings.connect >= 1000', 'true'),
    ('rc3: fragments sent', C + 'net.cpp', 'req.url = r.final_url = cur.str();', 'r.final_url = cur.str(); req.url = cur.str() + "#f";'),
    ('rc3: page calls a broken transfer blocked', 'web/browser/host.js', 'this.failed(true); return -1;', 'this.failed(); return -1;'),
    ('rc3: end tag makes a recording', C + 'parse.cpp', 'l.state = "ended";', 'l.state = "recording";'),
    ('rc3: first number ignored', C + 'parse.cpp', 'if (first > 1 && p.type != "VOD") {', 'if (false) {'),
    ('rc3: declared recording called a window', C + 'parse.cpp', 'first > 1 && p.type != "VOD"', 'first > 1'),
    ('rc3: change after the end accepted', C + 'parse.cpp', 'if (w.start.ended && changed)', 'if (false)'),
    ('rc3: completion while watching is a contradiction', C + 'parse.cpp', 'if (w.start.ended && changed)', 'if (p.ended && changed)'),
    ('rc3: open VOD accepted', C + 'parse.cpp', 'if (p.type == "VOD" && !p.ended)', 'if (false)'),
    ('rc3: event may drop segments', C + 'parse.cpp', 'if (p.type == "EVENT" && w.moved())', 'if (false)'),
    ('rc3: growth not noticed', C + 'parse.cpp', 'bool event = p.type == "EVENT";\n        if (stalled)', 'bool event = false;\n        if (stalled)'),
    ('rc3: stall after two segments', C + 'parse.cpp', 'w.seconds > 3 * wait', 'w.seconds > 2 * wait'),
    ('rc3: recording after a short look', C + 'parse.cpp', '(kept && w.seconds >= wait)', 'kept'),
    ('rc3: unchanged list proves nothing', C + 'parse.cpp', '(kept && w.seconds >= wait)', 'false'),
    ('rc3: tokens count as movement', C + 'parse.cpp', "r.last = u.substr(u.rfind('/') + 1);", 'r.last = p.segments.back().uri;'),
    ('rc3: numbering going back unnoticed', C + 'parse.cpp', 'else if (r.first < end.first) went_back = true;', ''),
    ('rc3: durations of dropped segments lost', C + 'parse.cpp', 'if (have_seg) { ++p.segment_total; p.duration', 'if (have_seg) { p.duration'),
    ('rc3: ended list read once', C + 'diagnostics.cpp', 'if (again && p.ended && !run.cancelled())', 'if (false)'),
    ('rc3: live list read twice', C + 'diagnostics.cpp', 'if (again && p.ended && !run.cancelled())', 'if (again && !run.cancelled())'),
    ('rc3: historical title shown as current', C + 'diagnostics.cpp', 'if (!pick && !s.historical && want(s)) pick = &s;', 'if (!pick && want(s)) pick = &s;'),
    ('rc3: history not marked', C + 'diagnostics.cpp', 'if (l.over) {\n            s.historical', 'if (false) {\n            s.historical'),
    ('rc3: contradiction stays confirmed', C + 'diagnostics.cpp', 'else if (!l.contradictions.empty() && s.confidence == Confidence::Confirmed)', 'else if (false)'),
    ('rc3: complete list stalls', C + 'diagnostics.cpp', '!latest.ended && secs > 0 && edge1 == edge0', 'secs > 0 && edge1 == edge0'),
    ('rc3: report ignores the samples', C + 'diagnostics.cpp', 'lat["playlist"]["observed"]["reads"] > 1)', 'false)'),
    ('rc3: LOAS configuration ignored', C + 'audio.cpp', 'if (s.rate <= 0 || !*s.profile) return f;', 'return f;'),
    ('rc3: LOAS frames without configuration break the run', C + 'audio.cpp', 'if (k.read == loas && (!a.rate || !b.rate))', 'if (false)'),
    ('rc3: USAC rate of the core', C + 'audio.cpp', 'if (r) s.rate = r;\n        if (ch', 'if (ch'),
    ('rc3: extension not read', C + 'audio.cpp', 'x.get(11) == 0x2B7', 'x.get(11) == 0x2B8'),
    ('rc3: parametric stereo not read', C + 'audio.cpp', 'x.get(11) == 0x548', 'x.get(11) == 0x549'),
    ('rc3: extension contradicts LC', C + 'audio.cpp', '(c.profile == "LC" && f.profile_basis == "extension")', 'false'),
    ('rc3: core proves LC at low rates', C + 'audio.cpp', 'if (f.sample_rate > 24000) return Verdict::Match;', 'return Verdict::Match;'),
    ('rc3: stereo core accepted for HE-AAC v2', C + 'audio.cpp', 'if (v2 && f.channels > 1) return Verdict::Mismatch;', ''),
    ('rc3: profile mismatch hidden by the family', C + 'diagnostics.cpp', 'if (q == Verdict::Mismatch) conflict("profile"', 'if (false) conflict("profile"'),
    ('rc3: profile uncertainty not told', C + 'audio.cpp', 'why = "The data that was read does not name the AAC profile."; ', ''),
    ('rc3: E-AC-3 labeled AC-3', C + 'audio.cpp', 'f.container = k.read == ac3 ? a.codec : k.container;', 'f.container = k.container;'),
    ('rc3: E-AC-3 bass channel lost', C + 'audio.cpp', 'kCh[u8(d, 4) >> 1 & 7] + static_cast<int>(u8(d, 4) & 1)', 'kCh[u8(d, 4) >> 1 & 7]'),
    ('rc3: E-AC-3 substream counted as time', C + 'audio.cpp', '!main ? 0 : sr < 3', 'sr < 3'),
    ('rc3: E-AC-3 low rates', C + 'audio.cpp', 'kRate[low] / 2', 'kRate[low]'),
    ('rc3: AC-3 bass channel misplaced', C + 'audio.cpp', '(mode == 2 ? 2 : 0)', '0'),
    ('rc3: MP4 channels of Dolby from the label', C + 'audio.cpp', 'if (kind == "dac3" || kind == "dec3") dolby(kind, c.substr(8, m - 8), f);', ''),
    ('rc3: Speex rate unchecked', C + 'audio.cpp', 'rate >= 1000 && rate <= 192000 && (channels == 1 || channels == 2)', 'true'),
    ('rc3: codecs parameter ignored', C + 'audio.cpp', "at != std::string::npos && type.find(';') < at", 'false && at != std::string::npos'),
    ('rc3: unknown issuer called missing', C + 'tls.cpp', 'possible(j, "unknown_authority", "The issuing authority may not be known to this computer.");', ''),
    ('rc3: first problem taken for all', C + 'tls.cpp', 'j["first_problem_only"] = true;', ''),
    ('rc3: Schannel dates without a place', C + 'tls.cpp', 'if (expired > 0) cause', 'if (false) cause'),
    ('rc3: Schannel second problem lost', C + 'tls.cpp', 'if (has(0x10000)) issuerNotFound(j);\n    else if (has(0x20))', 'if (false) issuerNotFound(j);\n    else if (false)'),
    ('rc3: message beats the number', C + 'tls.cpp', 'if (verify == 1) {  // curl', 'if (true) {  // curl'),
    ('rc3: certificate checks off', C + 'curl_transport.cpp', 'curl_easy_setopt(h_, CURLOPT_PROXY, "");', 'curl_easy_setopt(h_, CURLOPT_PROXY, ""); curl_easy_setopt(h_, CURLOPT_SSL_VERIFYPEER, 0L);'),
    ('rc3: another path called a gap', C + 'tls.cpp', 'j["issuer_sent"] = n != 2;', 'j["issuer_sent"] = n == 0;'),
    ('rc3: local certificate not mentioned', C + 'diagnostics.cpp', 'r.tls["issuer_sent"] == false) {', 'false) {'),
]


def run(cmd, timeout=240):
    try:
        p = subprocess.run(cmd, cwd=WORK, capture_output=True, text=True, encoding="utf8", errors="replace", timeout=timeout, env=dict(os.environ, PYTHONIOENCODING="utf8"))
        return p.returncode, p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        return -1, "timed out"


def suites():
    """Returns the name of the first suite that fails and its first failure."""
    exe = "build/SniffIHeartRadio" + (".exe" if os.name == "nt" else "")
    for name, cmd in [("unit", [str(WORK / "build/tests/unit_tests")]), ("legacy", [sys.executable, "tests/legacy_golden.py", exe]),
                      ("integration", [sys.executable, "tests/integration.py", exe]),
                      *([("browser", ["node", "tests/browser_parity.mjs", WASM, exe])] if WASM else [])]:
        rc, out = run(cmd)
        if rc:
            fails = [x for x in out.splitlines() if "FAIL" in x or "expected" in x]
            return name, (fails or [out[-150:]])[0]
    return None, ""


if WORK.exists():
    shutil.rmtree(WORK)
shutil.copytree(ROOT, WORK, ignore=shutil.ignore_patterns("build", "build-*", "dist", ".git", "*.exe", "docs"))
rc, out = run(["cmake", "-S", ".", "-B", "build", "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Debug", "-DCMAKE_CXX_FLAGS_DEBUG=-O0",
               "-DSNIFF_CURL_PREFIX=" + os.environ.get("SNIFF_CURL_PREFIX", "")])
rc, out = run(["cmake", "--build", "build", "-j", JOBS], 900)
assert rc == 0, out[-2000:]


def module():
    rc, out = run(["cmake", "--build", "wasm", "-j", JOBS], 900)
    return rc, out


if OWN_WASM:
    rc, out = run(["emcmake", "cmake", "-S", ".", "-B", "wasm", "-G", "Ninja", "-DCMAKE_BUILD_TYPE=MinSizeRel"])
    assert rc == 0 and module()[0] == 0, out[-2000:]
    WASM = str(WORK / "wasm")
assert suites()[0] is None, "the unchanged copy must pass first: " + str(suites())
# Ties the result to one exact source tree.
tree = hashlib.sha256()
for d in ("cmake", "include", "src", "tests", "web"):
    for f in sorted((WORK / d).rglob("*")):
        if f.is_file() and "__pycache__" not in f.parts:
            tree.update(f.relative_to(WORK).as_posix().encode() + b"\0" + f.read_bytes().replace(b"\r\n", b"\n") + b"\0")
print("unchanged copy passes, tree", tree.hexdigest(), flush=True)
alive = []
count = 0
part = [int(x) for x in ONLY.split("/")] if len(ONLY) == 3 and ONLY[1] == "/" else None
for n, (name, file, a, b) in enumerate(MUTANTS):
    if part and n % part[1] != part[0] - 1:
        continue
    if ONLY and not part and not any(name.startswith(x) for x in ONLY.split(",")):
        continue
    count += 1
    path = WORK / file
    text = path.read_text("utf8")
    engine = file.startswith("src/browser/")
    if (file.endswith(".js") and not WASM) or (engine and not OWN_WASM):
        print(f"skipped  {name}: {'SNIFF_WASM_BUILD' if engine else 'SNIFF_WASM'} is not set")
        count -= 1
        continue
    if text.count(a) < 1:
        print(f"INVALID  {name}: text not found")
        alive.append(name)
        continue
    path.write_text(text.replace(a, b, 1), "utf8", newline="\n")
    rc, out = module() if engine else run(["cmake", "--build", "build", "-j", JOBS], 900)
    if rc:
        print(f"INVALID  {name}: does not build: {[x for x in out.splitlines() if 'error' in x][:1]}", flush=True)
        alive.append(name)
    else:
        suite, why = suites()
        print(f"{'killed' if suite else 'SURVIVED':8} {name}: {suite} {why.strip()[:110]}", flush=True)
        if not suite:
            alive.append(name)
    path.write_text(text, "utf8", newline="\n")
    if engine:
        assert module()[0] == 0, "the module must build again after " + name
print(f"{count - len(alive)} of {count} mutants killed")
sys.exit(1 if alive else 0)
