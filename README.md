# SniffIHeartRadio

I built SniffIHeartRadio to answer one question about a radio stream: what is it really telling its listeners? Give it an iHeart station or any HLS, Shoutcast or Icecast address, and it shows where the stream leads, what is playing according to each source, which audio format it really carries, whether it is protected, how fast the server answers, and how far each answer can be trusted.

It started as a small prober for the now-playing data behind [RE-MOCT](https://github.com/RadMageIRL/re-moct), and it still reads and writes the station cache RE-MOCT uses. It is now a command line tool with a local web interface, plus a [browser edition](https://radmageirl.github.io/SniffIHeartRadio/) that needs no installation. All three run the same diagnostics.

![Now-playing results in the web interface](docs/images/metadata-light.png)

It is a diagnostic tool. It does not play, record or store audio.

## What it does

- Identifies iHeart stations by id, token, stream address or page address.
- Compares every now-playing source: segment ID3 tags, playlist tags, ICY metadata and the iHeart API.
- Labels each answer as confirmed, best guess, out of date or unavailable, and names its source.
- Follows redirects one hop at a time and shows the session tokens a stream hands out, with their values hidden.
- Reads HLS playlists and classifies segments as song, ad, promo or boundary.
- Identifies the audio format from the data and compares it with what the server and the playlist declare.
- Tells ordinary encryption, DRM, logins and expiring tokens apart, with the evidence for each.
- Measures DNS, connection, TLS and first byte times, and checks that the live edge keeps moving.
- Watches a station and reports each change.
- Exports JSON, CSV, Markdown and plain text.

## Install

Version 1.0.0-rc.2 is a release candidate.

**Windows x64:** unpack the zip and run `SniffIHeartRadio.exe`. It is one file and needs nothing else. Windows 10 version 1903 or later is required for folder names outside your system code page.

**Linux x64:** unpack the archive and install the libcurl 4 runtime (`sudo apt install libcurl4t64` on Debian 13). The binary needs glibc 2.38 and the libstdc++ from GCC 13.2, or later versions. I have only tested it on Debian 13. On an older system, build from source.

| Platform | State |
| --- | --- |
| Windows 11 x64 | Built and tested |
| Debian 13 x64 (under WSL 2) | Built and tested |
| Linux ARM64 | Cross-built, and passes the full test suite under QEMU emulation. Not yet run on a Raspberry Pi. No package |
| macOS | Not tested |

## Command line

```
SniffIHeartRadio <command> [arguments] [options]
```

A station can be written as `4366`, `zc4366`, a stream address, or an `iheart.com/live/...` page address.

### Identify a station

```console
SniffIHeartRadio station 4366
SniffIHeartRadio station https://www.iheart.com/live/925-the-breeze-4366/ --format json
SniffIHeartRadio station 4366 --save
```

`--save` stores the station in the cache shared with RE-MOCT. No other command writes to that cache, apart from `metadata --save` and the original `-S` and `-M` modes.

### Find what is playing

```console
SniffIHeartRadio metadata 4366
SniffIHeartRadio metadata 4366 --all-endpoints -v
SniffIHeartRadio metadata 4366 --no-id3 --format csv
```

### Inspect a stream

```console
SniffIHeartRadio stream https://stream.revma.ihrhls.com/zc4366/hls.m3u8
SniffIHeartRadio stream 4366 -vv
```

Works with HLS, Shoutcast and Icecast, and with PLS and M3U files that point at a stream. `-v` lists requests and `-vv` adds response bodies.

The result has a section on the [audio format](#audio-format) and one on [encryption and DRM](#encryption-and-drm). `--no-id3` leaves the newest segment unread, so the format stays unverified and no key is requested.

### Measure latency

```console
SniffIHeartRadio latency 4366 --samples 5 --interval 5
SniffIHeartRadio latency 4366 --samples 3 --compare https://stream.revma.ihrhls.com/zc4366/hls.m3u8
```

`--compare` reports how far a second playlist runs ahead of the first. That number is only meaningful for two renditions of one station, because it relies on shared segment numbers.

### Follow the redirects

```console
SniffIHeartRadio handshake 4366
SniffIHeartRadio handshake 4366 --player-params
```

`--player-params` repeats the request with the query string the iHeart web player sends, using random identifiers.

### Watch for changes

```console
SniffIHeartRadio monitor 4366 --count 4 --interval 15
SniffIHeartRadio monitor 4366 --duration 60 --format json
```

Without `--count` or `--duration` it runs until Ctrl+C. JSON output is one object per line.

### Write a report

```console
SniffIHeartRadio report 4366 --output report.md
SniffIHeartRadio report 4366 --format json --samples 2
```

### Look at the station cache

```console
SniffIHeartRadio cache list
SniffIHeartRadio cache path
```

The list flags entries that RE-MOCT cannot use.

You can use both programs at the same time. They take turns through a lock file, and each save writes a complete new file before it replaces the old one, so neither loses what the other stored. I have tested this with RE-MOCT 1.6.4. If another program keeps the file open for longer, the save fails with exit code 7 and the old file stays as it was.

### Original modes

```console
SniffIHeartRadio -S https://stream.revma.ihrhls.com/zc4366/hls.m3u8
SniffIHeartRadio -M https://stream.revma.ihrhls.com/zc4366/hls.m3u8
SniffIHeartRadio -P https://stream.revma.ihrhls.com/zc4366/hls.m3u8
```

`-S` tries every known API address, `-M` runs the lookup RE-MOCT performs, and `-P` lists the playlist tags. They print what they always did and still log to `re-moct-iheartbeat.log` in the temp folder. The changes are listed in [CHANGELOG.md](CHANGELOG.md).

### Common options

| Option | Meaning |
| --- | --- |
| `-f`, `--format` | `text`, `json`, `csv` or `md` |
| `-o`, `--output FILE` | Write to a file. An existing file is kept unless you add `--force` |
| `-t`, `--timeout SEC` | Limit for each request, 1 to 120, default 8 |
| `--connect-timeout SEC` | Limit for connecting |
| `-v`, `-vv`, `-q` | More detail, or none |
| `--allow-private` | Allow addresses on your own network |
| `--user-agent TEXT` | Send another User-Agent |
| `--replay DIR` | Use recorded responses instead of the network |

`SniffIHeartRadio help <command>` lists the options of one command.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success, including partial results |
| 1 | The request worked but there was no data |
| 2 | Wrong usage |
| 3 | Network failure |
| 4 | The server refused, or sent something unusable |
| 5 | Blocked address |
| 6 | Timeout |
| 7 | File error |
| 130 | Interrupted |

The original modes keep their own codes: 0, 1 and 2, plus 130 when interrupted.

## Web interface

```console
SniffIHeartRadio serve
SniffIHeartRadio serve --port 9000 --no-history
```

Open the address it prints, normally `http://127.0.0.1:8787/`. The web interface runs the same diagnostics as the command line and gives the same results. It adds saved stations, history, response bodies in raw and formatted form, and exports.

![Latency diagnostics](docs/images/latency.png)

It listens on your computer only and refuses any other bind address, because it has no accounts. To use it from another computer, open an SSH tunnel: `ssh -L 8787:127.0.0.1:8787 your-host`.

History keeps the newest 200 results, up to 50 MB, in `%LOCALAPPDATA%\SniffIHeartRadio` on Windows and `~/.local/state/sniffiheartradio` on Linux. `--data-dir` moves it and `--no-history` turns it off. Three diagnostics run at once, eight can wait, and 30 can start in a minute.

### Use it from the hosted page

```console
SniffIHeartRadio serve --allow-origin https://radmageirl.github.io
```

With this option the [browser edition](https://radmageirl.github.io/SniffIHeartRadio/app/) can use the program instead of its own engine: choose "The program on this computer" at the top of the page. While the program runs, every page on that one site can then do what the local page can: start diagnostics, read and delete your history, change saved stations and write to the RE-MOCT cache. Leave the option out when you do not need it. The browser may ask for permission first, and some browsers refuse the connection. The address the program prints always works.

### Local API

Everything is under `/api/v1/`. Requests that change something need the header `X-Sniff-Request: 1`, and bodies are JSON.

| Request | Purpose |
| --- | --- |
| `GET info` | Version and limits |
| `POST jobs` | Start a diagnostic: `{"kind": "metadata", "target": "4366", "options": {}}` |
| `GET jobs`, `GET jobs/ID` | Progress, and monitor changes so far |
| `POST jobs/ID/cancel` | Stop a diagnostic |
| `GET results`, `GET results/ID` | History and full results |
| `GET results/ID/export?format=json` | Download as `json`, `csv`, `md` or `txt` |
| `DELETE results`, `DELETE results/ID` | Delete history |
| `GET stations`, `POST stations`, `DELETE stations/ID` | Saved stations |
| `GET cache`, `POST cache` | Read the RE-MOCT cache, or save a confirmed result to it |

## Browser edition

[Open it here.](https://radmageirl.github.io/SniffIHeartRadio/app/) It is the same C++ engine compiled to WebAssembly, behind the same page. Your browser talks to the stations directly. There is no server of mine in between, no proxy, no account and no tracking. Saved stations and history stay in your browser.

A web page can do less than a program:

| | Program | Browser edition |
| --- | --- | --- |
| Now playing, stream, station | Any address | Servers that let web pages read them. iHeart does, many others do not |
| Plain `http` addresses | Yes | No, because the page itself uses `https` |
| Latency | DNS, connection, TLS, first byte | First byte and total only |
| Redirects and handshake | Every step | Start and end only, so there is no handshake check |
| Monitor | Until you stop it | While the tab stays open |
| Why a connection failed | Named | The browser does not say |
| Private address check | Address and DNS result | Address only |
| Parts of a file (byte ranges) | Yes | No. The answer says so when the start of a file is not the newest part |
| Audio format and encryption | Yes | Only for servers that let web pages read the data and the key. Otherwise the result is "not supported", never a match |
| ICY titles and station name | Yes | Only when the server shows them to web pages. The answer says so |
| Exports and history | Yes | Yes |
| RE-MOCT cache, command line, recorded responses | Yes | No |

I have tested it in Chrome, Edge and Firefox. It needs a browser with WebAssembly and module workers.

## How far to trust an answer

- **Confirmed**: read from a known field in a well formed response, and still current.
- **Best guess** (`heuristic`): split out of free text, or an API entry that ended moments ago.
- **Out of date** (`stale`): the entry describes a song that has already ended.
- **Unavailable**: the source gave no answer.

Ads, promos, break markers and empty entries have their own labels and are not shown as songs.

Playlist tags and ID3 tags travel with the audio, so they win over the API. There is one exception: when the stream tags a promo, a song that the API says is still running wins, because some stations tag songs that way. When the tags in the stream disagree with each other, the answer is a best guess. The API follows the web player's timeline, which can differ from the stream by more than a minute.

## Audio format

A server can say one thing and send another. The program keeps three things apart: what is **declared** (content type, ICY headers, `CODECS` in a master playlist, the address), what is **detected** in the data, and what is only **inferred** from the two.

| Result | `audio.result` | Meaning |
| --- | --- | --- |
| Confirmed match | `match` | Audio was seen, and it fits the declaration |
| Confirmed mismatch | `mismatch` | The data contradicts a declaration |
| Declared but not verified | `unverified` | A format is declared, but its audio was not seen |
| Insufficient evidence | `insufficient` | Nothing usable is declared or detected |
| Inspection not supported | `unsupported` | Encryption or a browser limit prevents the check |
| Identified from the data | `undeclared` | Audio was seen, but no format was declared |

A declaration alone is never called a match. Each one has its own verdict, and `audio.reason` says what was missing. `audio.detected.confidence` says how sure the detection itself is. When a video stream keeps its sound in a separate track, that track is checked.

It recognizes AAC, MP3, AC-3, E-AC-3, Opus, Vorbis and FLAC, as plain frames or inside MPEG-TS, MP4 and Ogg. AAC frame headers describe only the core, so HE-AAC can play at twice the shown sample rate.

The check reads the start of one segment, or a short piece of a continuous stream. It shows the format at that moment. It does not show that the stream keeps playing.

## Encryption and DRM

| `protection.class` | Meaning |
| --- | --- |
| `clear` | Audio was read without a key |
| `encrypted` | Ordinary encryption: HLS AES-128, SAMPLE-AES or SAMPLE-AES-CTR with a plain key, Clear Key, or Common Encryption without a named system |
| `drm` | FairPlay, Widevine or PlayReady is named |
| `unidentified` | Protected in a way the program does not know |
| `not_signaled` | No sign was found and no audio was confirmed. That does not prove the stream is open |
| `unchecked` | The stream could not be read |

`protection.confidence` is `confirmed` when the data shows it, `declared` when only a playlist or manifest says so, `inferred` for indirect signs, and `unavailable` without evidence.

| Field | Content |
| --- | --- |
| `methods`, `scheme` | Encryption methods, and the Common Encryption scheme such as `cenc` or `cbcs` |
| `systems` | Key systems, where each was seen, and whether it is DRM |
| `keys` | Method, key format, version and address of each key. Queries, embedded data and asset names are left out |
| `key_endpoint` | `accessible`, `authorization_required`, `refused`, `unreachable`, `unusable`, `browser_blocked`, `not_checked` or `not_applicable` |
| `iv` | `explicit`, `derived` from the segment number, `in_container`, `not_stated` or `invalid` |
| `decryption` | Whether the key was tried, whether it opened the data, and whether the initialization vector fits |
| `segments` | Encrypted and open segments, different keys, and changes between them |
| `inspection` | Whether the audio can be checked: `clear`, `decrypted`, `container_only`, `headers_only` or `none` |
| `authorization`, `tokens` | HTTP logins and refusals, and token names with their lifetime. Never the values |
| `evidence` | Each observation, declaration and inference behind the result |

A few rules follow from what can be known:

- A closed key server, a login or a token in an address is access control, not DRM.
- A key server that answers proves nothing by itself. Only data that opens proves the key.
- When a playlist names an ordinary key and no other key system, the program requests that key once, as a player does, and decrypts the start of one segment in memory. The key is never shown or stored.
- When another key system is named, no key is requested. Licenses are never requested, and DRM is never circumvented.
- SAMPLE-AES is recognized but not decrypted.
- For a DASH manifest, only the protection entries are read.

In practice, encryption is rare on public radio. In December 2026 I looked at 2313 HLS addresses from a public station directory that answered. Seven named a key. Five used ordinary AES-128, and those were television or video streams, not radio. Two used DRM.

### Reading the results in a script

- **JSON:** the sections `stream.audio` and `stream.protection` are new in 1.0.0-rc.2. All earlier fields are still there with the same meaning, so a script that ignores unknown fields keeps working.
- **CSV:** the now-playing, stream and report tables end with seven new columns: `Stream format`, `Format result`, `Protection`, `Protection confidence`, `Key systems`, `Key server` and `Audio inspection`. The segment table also has `Encryption` before them. Earlier columns keep their names and positions. A script that expects a fixed number of columns needs a change.

## About the iHeart endpoints

The iHeart API addresses used here are undocumented and unsupported. iHeart can change or block them at any time. What follows is what I have observed, not a specification:

- The number after `zc` in a stream address is the station id.
- `currentTrackMeta` answers 410, or 204 with `defaultMetadata=true`, when no song is current. That is normal during ads and talk.
- Stream addresses without `/hls.m3u8` send the same fields inside the ICY title.
- `trackHistory` lists a song about 75 to 110 seconds after it starts, sometimes out of order.
- `song_spot` is `T` for spots and `M` or `F` for songs. A `spotInstanceId` of `-1` on a spot marks a station promo. Some stations tag songs that way too, so the tool shows a note.
- Stream segments carry two ID3 tags in a row. The song is in the second one.

A normal lookup makes six requests. Please keep monitor intervals reasonable; the minimum is five seconds. SniffIHeartRadio is not affiliated with or endorsed by iHeartMedia.

## Limits

- Certificates are checked, but not whether they were revoked. A server that leaves out an intermediate certificate is refused.
- Proxies are not used, because a proxy would hide the real destination from the address check.
- Private and local addresses are refused unless you pass `--allow-private`.
- ID3 inspection covers packed audio segments, not MPEG-TS or fMP4.
- The first variant of a master playlist is inspected.
- Only the start of the newest segment is read, or up to 512 KB of it when the sound starts late.
- SAMPLE-AES and DRM streams are not decrypted, and no title is read from them.
- The web interface has no accounts and is meant for one person.

Session tokens, listener ids, encryption keys and the queries of key addresses are hidden in all output, logs and exports. The names of songs and stations, and the addresses you enter, are stored in history until you delete them.

## Build

You need CMake 3.21, Ninja, a C++20 compiler, pkg-config and libcurl 7.85 or later. Python 3 runs the full test suite.

**Windows**, in an MSYS2 UCRT64 shell:

```
pacman -S mingw-w64-ucrt-x86_64-{gcc,cmake,ninja,pkgconf,curl}
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

This uses the libcurl of MSYS2, which brings OpenSSL and three LGPL libraries (libidn2, libunistring, libiconv) into the program. That is fine on your own computer. To pass the program on, use the libcurl of the release instead. It does HTTP and HTTPS only, uses the TLS of Windows, and contains no LGPL code:

```
pacman -S patch
sh scripts/build_curl_windows.sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DSNIFF_CURL_PREFIX=$PWD/build/libcurl
```

**Debian or Ubuntu:**

```
sudo apt install g++ cmake ninja-build pkg-config libcurl4-openssl-dev python3
sh scripts/build_linux.sh build
```

| Component | Version tested | License |
| --- | --- | --- |
| nlohmann/json (`json.hpp`) | 3.11.3 | MIT |
| cpp-httplib (`third_party/httplib`) | 0.72.0 | MIT |
| libcurl | 8.24.0 on Windows, 8.14.1 and 7.88.1 on Debian | curl |
| GCC | 16.1.0 on Windows, 14.2.0 and 12.2.0 on Debian | GPL with runtime exception |

`python scripts/package.py` builds the release archive and its checksum.

## Design

- `src/core` holds the network layer, parsers, diagnostics, cache and exports. Each diagnostic returns one JSON document.
- `src/cli` turns arguments into a diagnostic and prints the document.
- `src/web` runs the same diagnostics as background jobs behind a small HTTP service, and `web` holds the page.
- `src/browser` and `web/browser` are the browser edition: the core as WebAssembly, and a stand-in for the HTTP service.
- `site` and `scripts/build_site.py` produce the website. The guide there is this file.
- `tests` works offline: recorded responses in `tests/fixtures`, output of the original programs in `tests/legacy/golden`, and a local server for network behavior.

The programs this project grew from are still in the repository: `SniffIHeartRadio.cpp` with `IHeartRadio.cpp`, `LatencyProbe.cpp` and `StreamHandshakeProbe.cpp`. They are kept as source for reference and are not part of the build. They need Windows, and `SniffIHeartRadio.cpp` must be compiled together with `IHeartRadio.cpp`.

## License

MIT. See [LICENSE](LICENSE). Third-party licenses are included in each release archive.
