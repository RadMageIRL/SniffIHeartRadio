# Changelog

This project follows [semantic versioning](https://semver.org/).

## 1.0.0-rc.2

Reports the real audio format of a stream and how it is protected, and fixes wrong now-playing answers found in 1.0.0-rc.1.

### Added

- An audio format check. The codec and container are read from the data and compared with every declaration. A declaration counts as a match only after the audio itself was seen.
- Encryption and DRM diagnostics: AES-128, SAMPLE-AES, FairPlay, Widevine, PlayReady and Common Encryption, key servers, logins, expiring tokens, key rotation and initialization vectors. Each result names its evidence. DRM is recognized, never circumvented.
- Audio in a separate track of a video stream is checked in that track.
- Protection entries of DASH manifests. The rest of DASH is not supported.
- Now-playing fields inside ICY titles, which iHeart sends on addresses without `/hls.m3u8`.

### Changed

- Reports have the new fields `stream.audio` and `stream.protection`. All earlier fields are still there.
- CSV has seven new columns at the end of each stream, now-playing and report row, and an encryption column before them in the segment table. Earlier columns keep their places. Scripts that count columns need a change. The README lists the names.
- The `stream`, `metadata`, `monitor` and `report` commands request an ordinary HLS key when a playlist names one. `--no-id3` prevents that.
- A server that announces audio but sends a web page is an error. Real audio without a content type is accepted.

### Fixed

- Break markers in ID3 tags were shown as confirmed songs.
- ICY titles on some iHeart addresses were shown as raw attributes, and ads and promos as songs.
- Sponsor promos and empty entries counted as songs.
- An old ID3 song could win over an ad for minutes.
- Windows-1252 quotes and dashes disappeared from titles, and one damaged character garbled the whole title.
- On Windows, saving to the station cache failed when another program had the file open for a moment. Saves are now tried again for a short time.
- API entries with an unusable title or artist were shown as confirmed.
- Low rate MP3 segments and encrypted segments were reported as unknown.
- Byte ranges in playlists were ignored, so the wrong part of a file was read.
- More kinds of address tokens are hidden, such as Akamai and Amazon signatures.

### Removed

- The two old `SniffIHeartRadio.exe` builds of the original prober, which had the same name as the current program. Their source stays in the repository.

## 1.0.0-rc.1

First versioned build. SniffIHeartRadio is now a command line tool, a local web interface and a browser edition on one shared core.

### Added

- Commands: `station`, `metadata`, `stream`, `latency`, `handshake`, `monitor`, `report`, `cache` and `serve`.
- Output as text, JSON, CSV and Markdown, with exit codes that tell failures apart.
- A confidence level and a source for every now-playing answer.
- Segment ID3, ICY, PLS and M3U inspection, for stations outside iHeart too.
- A web interface with history, saved stations, live monitoring and exports.
- A browser edition that runs the same diagnostics inside a web page, without a server or proxy in between. The README lists what a page cannot do.
- `serve --allow-origin`, which lets that page use the program on your computer. It is off unless you ask for it.
- Protection against redirects and names that lead to private addresses.
- Replay of recorded responses, and an offline test suite.
- CMake builds for Windows x64 and Linux x64.

### Changed

- libcurl replaces WinINet. The Windows build is one file with no DLLs to install, and it uses the TLS of Windows, so security fixes for it arrive with Windows Update.
- The latency and handshake probes are now the `latency` and `handshake` commands. The latency command keeps one session open and times the playlist itself, where the probe opened a new session for each sample.
- The tool identifies itself as SniffIHeartRadio instead of posing as a browser. The endpoints accept that.

### Fixed in the original modes

- `-S` often cached `currentTrackMeta`, which RE-MOCT cannot read, so now-playing stayed blank for that station. It now caches `trackHistory`.
- `-S` cached the station's slogan as its name. It now caches the name.
- `-S` replaced names you had set yourself. It now keeps them.
- `-S` and `-M` cached stations that were never confirmed, for example while offline. They no longer do.
- `-M` crashed when a track had no start time.
- A damaged station cache was discarded. A copy is now kept beside it.
- Two programs saving at the same moment could lose entries. Saves now take turns.
- Session tokens were written to the log and the screen. They are now hidden.
- A playlist longer than the read limit was treated as complete. It is now reported as an error.
