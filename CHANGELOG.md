# Changelog

This project follows [semantic versioning](https://semver.org/).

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
