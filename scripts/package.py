"""Builds a release archive and its checksum. The same inputs give the same bytes.
Usage: python scripts/package.py [build dir]     Output goes to dist/."""
import argparse
import gzip
import hashlib
import io
import os
import pathlib
import platform
import re
import subprocess
import sys
import tarfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
WINDOWS = os.name == "nt"
ap = argparse.ArgumentParser()
ap.add_argument("build", nargs="?", type=pathlib.Path, default=ROOT / "build/release")
ap.add_argument("--arch", default={"amd64": "x64", "x86_64": "x64", "aarch64": "arm64", "arm64": "arm64"}[platform.machine().lower()])
ap.add_argument("--curl", type=pathlib.Path, default=ROOT / "build/libcurl", help="folder made by scripts/build_curl_windows.sh")
ap.add_argument("--toolchain", help="CMake toolchain file for a cross build; give --arch too")
args = ap.parse_args()
arch, build = args.arch, args.build.resolve()
STAMP = (2026, 1, 1, 0, 0, 0)  # fixed, so archives do not depend on the clock
EPOCH = 1767225600

env = dict(os.environ, SOURCE_DATE_EPOCH=str(EPOCH))
options = ["-DSNIFF_TESTS=OFF"]
curl = args.curl.resolve()
if WINDOWS:
    if not (curl / "lib/libcurl.a").exists():
        sys.exit("Build the release libcurl first, in an MSYS2 UCRT64 shell: sh scripts/build_curl_windows.sh")
    options += [f"-DSNIFF_CURL_PREFIX={curl.as_posix()}", "-DCMAKE_EXE_LINKER_FLAGS=-Wl,-Map=link.map"]
if args.toolchain:
    options += [f"-DCMAKE_TOOLCHAIN_FILE={args.toolchain}"]
subprocess.run(["cmake", "-S", str(ROOT), "-B", str(build), "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release", *options], check=True, env=env, stdout=subprocess.DEVNULL)
subprocess.run(["cmake", "--build", str(build), "-j", os.environ.get("JOBS", "6")], check=True, env=env)
exe = build / ("SniffIHeartRadio.exe" if WINDOWS else "SniffIHeartRadio")
version = re.search(r'kVersion = "([^"]+)"', (build / "generated/version.h").read_text()).group(1)
assert version.encode() in exe.read_bytes()

notice = "Third-party software in SniffIHeartRadio\n\n== cpp-httplib ==\n" + (ROOT / "third_party/httplib/LICENSE").read_text("utf8")
notice += "\n== nlohmann/json ==\n" + (ROOT / "third_party/licenses/nlohmann-json.txt").read_text("utf8")


def add(title, path):
    global notice
    if not path.is_file():
        sys.exit(f"license text not found: {path}")
    notice += f"\n== {title} ==\n" + path.read_text("utf8", errors="replace")


if WINDOWS:  # the static program contains every library the linker took code from
    compiler = pathlib.Path(re.search(r"CMAKE_CXX_COMPILER:\w+=(.+)", (build / "CMakeCache.txt").read_text("utf8")).group(1))
    texts = compiler.parent.parent / "share/licenses"  # next to the compiler, since Git for Windows ships a second, older set
    linked = set(re.findall(r"[/\\]lib([\w+.-]+?)\.a\b", (build / "link.map").read_text("utf8", errors="replace")))
    ours = {"sniffcore", "sniffweb"}
    gcc = {"stdc++", "gcc", "gcc_eh"}
    mingw = {"mingw32", "mingwex", "msvcrt", "ucrt", "ucrtbase", "moldname", "pthread", "winpthread"}
    system = {"kernel32", "ws2_32", "crypt32", "bcrypt", "normaliz", "iphlpapi", "secur32", "user32", "shell32", "advapi32", "winspool", "uuid",
              "oleaut32", "ole32", "gdi32", "comdlg32"}  # import libraries of Windows itself
    unknown = {x for x in linked - ours - gcc - mingw - system - {"curl"} if not x.startswith("api-ms-win-")}
    if unknown:
        sys.exit(f"libraries without a reviewed license in the program: {sorted(unknown)}")
    add("curl", curl / "licenses/curl.txt")
    add("GCC runtime libraries: exception to the GPL that permits this use", texts / "gcc-libs/COPYING.RUNTIME")
    add("GCC runtime libraries: GPL version 3", texts / "gcc-libs/COPYING3")
    for f in sorted((texts / "crt").rglob("*")) + sorted((texts / "winpthreads").rglob("*")):
        if f.is_file():
            add(f"mingw-w64 {f.parent.name}: {f.name}", f)
else:
    notice += "\nlibcurl and its libraries are used from the system and are not part of this archive.\n"

name = f"SniffIHeartRadio-{version}-{'windows' if WINDOWS else 'linux'}-{arch}"
files = [(exe.name, exe.read_bytes(), 0o755)]
for f in ("README.md", "CHANGELOG.md", "LICENSE"):
    files.append((f, (ROOT / f).read_bytes().replace(b"\r\n", b"\n"), 0o644))
for f in sorted((ROOT / "docs/images").glob("*.png")):
    files.append((f"docs/images/{f.name}", f.read_bytes(), 0o644))
files.append(("THIRD_PARTY_LICENSES.txt", notice.replace("\r\n", "\n").encode("utf8"), 0o644))

out = ROOT / "dist"
out.mkdir(exist_ok=True)
if WINDOWS:
    archive = out / (name + ".zip")
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for f, data, mode in files:
            i = zipfile.ZipInfo(f"{name}/{f}", STAMP)
            i.compress_type, i.external_attr, i.create_system = zipfile.ZIP_DEFLATED, mode << 16, 3
            z.writestr(i, data)
else:
    archive = out / (name + ".tar.gz")
    with open(archive, "wb") as raw, gzip.GzipFile("", "wb", 9, raw, EPOCH) as gz, tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for f, data, mode in files:
            i = tarfile.TarInfo(f"{name}/{f}")
            i.size, i.mode, i.mtime = len(data), mode, EPOCH
            t.addfile(i, io.BytesIO(data))
digest = hashlib.sha256(archive.read_bytes()).hexdigest()
(out / (archive.name + ".sha256")).write_text(f"{digest}  {archive.name}\n", newline="\n")
print(archive, archive.stat().st_size, digest)
