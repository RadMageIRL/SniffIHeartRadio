"""Builds the website and the browser edition into one folder of static files.
Usage: python scripts/build_site.py [--wasm DIR] [--out DIR] [--preview]
Without --wasm it compiles the module first, which needs an activated emsdk."""
import argparse
import html
import json
import os
import pathlib
import re
import shutil
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
REPO = "https://github.com/RadMageIRL/SniffIHeartRadio"
HOME = "https://radmageirl.github.io/SniffIHeartRadio/"
POLICY = ("default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; worker-src 'self'; "
          "connect-src 'self' https: http://127.0.0.1:*; base-uri 'none'; form-action 'none'")
ap = argparse.ArgumentParser()
ap.add_argument("--wasm", type=pathlib.Path)
ap.add_argument("--out", type=pathlib.Path, default=ROOT / "build/site")
ap.add_argument("--preview", action="store_true", help="allow a download table without files")
args = ap.parse_args()


def text(path):
    return (ROOT / path).read_text("utf8").replace("\r\n", "\n")


cmake = text("CMakeLists.txt")
version = re.search(r"project\(\w+ VERSION ([\d.]+)", cmake).group(1)
pre = re.search(r'SNIFF_PRERELEASE "([^"]*)"', cmake).group(1)
version += "-" + pre if pre else ""
release = json.loads(text("site/release.json"))
assert release["version"] == version, f"site/release.json is for {release['version']}, the source is {version}"
assert release["files"] or args.preview, "site/release.json lists no files; package the release first, or pass --preview"


# ---- The part of Markdown that README.md uses -------------------------------------
def inline(s):
    out = []
    for part in re.split(r"(`[^`]+`)", s):
        if part.startswith("`"):
            out.append(f"<code>{html.escape(part[1:-1], quote=False)}</code>")
            continue
        part = html.escape(part, quote=False)
        part = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", lambda m: f'<a href="{link(m[2])}">{m[1]}</a>', part)
        out.append(re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", part))
    return "".join(out)


def link(url):
    if url.startswith(HOME):
        return "../" + url[len(HOME):]
    return url if re.match(r"https?://|#", url) else f"{REPO}/blob/main/{url}"


def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


def convert(md):
    out, contents, lines, i = [], [], md.split("\n"), 0
    while i < len(lines):
        s = lines[i]
        if s.startswith("```"):
            end = next(n for n in range(i + 1, len(lines)) if lines[n].startswith("```"))
            code = html.escape("\n".join(lines[i + 1:end]), quote=False)
            out.append(f'<pre tabindex="0"><code>{code}</code></pre>')
            i = end + 1
        elif m := re.match(r"(#{2,3}) (.+)", s):
            level, title = len(m[1]), m[2]
            if level == 2:
                contents.append((slug(title), title))
            out.append(f'<h{level} id="{slug(title)}">{inline(title)}</h{level}>')
            i += 1
        elif s.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                rows.append([c.strip() for c in lines[i].strip("|").split("|")])
                i += 1
            head = "".join(f'<th scope="col">{inline(c)}</th>' for c in rows[0])
            body = "".join("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in r) + "</tr>" for r in rows[2:])
            out.append(f'<div class="table" tabindex="0" role="region" aria-label="{html.escape(rows[0][0] or "Comparison")}"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>')
        elif s.startswith("- "):
            items = []
            while i < len(lines) and lines[i].startswith("- "):
                items.append(f"<li>{inline(lines[i][2:])}</li>")
                i += 1
            out.append("<ul>" + "".join(items) + "</ul>")
        elif m := re.match(r"!\[([^\]]*)\]\(docs/images/([^)]+)\)", s):
            out.append(f'<img class="shot" src="../images/{m[2]}" alt="{html.escape(m[1])}" loading="lazy">')
            i += 1
        elif s.strip():
            block = []
            while i < len(lines) and lines[i].strip() and not re.match(r"```|#{2,3} |\||- |!\[", lines[i]):
                block.append(lines[i])
                i += 1
            assert block, f"README.md line {i + 1} uses Markdown this script does not know: {s}"
            out.append(f"<p>{inline(' '.join(block))}</p>")
        else:
            i += 1
    return "\n".join(out), contents


def fill(page, values):
    for k, v in values.items():
        assert "{{" + k + "}}" in page, k
        page = page.replace("{{" + k + "}}", v)
    assert "{{" not in page, "a placeholder was left in the page"
    return page


# ---- Pages ------------------------------------------------------------------------
out = args.out.resolve()
if out.exists():
    assert (out / ".site").exists(), f"{out} was not made by this script, so it is not replaced"
    shutil.rmtree(out)
(out / "app").mkdir(parents=True)
(out / "guide").mkdir()
(out / "images").mkdir()
(out / ".site").write_text("built by scripts/build_site.py\n", newline="\n")
(out / ".nojekyll").write_text("")


def write(path, s):
    (out / path).write_text(s, "utf8", newline="\n")


def shell(title, description, body, up, path):
    return fill(text("site/page.html"), {"title": title, "description": description, "body": body, "up": up, "url": HOME + path,
                                         "version": version, "repo": REPO})


files = "".join(
    f'<tr><td>{f["platform"]}</td><td><a href="{REPO}/releases/download/v{version}/{f["name"]}">{f["name"]}</a><div class="hash mono">SHA-256 {f["sha256"]}</div></td>'
    f'<td class="num">{f["size"] / 1048576:.1f} MB</td><td>{f["note"]}</td></tr>' for f in release["files"])
write("index.html", shell("SniffIHeartRadio", "Shows what a radio stream tells its listeners: where it leads, what is playing, and how fast it answers.",
                          fill(text("site/home.html"), {"files": files, "version": version, "repo": REPO}), "", ""))
readme = text("README.md")
guide, contents = convert(readme[readme.index("## What it does"):])
toc = "".join(f'<li><a href="#{i}">{html.escape(t)}</a></li>' for i, t in contents)
write("guide/index.html", shell("Guide - SniffIHeartRadio", "How to install and use SniffIHeartRadio, and what its answers mean.",
                                f'<div class="guide"><nav aria-label="Contents"><ul>{toc}</ul></nav><article><h1>Guide</h1>{guide}</article></div>', "../", "guide/"))
for f in sorted((ROOT / "docs/images").glob("*.png")):
    shutil.copyfile(f, out / "images" / f.name)
write("site.css", text("site/site.css"))
write("style.css", text("web/style.css"))
write("icon.svg", text("web/icon.svg"))

# ---- The browser edition: the page of the program, plus its own backend --------------
wasm = args.wasm
if not wasm:
    wasm = ROOT / "build/wasm"
    run = {"check": True, "shell": os.name == "nt"}
    subprocess.run(["emcmake", "cmake", "-S", str(ROOT), "-B", str(wasm), "-G", "Ninja", "-DCMAKE_BUILD_TYPE=MinSizeRel"], **run)
    subprocess.run(["cmake", "--build", str(wasm), "-j", os.environ.get("JOBS", "6")], **run)
sdk = os.environ.get("EMSDK")
if sdk:  # the module contains parts of these libraries
    root = pathlib.Path(sdk) / "upstream/emscripten"
    notices = "Third-party software in the browser edition of SniffIHeartRadio\n\n== nlohmann/json ==\n" + text("third_party/licenses/nlohmann-json.txt")
    for title, f in {"Emscripten": "LICENSE", "musl": "system/lib/libc/musl/COPYRIGHT", "libc++": "system/lib/libcxx/LICENSE.TXT",
                     "libc++abi": "system/lib/libcxxabi/LICENSE.TXT", "compiler-rt": "system/lib/compiler-rt/LICENSE.TXT"}.items():
        notices += f"\n== {title} ==\n" + (root / f).read_text("utf8", errors="replace")
    (wasm / "licenses.txt").write_text(notices, "utf8", newline="\n")
for f in ("sniff.js", "sniff.wasm", "licenses.txt"):
    shutil.copyfile(wasm / f, out / "app" / f)
for f in ("app.js", "style.css", "icon.svg", "browser/browser.js", "browser/host.js", "browser/worker.js"):
    write("app/" + pathlib.Path(f).name, text("web/" + f))
page = text("web/index.html")
for a, b in {
    '<meta name="viewport"': f'<meta http-equiv="Content-Security-Policy" content="{POLICY}">\n<meta name="referrer" content="no-referrer">\n<meta name="viewport"',
    "<title>SniffIHeartRadio</title>": f'<title>SniffIHeartRadio in your browser</title>\n<meta name="description" content="Check a radio stream from your browser.">\n<link rel="canonical" href="{HOME}app/">',
    '<script src="app.js"></script>': '<script src="browser.js"></script>\n<script src="app.js"></script>',
    '  <span id="mode"': '  <a href="../">About</a>\n  <span id="mode"',
    "The command line offers the same diagnostics.": "The program offers the same diagnostics.",
}.items():
    assert page.count(a) == 1, a
    page = page.replace(a, b)
write("app/index.html", page)
print(out, sum(f.stat().st_size for f in out.rglob("*") if f.is_file()), "bytes")
