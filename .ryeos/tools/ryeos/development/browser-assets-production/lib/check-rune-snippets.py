#!/usr/bin/env python3
# ryeos:signed:2026-12-22T09:48:21Z:621127368753e86345422fea6b9b999ced630ac41afa2dc4d5672b6aae142f9e:ed25519.Q6lMPfzS51vLgCkhSg/BEOziAu+tA3lh9GdWq75IoAfLe869NHFxPANibva8sWMxBlCXCScEfGQ12EEppYQ3Ag==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority. Run it from a checkout of this repository.
# Fail when the pinned Rune renderer declares a JavaScript snippet that rune-snippets.toml
# lists in neither `snippets` nor `unlinked`, or the lists name one Rune no longer declares.
# Rune is several packages; the set comes from every Rune package in the pinned checkout (the
# packages beside `rune` in the lock) and their `#[wasm_bindgen(module = "...")]`
# declarations, in the source cargo resolved for the lock, so it needs no wasm build; inline
# snippets (`inline_js`) are emitted as `inline<N>.js` and are listed like any other module; their
# body is read and may not fetch, load code or open a socket. Whether a declared module is linked
# is the build's check (wasm-bindgen emits only linked ones); `unlinked` records the declared
# ones the renderer does not link.
#
# Fail likewise when the files Rune fetches at runtime differ from the `fetched` list. A page
# serves only its closed asset set, so a file Rune fetches and the package lacks is a 404 in
# every browser. Rune's snippets call the browser's `fetch` in `fetchImage` (image URLs an app
# names) and `fetchBytes` (`fetch_bytes` in Rust). This check knows each `fetch_bytes` call
# site: the full Inter faces (the names in `FILES` of rune-text-fonts' `fonts::full_faces`, fetched
# when rune-text-fonts builds with `embedded-sans`), and fonts and spelling dictionaries that only
# an app that asks for them fetches (RyeOS asks for none). A `fetch` call or a `fetch_bytes`
# call site this check does not know fails it, so a pin bump that adds a runtime fetch is
# looked at before it ships. What an app itself asks Rune to fetch is outside this check; the
# browser smoke, which fails on any 404, covers that.
#
# --fetched-paths prints the absolute path of each `fetched` file in the pinned Rune source
# after the same checks, for build-rune-web.sh to package.
#
# Needs the dependencies fetched (cargo metadata --locked). The renderer is its own Cargo
# workspace (crates/clients/rune), so this reads that workspace's lock. Environment: CARGO
# (default cargo).
import hashlib, json, os, pathlib, re, subprocess, sys, tomllib

if sys.argv[1:] not in ([], ["--fetched-paths"]):
    raise SystemExit("usage: check-rune-snippets.py [--fetched-paths]")

here = pathlib.Path(__file__).resolve().parent
root = here.parents[5]
declared_list = tomllib.loads((here / "rune-snippets.toml").read_text())
listed = {(e["crate"], e["path"]) for e in declared_list["snippets"]}
unlinked = {(e["crate"], e["path"]) for e in declared_list["unlinked"]}
fetched = [(e["crate"], e["path"]) for e in declared_list["fetched"]]
if listed & unlinked:
    raise SystemExit(f"rune-snippets.toml lists as both linked and unlinked: {sorted(listed & unlinked)}")
flat = [f"{c.replace('-', '_')}_{pathlib.PurePosixPath(p).stem}.js" for c, p in sorted(listed)]
if len(set(flat)) != len(flat):
    raise SystemExit(f"two listed snippets flatten to one file name: {flat}")

meta = json.loads(subprocess.run(
    [os.environ.get("CARGO", "cargo"), "metadata", "--locked", "--format-version", "1",
     "--filter-platform", "wasm32-unknown-unknown", "--manifest-path", "crates/clients/rune/Cargo.toml"],
    cwd=root, check=True, capture_output=True, text=True).stdout)
by_name = {p["name"]: p for p in meta["packages"]}
if "rune" not in by_name:
    raise SystemExit("no rune package in the lock")
# Every Rune package is a sibling of `rune` in the pinned checkout's crates directory.
crates_dir = pathlib.Path(by_name["rune"]["manifest_path"]).parent.parent
crates = {
    p["name"]: pathlib.Path(p["manifest_path"]).parent
    for p in meta["packages"]
    if pathlib.Path(p["manifest_path"]).parent.parent == crates_dir
}
def features_of(name):
    return next(n["features"] for n in meta["resolve"]["nodes"] if n["id"] == by_name[name]["id"])

# Every `fetch_bytes` call site in Rune's source, by crate and file, against the known ones.
KNOWN_FETCH_SITES = {
    # The full Inter faces and an app's `font_url_later` fonts; RyeOS names none of the latter.
    ("rune", "src/platform/web/full_faces.rs"): 2,
    # An app's `font_url` fonts, on the main thread and in an island; RyeOS names none.
    ("rune", "src/platform/web/handler.rs"): 1,
    ("rune", "src/platform/web/islands/start.rs"): 1,
    # Image URLs an app names; RyeOS names none.
    ("rune-image", "src/from_url.rs"): 1,
}
sites = {}
for name, crate in sorted(crates.items()):
    for source in sorted((crate / "src").rglob("*.rs")):
        calls = len(re.findall(r"(?<!fn )\bfetch_bytes\(", source.read_text()))
        if calls:
            sites[(name, source.relative_to(crate).as_posix())] = calls
if sites != KNOWN_FETCH_SITES:
    raise SystemExit(
        "Rune's runtime fetch sites changed; read each, update rune-snippets.toml `fetched` "
        f"and this check: found={sorted(sites.items())} known={sorted(KNOWN_FETCH_SITES.items())}"
    )
# The ways a snippet can load or start code, or reach the network beside `fetch`: a worker, a
# service worker, a script element, a dynamic import, eval, a socket, an event source, an XHR,
# a beacon, wasm compiled from bytes.
LOADERS = {
    "new Worker": r"new\s+(?:Shared)?Worker\s*\(",
    "serviceWorker.register": r"serviceWorker\s*\.\s*register",
    "importScripts": r"importScripts",
    "dynamic import": r"(?<![\w.])import\s*\(",
    "eval": r"(?<![\w.])eval\s*\(",
    "new Function": r"new\s+Function\s*\(",
    "script element": r"createElement\(\s*['\"]script|<script",
    "WebSocket": r"WebSocket",
    "EventSource": r"EventSource",
    "XMLHttpRequest": r"XMLHttpRequest",
    "sendBeacon": r"sendBeacon",
    "WebAssembly.instantiate": r"WebAssembly\s*\.\s*(?:instantiate|compile)",
}
def loaders_in(text):
    found = {name: len(re.findall(rx, text)) for name, rx in LOADERS.items()}
    return {name: count for name, count in found.items() if count}

# An `inline_js = "..."` snippet is emitted by wasm-bindgen as `inline<N>.js` in its crate, N in
# source order, and is listed like any other module. Only one is allowed per crate, because
# which one is `inline0.js` is not confirmed by this check when there are two; its body is
# pinned by SHA-256 in rune-snippets.toml (`body_sha256`, over the literal as written in the
# Rust source), so any change to it is read again; and its body may not fetch or load code.
inline_bodies = {}
for name, crate in sorted(crates.items()):
    bodies = []
    for source in sorted((crate / "src").rglob("*.rs")):
        bodies += re.findall(r'inline_js\s*=\s*"((?:[^"\\]|\\.)*)"', source.read_text())
    if len(bodies) > 1:
        raise SystemExit(f"{name} declares {len(bodies)} inline snippets; the check allows one per crate until the build confirms each name")
    for number, body in enumerate(bodies):
        if re.search(r"(?<![\w.])fetch\s*\(", body) or loaders_in(body):
            raise SystemExit(f"{name}: inline snippet {number} fetches or loads code: {body[:80]}")
        inline_bodies[(name, f"inline{number}.js")] = body
pinned = {(e["crate"], e["path"]): e.get("body_sha256") for e in declared_list["snippets"] if e["path"].startswith("inline")}
for key, body in inline_bodies.items():
    digest = hashlib.sha256(body.encode()).hexdigest()
    if pinned.get(key) != digest:
        raise SystemExit(f"inline snippet {key} body is not pinned in rune-snippets.toml: its body_sha256 is {digest}, the list has {pinned.get(key)}")
def snippet_text(name, path):
    if (name, path) in inline_bodies:
        return inline_bodies[(name, path)]
    return (crates[name] / path).read_text()

# Every call of the browser's `fetch` in Rune's snippets, linked or not.
KNOWN_SNIPPET_FETCHES = {
    ("rune", "src/platform/web/platform.js"): 1,
    # Image URLs an app names; not linked, and RyeOS names none.
    ("rune-image", "src/from_url.js"): 1,
}
snippet_fetches = {}
for name, path in sorted(listed | unlinked):
    calls = len(re.findall(r"(?<![\w.])fetch\(", snippet_text(name, path)))
    if calls:
        snippet_fetches[(name, path)] = calls
if snippet_fetches != KNOWN_SNIPPET_FETCHES:
    raise SystemExit(
        "Rune's snippets fetch in places this check does not know; read each and update this "
        f"check: found={sorted(snippet_fetches.items())} known={sorted(KNOWN_SNIPPET_FETCHES.items())}"
    )
# Every worker, script, socket or wasm-from-bytes call in the snippets, linked or not, against the
# known ones.
KNOWN_SNIPPET_LOADERS = {
    # A PNG-encoder worker started from a blob URL when the app asks for PNG bytes. The page's
    # content security policy (`default-src 'self'; script-src 'self' 'wasm-unsafe-eval'`, no
    # `worker-src`, in `static_mode.rs`) refuses a blob worker, and Rune then falls back to
    # encoding on the main thread. RyeOS asks for no PNG bytes.
    ("rune", "src/platform/web/platform.js"): {"new Worker": 1},
    # Not linked: the wasm worker for threads, which the renderer does not start.
    ("rune", "src/platform/web/wasm_worker.js"): {"WebAssembly.instantiate": 2},
}
snippet_loaders = {}
for name, path in sorted(listed | unlinked):
    found = loaders_in(snippet_text(name, path))
    if found:
        snippet_loaders[(name, path)] = found
if snippet_loaders != KNOWN_SNIPPET_LOADERS:
    raise SystemExit(
        "Rune's snippets load or start code in places this check does not know; read each and "
        f"update this check: found={sorted(snippet_loaders.items())} known={sorted(KNOWN_SNIPPET_LOADERS.items())}"
    )
faces = re.search(
    r"pub const FILES: &\[&str\] = &\[([^\]]*)\];",
    (crates["rune-text-fonts"] / "src/fonts/full_faces/inter_demand.rs").read_text())
if not faces:
    raise SystemExit("Rune's rune-text-fonts fonts::full_faces::FILES was not found; its runtime font fetch changed")
needed = sorted(re.findall(r'"([^"]+)"', faces.group(1))) if "embedded-sans" in features_of("rune-text-fonts") else []
names = sorted(pathlib.PurePosixPath(path).name for _, path in fetched)
if names != needed or len(set(names)) != len(names):
    raise SystemExit(
        "the files Rune fetches at runtime differ from rune-snippets.toml `fetched`: "
        f"fetches={needed} listed={names}"
    )
missing = [(c, p) for c, p in fetched if c not in crates or not (crates[c] / p).is_file()]
if missing:
    raise SystemExit(f"rune-snippets.toml `fetched` names files the pinned Rune lacks: {missing}")
if sys.argv[1:] == ["--fetched-paths"]:
    print("\n".join(str(crates[c] / p) for c, p in fetched))
    raise SystemExit(0)

declared = set()
for name, crate in sorted(crates.items()):
    for source in sorted((crate / "src").rglob("*.rs")):
        text = source.read_text()
        for module in re.findall(r"""wasm_bindgen\(\s*module\s*=\s*"([^"]+)"\s*\)""", text):
            declared.add((name, module.lstrip("/")))

declared |= set(inline_bodies)
if declared != listed | unlinked:
    raise SystemExit(
        "Rune's JS snippets differ from rune-snippets.toml: "
        f"undeclared={sorted(declared - listed - unlinked)} stale={sorted((listed | unlinked) - declared)}"
    )
print(f"rune snippets match: {len(listed)} linked, {len(unlinked)} unlinked; runtime fetches match: {len(fetched)}")
