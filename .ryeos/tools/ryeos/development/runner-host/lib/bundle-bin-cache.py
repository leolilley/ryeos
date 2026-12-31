#!/usr/bin/env python3
# ryeos:signed:2026-12-18T16:24:22Z:a1bd8808500ad233227e8169e1e1c03cf48a11352dbd7538e80ca0558c4ceffb:ed25519.g2xunt+qzaNGDt07dC11QJ9VCdCyXK6iBhSmEmf32U7qzjLjW7y+F272lRm2LIOOba1zhnRzN3kF1IRWQM8/CQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI runner helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
"""Reuse bundle payload binaries across CI bundle refreshes, verified.

The bundle refresh spends nearly all of its time in release cargo builds of
the payload binaries; signing the bundles takes seconds. This helper keeps the
built payload binaries, one entry per payload package, and gives a later
refresh the binaries whose recorded inputs are unchanged. Signing always runs
fresh, so no signature is ever reused.

An entry records what its binaries were built from, taken from the build's own
record, never from a hand-kept path list:
  - every repository file in the binary's cargo dep-info (`<binary>.d`), which
    includes files pulled in by include_bytes!/include_str!;
  - every repository path a build script of a workspace package in the
    package's dependency closure names with cargo:rerun-if-changed (a build
    script that names none makes its whole package directory an input);
  - every environment variable a crate reads at build time (`# env-dep:` lines
    in dep-info, cargo:rerun-if-env-changed) except the ones cargo itself sets,
    with its value;
  - shared build inputs: Cargo.lock, every Cargo.toml, .cargo/, vendor/,
    rust-toolchain files, the population scripts, the payload ownership and
    this helper.
A tracked file is identified by its blob id at HEAD (the build ran before
signing rewrote any tracked file), an untracked one by the blob id of its
bytes, a directory by a digest of the ids beneath it, an environment variable
by a digest of its value.

The build context (toolchain, flags, profile, triple, build class, the cargo
invocation group the package is built in, the runner image and its libc) is
hashed into the entry key. A miss on any package rebuilds its whole cargo
invocation group, so features unify exactly as in a full refresh.

Subcommands:
  restore      find, verify and place reusable binaries; write the populate
               selection (--retain-payloads, --crates "...", or --all)
  record       write the entry set this run used, for upload
  check-scope  fail when anything other than ci.yml's bundle refresh job uses
               this cache, or when a release-side workflow selects
               --payloads-only

Entries travel as one run artifact, `bundle-bins-<sha>`. An artifact is used
only when all of these hold for the run that uploaded it: its workflow file is
.github/workflows/ci.yml; its head repository is this repository and its event
is push or workflow_dispatch; its head branch is next and its head commit is on
next (or, in branch mode, its head branch is the dispatching branch); its
bundle refresh job concluded success.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

SCHEMA = "bundle-bin-v2"
ARTIFACT_PREFIX = "bundle-bins-"
REFRESH_JOB = "Bundle refresh for tests"
CI_WORKFLOW = ".github/workflows/ci.yml"
TRIPLE_DEFAULT = "x86_64-unknown-linux-gnu"
MAX_DOWNLOADS = 2
ALLOWED_EVENTS = ("push", "workflow_dispatch")

SHARED_FILES = (
    "Cargo.lock",
    "rust-toolchain",
    "rust-toolchain.toml",
    "scripts/populate-bundles.sh",
    "scripts/release/bundle-payload-ownership.py",
    "bundles/bundle-release/.ryeos/config/bundle-release/payload-ownership.yaml",
    ".ryeos/tools/ryeos/development/runner-host/lib/bundle-bin-cache.py",
)
SHARED_TREES = (".cargo", "vendor", "scripts/pkg")

# Variables cargo sets for the crates and build scripts it compiles. Their
# values follow from the manifests, the target directory and the context.
CARGO_SET_ENV = re.compile(
    r"^(CARGO|CARGO_[A-Z0-9_]+|OUT_DIR|TARGET|HOST|PROFILE|OPT_LEVEL|DEBUG|NUM_JOBS|RUSTC|RUSTDOC|RUSTC_LINKER|RUSTC_WRAPPER|RUSTC_WORKSPACE_WRAPPER)$"
)

# Workflows that build what is released, published, rehearsed or composed.
# None of them may read this cache or select --payloads-only.
RELEASE_SIDE = re.compile(r"^(publish-.*|release.*|.*rehearsal.*|remote-node-build|.*composition.*)\.ya?ml$")


class Refused(Exception):
    """A cache candidate that must not be used, with the reason."""


# ── repository identities ─────────────────────────────────────────────


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def git(root: Path, *args: str, input_bytes: bytes | None = None) -> bytes:
    return subprocess.run(
        ["git", "-C", str(root), *args], check=True, capture_output=True, input=input_bytes
    ).stdout


class Identities:
    """Blob ids of repository paths: HEAD for tracked files, bytes for the rest."""

    def __init__(self, root: Path):
        self.root = root.resolve()
        self.head: dict[str, str] = {}
        for record in git(self.root, "ls-tree", "-r", "-z", "--full-tree", "HEAD").split(b"\0"):
            if not record:
                continue
            meta, path = record.split(b"\t", 1)
            _mode, kind, oid = meta.split()
            if kind == b"blob":
                self.head[path.decode()] = oid.decode()

    def file(self, rel: str) -> str:
        if rel in self.head:
            return self.head[rel]
        path = self.root / rel
        if path.is_symlink() or path.is_file():
            data = os.readlink(path).encode() if path.is_symlink() else path.read_bytes()
            return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
        return "absent"

    def tree(self, rel: str) -> str:
        prefix = rel.rstrip("/") + "/"
        names = {p for p in self.head if p.startswith(prefix)}
        base = self.root / rel
        if base.is_dir():
            for dirpath, dirnames, filenames in os.walk(base):
                dirnames[:] = [d for d in dirnames if d != ".git"]
                for name in filenames:
                    names.add((Path(dirpath) / name).relative_to(self.root).as_posix())
        if not names:
            return "absent"
        lines = "".join(f"{name}\t{self.file(name)}\n" for name in sorted(names))
        return sha256_hex(lines.encode())

    def rel(self, path: str) -> str | None:
        """The repository-relative form of an absolute path, or None outside it."""
        try:
            resolved = Path(path).resolve()
        except OSError:
            return None
        try:
            return resolved.relative_to(self.root).as_posix()
        except ValueError:
            return None


# ── build records ─────────────────────────────────────────────────────


def parse_dep_info(text: str) -> tuple[list[str], dict[str, str | None]]:
    """Paths and env-dep variables of one cargo/rustc dep-info file."""
    paths: list[str] = []
    env: dict[str, str | None] = {}
    joined = text.replace("\\\n", " ")
    for line in joined.splitlines():
        if line.startswith("# env-dep:"):
            item = line[len("# env-dep:"):]
            name, sep, value = item.partition("=")
            env[name] = value if sep else None
            continue
        if not line or line.startswith("#"):
            continue
        _target, sep, deps = line.partition(": ")
        if not sep:
            continue
        tokens = re.split(r"(?<!\\) ", deps.strip())
        paths.extend(token.replace("\\ ", " ") for token in tokens if token)
    return paths, env


@dataclass
class BuildScriptOutput:
    package: str
    changed: list[str] = field(default_factory=list)
    env: list[str] = field(default_factory=list)


def read_build_outputs(profile_dir: Path) -> list[BuildScriptOutput]:
    """cargo:rerun-if-changed / rerun-if-env-changed of every build script run."""
    found = []
    build = profile_dir / "build"
    if not build.is_dir():
        return found
    for output in sorted(build.glob("*/output")):
        package = output.parent.name.rsplit("-", 1)[0]
        record = BuildScriptOutput(package)
        for line in output.read_text(errors="replace").splitlines():
            for prefix in ("cargo:rerun-if-changed=", "cargo::rerun-if-changed="):
                if line.startswith(prefix):
                    record.changed.append(line[len(prefix):])
            for prefix in ("cargo:rerun-if-env-changed=", "cargo::rerun-if-env-changed="):
                if line.startswith(prefix):
                    record.env.append(line[len(prefix):])
        found.append(record)
    return found


def read_env_deps(profile_dir: Path) -> set[str]:
    """Every env-dep variable any crate of this build read, cargo's own aside."""
    names: set[str] = set()
    deps = profile_dir / "deps"
    if deps.is_dir():
        for dep_file in deps.glob("*.d"):
            _, env = parse_dep_info(dep_file.read_text(errors="replace"))
            names.update(env)
    return {name for name in names if not CARGO_SET_ENV.match(name)}


# ── payloads, groups and context ──────────────────────────────────────


@dataclass(frozen=True)
class Payload:
    bundle: str
    binary: str
    package: str
    build_class: str


def load_classifier(root: Path):
    path = root / ".ryeos/tools/ryeos/development/repository-validation/lib/classify-merge-gate.py"
    spec = importlib.util.spec_from_file_location("classify_merge_gate", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def payload_records(root: Path, bundle_set: str) -> list[Payload]:
    out = subprocess.run(
        [sys.executable, "-I", "-B", str(root / "scripts/release/bundle-payload-ownership.py"),
         "--repository-root", str(root), "--bundle-set", bundle_set, "--format", "records"],
        check=True, capture_output=True, text=True,
    ).stdout
    records = []
    for line in out.splitlines():
        if line.strip():
            bundle, binary, package, build_class = line.split("\t")
            records.append(Payload(bundle, binary, package, build_class))
    if not records:
        raise ValueError("the payload ownership names no payload for this set")
    return records


def package_features(root: Path, bundle_set: str, package: str) -> str:
    script = 'source "$1/scripts/pkg/bundle-sets.sh"; ryeos_bundle_set_cargo_features "$2" "$3"'
    return subprocess.run(
        ["bash", "-c", script, "features", str(root), bundle_set, package],
        check=True, capture_output=True, text=True,
    ).stdout.strip()


def build_groups(root: Path, bundle_set: str, profile: str, records: list[Payload]) -> dict[str, tuple[str, ...]]:
    """Each payload package's cargo invocation group, as populate builds them."""
    classes: dict[str, str] = {}
    for record in records:
        classes.setdefault(record.package, record.build_class)
    groups: dict[str, list[str]] = {}
    for package, build_class in sorted(classes.items()):
        if build_class == "static":
            alone = profile == "test" and package == "ryeos-claude-code-adapter"
            key = f"static:{package}" if alone else "static"
        elif package_features(root, bundle_set, package):
            key = f"featured:{package}"
        else:
            key = "release"
        groups.setdefault(key, []).append(package)
    return {package: tuple(sorted(members)) for members in groups.values() for package in members}


def command_text(*args: str) -> str:
    try:
        return subprocess.run(list(args), check=True, capture_output=True, text=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unavailable"


# What a runner image can put into a linked binary. The image's own version is
# not recorded: GitHub rolls new images out over days, so runners on one run
# differ by it while nothing a build reads has changed. Instead the context
# names the C toolchain (the compiler that builds the vendored C sources and
# links, the binutils linker and assembler, clang when present), glibc, the
# versions of the system packages this job installed (the record apt-install.sh
# leaves, so a build script's pkg-config finds nothing unnamed), and the
# environment a build script reads.
APT_RECORD = "apt-install-packages"
BUILD_SCRIPT_ENV = ("CC", "CXX", "AR", "CFLAGS", "CXXFLAGS", "LDFLAGS", "PKG_CONFIG_PATH", "CARGO_BUILD_TARGET")


def first_line(text: str) -> str:
    return text.splitlines()[0] if text else ""


def installed_packages(environ: dict[str, str]) -> list[str]:
    """The packages apt-install.sh installed in this job, from its record."""
    temp = environ.get("RUNNER_TEMP", "")
    if not temp:
        return []
    record = Path(temp) / APT_RECORD
    # Mark the record read: apt-install.sh refuses any later install in this
    # job, which would otherwise leave the recorded key short.
    (Path(temp) / f"{APT_RECORD}.taken").touch()
    try:
        lines = record.read_text().split()
    except FileNotFoundError:
        return []
    return sorted(set(lines))


def package_versions(packages: list[str]) -> list[str]:
    out = []
    for name in packages:
        version = command_text("dpkg-query", "-W", "-f", "${Version}", name)
        out.append(f"{name}={version or 'absent'}")
    return out


def base_context(bundle_set: str, profile: str, triple: str, environ: dict[str, str]) -> dict:
    return {
        "schema": SCHEMA,
        "bundle_set": bundle_set,
        "profile": profile,
        "triple": triple,
        "rustc": command_text("rustc", "-vV"),
        "cargo": command_text("cargo", "-V"),
        "rustflags": environ.get("RUSTFLAGS", ""),
        "encoded_rustflags": environ.get("CARGO_ENCODED_RUSTFLAGS", ""),
        "image_os": environ.get("ImageOS", ""),
        "libc": first_line(command_text("ldd", "--version")),
        "cc": first_line(command_text("cc", "--version")),
        "ld": first_line(command_text("ld", "--version")),
        "clang": first_line(command_text("clang", "--version")),
        "link_packages": package_versions(installed_packages(environ)),
        "build_script_env": {name: environ.get(name, "") for name in BUILD_SCRIPT_ENV},
    }


def package_context(base: dict, package: str, build_class: str, group: tuple[str, ...], payloads: list[Payload]) -> dict:
    context = dict(base)
    context.update({
        "package": package,
        "build_class": build_class,
        "group": list(group),
        "binaries": sorted([p.bundle, p.binary] for p in payloads),
    })
    return context


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def context_digest(context: dict) -> str:
    return sha256_hex(canonical(context))


def entry_key(context: dict, inputs_text: str) -> str:
    return f"{SCHEMA}-{context['package']}-{context_digest(context)}-{sha256_hex(inputs_text.encode())}"


def env_id(environ: dict[str, str], name: str) -> str:
    value = environ.get(name)
    return "unset" if value is None else sha256_hex(value.encode())


# ── entries ───────────────────────────────────────────────────────────


def shared_lines(ids: Identities) -> list[str]:
    lines = [f"file\t{rel}\t{ids.file(rel)}" for rel in SHARED_FILES]
    manifests = sorted(p for p in ids.head if p == "Cargo.toml" or p.endswith("/Cargo.toml"))
    lines += [f"file\t{rel}\t{ids.file(rel)}" for rel in manifests]
    lines += [f"tree\t{rel}\t{ids.tree(rel)}" for rel in SHARED_TREES]
    return lines


def recorded_inputs(
    ids: Identities,
    environ: dict[str, str],
    dep_info_paths: list[str],
    build_outputs: list[BuildScriptOutput],
    env_names: set[str],
    closure: set[str],
    members: dict[str, str],
) -> str:
    """The sorted inputs.tsv text of one package."""
    lines = set(shared_lines(ids))
    for path in dep_info_paths:
        rel = ids.rel(path)
        if rel is not None:
            lines.add(f"file\t{rel}\t{ids.file(rel)}")
    envs = set(env_names)
    scripted = {output.package for output in build_outputs}
    # A build script that ran but named no file to watch reruns on any change
    # in its package; one whose output is not in this target is not known to
    # watch anything narrower. Either way the whole package directory counts.
    for package in sorted(closure):
        if package in members and package not in scripted and (ids.root / members[package] / "build.rs").is_file():
            lines.add(f"tree\t{members[package]}\t{ids.tree(members[package])}")
    for output in build_outputs:
        envs.update(name for name in output.env if not CARGO_SET_ENV.match(name))
        if output.package not in closure or output.package not in members:
            continue
        if not output.changed:
            lines.add(f"tree\t{members[output.package]}\t{ids.tree(members[output.package])}")
        for path in output.changed:
            absolute = path if os.path.isabs(path) else str(ids.root / members[output.package] / path)
            rel = ids.rel(absolute)
            if rel is None:
                continue
            kind = "tree" if (ids.root / rel).is_dir() else "file"
            lines.add(f"{kind}\t{rel}\t{ids.tree(rel) if kind == 'tree' else ids.file(rel)}")
    for name in envs:
        lines.add(f"env\t{name}\t{env_id(environ, name)}")
    return "".join(line + "\n" for line in sorted(lines))


def current_id(ids: Identities, environ: dict[str, str], kind: str, name: str) -> str:
    if kind == "file":
        return ids.file(name)
    if kind == "tree":
        return ids.tree(name)
    if kind == "env":
        return env_id(environ, name)
    raise Refused(f"unknown input kind {kind!r}")


def verify_entry(entry: Path, ids: Identities, environ: dict[str, str], expected_context: dict) -> str:
    """Return the entry's key when it may be used; raise Refused otherwise."""
    try:
        key = (entry / "key").read_text().strip()
        context = json.loads((entry / "context.json").read_text())
        inputs_text = (entry / "inputs.tsv").read_text()
        binaries = (entry / "binaries.tsv").read_text()
    except (OSError, ValueError) as error:
        raise Refused(f"unreadable entry: {error}") from error
    if context != expected_context:
        differing = sorted(k for k in set(context) | set(expected_context) if context.get(k) != expected_context.get(k))
        raise Refused(f"build context differs: {', '.join(differing)}")
    if key != entry_key(context, inputs_text):
        raise Refused("the key is not the hash of the entry's context and input list")
    for line in inputs_text.splitlines():
        try:
            kind, name, recorded = line.split("\t")
        except ValueError as error:
            raise Refused(f"malformed input line {line!r}") from error
        now = current_id(ids, environ, kind, name)
        if now != recorded:
            raise Refused(f"input {kind} {name} changed: recorded {recorded}, now {now}")
    expected = {(b, n) for b, n in expected_context["binaries"]}
    seen = set()
    for line in binaries.splitlines():
        try:
            bundle, binary, digest = line.split("\t")
        except ValueError as error:
            raise Refused(f"malformed binary line {line!r}") from error
        path = entry / "bin" / bundle / binary
        if not path.is_file():
            raise Refused(f"binary {bundle}/{binary} is missing")
        actual = sha256_hex(path.read_bytes())
        if actual != digest:
            raise Refused(f"binary {bundle}/{binary} bytes differ from the recorded sha256")
        seen.add((bundle, binary))
    if seen != expected:
        raise Refused("the entry's binaries are not exactly the package's payloads")
    return key


def write_entry(dest: Path, context: dict, inputs_text: str, binaries: list[tuple[Payload, Path]]) -> str:
    dest.mkdir(parents=True, exist_ok=False)
    (dest / "context.json").write_bytes(canonical(context))
    (dest / "inputs.tsv").write_text(inputs_text)
    lines = []
    for payload, source in binaries:
        target = dest / "bin" / payload.bundle / payload.binary
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        os.chmod(target, 0o755)
        lines.append(f"{payload.bundle}\t{payload.binary}\t{sha256_hex(target.read_bytes())}\n")
    (dest / "binaries.tsv").write_text("".join(sorted(lines)))
    key = entry_key(context, inputs_text)
    (dest / "key").write_text(key + "\n")
    return key


# ── artifact lookup ───────────────────────────────────────────────────


def run_refusal(run: dict, artifact: dict, repo: str, mode: str, branch: str, on_next) -> str | None:
    """Why a run's bundle-bins artifact must not be used, or None.

    `on_next(sha)` answers whether a commit is on next.
    """
    if run.get("path") != CI_WORKFLOW:
        return f"workflow {run.get('path')!r} is not {CI_WORKFLOW}"
    if (run.get("head_repository") or {}).get("full_name") != repo:
        return "the run's head repository is not this repository"
    if run.get("event") not in ALLOWED_EVENTS:
        return f"event {run.get('event')!r} is not push or workflow_dispatch"
    if artifact.get("name") != f"{ARTIFACT_PREFIX}{run.get('head_sha')}":
        return "the artifact is not named for the run's head commit"
    if mode == "next":
        if run.get("head_branch") != "next":
            return f"head branch {run.get('head_branch')!r} is not next"
        if not on_next(run.get("head_sha", "")):
            return "the head commit is not on next"
    else:
        if branch in ("", "next") or run.get("head_branch") != branch:
            return f"head branch {run.get('head_branch')!r} is not the dispatching branch {branch!r}"
    return None


def job_refusal(jobs: list[dict]) -> str | None:
    refresh = [job for job in jobs if job.get("name") == REFRESH_JOB]
    if len(refresh) != 1:
        return f"the run has {len(refresh)} {REFRESH_JOB!r} jobs"
    if refresh[0].get("conclusion") != "success":
        return f"its {REFRESH_JOB!r} job concluded {refresh[0].get('conclusion')!r}"
    return None


def gh_json(*args: str):
    for attempt in range(4):
        result = subprocess.run(["gh", "api", *args], capture_output=True, text=True)
        if result.returncode == 0:
            return json.loads(result.stdout)
        print(f"::warning::gh api {args[0]} failed (attempt {attempt + 1} of 4): {result.stderr[:300]}", file=sys.stderr)
        if attempt < 3:
            import time
            time.sleep(20 * (2 ** attempt))
    raise RuntimeError(f"gh api {args[0]} kept failing")


def find_artifacts(repo: str, mode: str, branch: str, workdir: Path) -> list[tuple[Path, str]]:
    """Download up to MAX_DOWNLOADS usable entry sets, newest first."""
    artifacts = []
    for page in (1, 2, 3):
        data = gh_json(f"repos/{repo}/actions/artifacts?per_page=100&page={page}")
        for artifact in data.get("artifacts", []):
            if artifact.get("name", "").startswith(ARTIFACT_PREFIX) and not artifact.get("expired"):
                artifacts.append(artifact)
        if len(data.get("artifacts", [])) < 100:
            break
    artifacts.sort(key=lambda a: a.get("created_at", ""), reverse=True)

    def on_next(sha: str) -> bool:
        status = gh_json(f"repos/{repo}/compare/next...{sha}", "--jq", "{status: .status}").get("status")
        return status in ("behind", "identical")

    found = []
    for artifact in artifacts[:40]:
        run_id = (artifact.get("workflow_run") or {}).get("id")
        if not run_id:
            continue
        run = gh_json(f"repos/{repo}/actions/runs/{run_id}")
        why = run_refusal(run, artifact, repo, mode, branch, on_next)
        if why is None:
            jobs = gh_json(f"repos/{repo}/actions/runs/{run_id}/jobs?per_page=100").get("jobs", [])
            why = job_refusal(jobs)
        if why is not None:
            print(f"artifact {artifact['name']} (run {run_id}): not used: {why}")
            continue
        dest = workdir / f"dl-{len(found)}"
        result = subprocess.run(
            ["gh", "run", "download", str(run_id), "--repo", repo, "-n", artifact["name"], "-D", str(dest)],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            print(f"::warning::artifact {artifact['name']} (run {run_id}) could not be downloaded: {result.stderr[:300]}")
            continue
        found.append((dest, f"run {run_id} ({run.get('head_sha', '')[:9]})"))
        if len(found) >= MAX_DOWNLOADS:
            break
    return found


# ── subcommands ───────────────────────────────────────────────────────


@dataclass
class Plan:
    root: Path
    bundle_set: str
    profile: str
    triple: str
    records: list[Payload]
    groups: dict[str, tuple[str, ...]]
    contexts: dict[str, dict]


def make_plan(root: Path, bundle_set: str, profile: str, triple: str, environ: dict[str, str]) -> Plan:
    records = payload_records(root, bundle_set)
    groups = build_groups(root, bundle_set, profile, records)
    base = base_context(bundle_set, profile, triple, environ)
    contexts = {}
    for package, group in groups.items():
        payloads = [r for r in records if r.package == package]
        contexts[package] = package_context(base, package, payloads[0].build_class, group, payloads)
    return Plan(root, bundle_set, profile, triple, records, groups, contexts)


def summary(lines: list[str]) -> None:
    text = "\n".join(lines) + "\n"
    print(text)
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a") as handle:
            handle.write(text)


def cmd_restore(args) -> int:
    root = Path(args.root).resolve()
    plan_dir = Path(args.plan)
    plan_dir.mkdir(parents=True, exist_ok=True)
    environ = dict(os.environ)
    plan = make_plan(root, args.bundle_set, args.profile, args.triple, environ)
    packages = sorted(plan.groups)
    (plan_dir / "packages").write_text("".join(p + "\n" for p in packages))
    report = ["### Bundle payload binaries"]

    def write_selection(selection: str, rebuilt: list[str]) -> None:
        (plan_dir / "selection").write_text(selection + "\n")
        (plan_dir / "rebuilt").write_text("".join(p + "\n" for p in rebuilt))

    if args.source == "none":
        write_selection("--all", packages)
        summary(report + ["Cache not consulted: every payload package is built."])
        return 0
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    branch = os.environ.get("GITHUB_REF_NAME", "")
    ids = Identities(root)
    with tempfile.TemporaryDirectory() as tmp:
        try:
            sets = find_artifacts(repo, args.source, branch, Path(tmp))
        except Exception as error:  # a lookup fault is a full rebuild, never a hit
            write_selection("--all", packages)
            summary(report + [f"Cache lookup failed ({error}); every payload package is built."])
            return 0
        hits: dict[str, tuple[Path, str, str]] = {}
        reasons: dict[str, str] = {}
        for package in packages:
            for directory, origin in sets:
                entry = directory / "entries" / package
                if not entry.is_dir():
                    reasons.setdefault(package, f"no entry in {origin}")
                    continue
                try:
                    key = verify_entry(entry, ids, environ, plan.contexts[package])
                except Refused as refusal:
                    reasons[package] = f"refused entry from {origin}: {refusal}"
                    print(f"REFUSED {package}: {refusal} ({origin})")
                    continue
                hits[package] = (entry, key, origin)
                break
            if not sets:
                reasons[package] = "no usable artifact"
        missed_groups = {plan.groups[p] for p in packages if p not in hits}
        rebuilt = sorted({p for group in missed_groups for p in group})
        for package in packages:
            if package in rebuilt:
                why = reasons.get(package) or "its build group has a miss"
                report.append(f"- `{package}`: rebuilt ({why})")
                continue
            entry, key, origin = hits[package]
            for payload in (r for r in plan.records if r.package == package):
                target = root / "bundles" / payload.bundle / ".ryeos" / "bin" / plan.triple / payload.binary
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(entry / "bin" / payload.bundle / payload.binary, target)
                os.chmod(target, 0o755)
            shutil.copytree(entry, plan_dir / "hits" / package)
            report.append(f"- `{package}`: hit `{key}` from {origin}")
    if not rebuilt:
        selection = "--retain-payloads"
    elif set(rebuilt) >= set(packages):
        selection = "--all"
    else:
        selection = "--crates " + " ".join(rebuilt)
    write_selection(selection, rebuilt)
    report.append(f"populate selection: `{selection}`")
    summary(report)
    return 0


def cmd_record(args) -> int:
    root = Path(args.root).resolve()
    plan_dir = Path(args.plan)
    out = Path(args.out) / "entries"
    out.mkdir(parents=True, exist_ok=True)
    environ = dict(os.environ)
    plan = make_plan(root, args.bundle_set, args.profile, args.triple, environ)
    rebuilt = set((plan_dir / "rebuilt").read_text().split())
    target = Path(args.target)
    classifier = load_classifier(root)
    members = classifier.workspace_packages(root)
    edges = classifier.workspace_edges(root)
    ids = Identities(root)
    profile_dirs = {"release": target / "release", "static": target / plan.triple / "release"}
    outputs = {cls: read_build_outputs(d) for cls, d in profile_dirs.items()}
    env_names = {cls: read_env_deps(d) for cls, d in profile_dirs.items()}
    report = ["### Bundle payload entries recorded"]
    for package in sorted(plan.groups):
        dest = out / package
        if package not in rebuilt:
            hit = plan_dir / "hits" / package
            if hit.is_dir():
                shutil.copytree(hit, dest)
                report.append(f"- `{package}`: carried")
            continue
        payloads = [r for r in plan.records if r.package == package]
        build_class = payloads[0].build_class
        profile_dir = profile_dirs[build_class]
        dep_paths: list[str] = []
        binaries = []
        skip = None
        for payload in payloads:
            built = profile_dir / payload.binary
            dep_file = profile_dir / f"{payload.binary}.d"
            published = root / "bundles" / payload.bundle / ".ryeos" / "bin" / plan.triple / payload.binary
            if not built.is_file() or not dep_file.is_file():
                skip = f"{payload.binary}: no build output or dep-info in the target"
                break
            if sha256_hex(built.read_bytes()) != sha256_hex(published.read_bytes()):
                skip = f"{payload.binary}: the published bytes differ from the built bytes"
                break
            paths, _ = parse_dep_info(dep_file.read_text(errors="replace"))
            dep_paths.extend(paths)
            binaries.append((payload, built))
        if skip:
            report.append(f"- `{package}`: not recorded ({skip})")
            continue
        inputs_text = recorded_inputs(
            ids, environ, dep_paths, outputs[build_class], env_names[build_class],
            classifier.package_closure(edges, package), members,
        )
        key = write_entry(dest, plan.contexts[package], inputs_text, binaries)
        report.append(f"- `{package}`: recorded `{key}` ({len(inputs_text.splitlines())} inputs)")
    summary(report)
    return 0


def job_spans(text: str) -> dict[str, tuple[int, int]]:
    """Line spans of the top-level jobs of a workflow file."""
    lines = text.splitlines()
    spans: dict[str, tuple[int, int]] = {}
    in_jobs = False
    current = None
    start = 0
    end = len(lines)
    for index, line in enumerate(lines):
        if not in_jobs:
            in_jobs = re.match(r"^jobs:\s*$", line) is not None
            continue
        if re.match(r"^\S", line):
            end = index
            break
        match = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if match:
            if current:
                spans[current] = (start, index)
            current, start = match.group(1), index
    if current:
        spans[current] = (start, end)
    return spans


SCOPE_FILE = Path(__file__).resolve().parent / "bundle-bin-cache-scope.yaml"
BIN_CACHE_ON = re.compile(r"^\s*bin-cache:\s*[\"']?true[\"']?\s*$")


def load_scope(path: Path = SCOPE_FILE) -> dict:
    import yaml
    return yaml.safe_load(path.read_text()) or {}


def scope_faults(workflows: Path, actions: Path | None, scope: dict | None = None) -> list[str]:
    """Places the scope data does not allow to use this cache, and release-side --payloads-only."""
    scope = scope if scope is not None else load_scope()
    direct = scope["direct"]
    action_rel = scope["action"]["path"]
    source = scope["action"]["source"]
    callers = {name: set(jobs or []) for name, jobs in (scope.get("callers") or {}).items()}
    faults = []
    # The artifact name, or the helper run for anything but its scope check
    # (its own tests and check-scope read no cache).
    uses = re.compile(re.escape(ARTIFACT_PREFIX) + r"|(?<!test-)bundle-bin-cache\.py(?!.*\bcheck-scope\b)")
    files = sorted(workflows.glob("*.y*ml"))
    if actions is not None and actions.is_dir():
        files += sorted(p for p in actions.rglob("*") if p.is_file())
    for path in files:
        text = path.read_text(errors="replace")
        lines = text.splitlines()
        is_workflow = path.parent == workflows
        spans = job_spans(text) if is_workflow else {}
        allowed: tuple[int, int] | None = None
        if is_workflow and path.name == direct["workflow"]:
            allowed = spans.get(direct["job"])
        is_action = actions is not None and not is_workflow and path.relative_to(actions).as_posix() == action_rel

        def job_at(number: int) -> str | None:
            return next((name for name, (a, b) in spans.items() if a <= number < b), None)

        for number, line in enumerate(lines):
            where = f"{path}:{number + 1}"
            if uses.search(line):
                if is_action:
                    if ARTIFACT_PREFIX in line or re.search(r"\brecord\b", line):
                        faults.append(f"{where}: the cache's action records or uploads entries")
                    elif "bundle-bin-cache.py" in line and "restore" in line and f"--source {source}" not in line:
                        continue_line = number + 1 < len(lines) and f"--source {source}" in lines[number + 1]
                        if not continue_line:
                            faults.append(f"{where}: the cache's action restores from a source other than {source}")
                    continue
                if allowed is None or not (allowed[0] <= number < allowed[1]):
                    kind = "an unlisted composite action" if not is_workflow else "outside ci.yml's bundles job"
                    faults.append(f"{where}: uses the bundle binary cache {kind}")
            if is_action and "--source" in line and f"--source {source}" not in line:
                faults.append(f"{where}: the cache's action restores from a source other than {source}")
            if is_workflow and BIN_CACHE_ON.match(line):
                job = job_at(number)
                if RELEASE_SIDE.match(path.name):
                    faults.append(f"{where}: a release-side workflow turns on the bundle binary cache")
                elif job not in callers.get(path.name, set()):
                    faults.append(f"{where}: job {job} is not a listed caller of the bundle binary cache")
            if is_workflow and RELEASE_SIDE.match(path.name) and "--payloads-only" in line:
                faults.append(f"{where}: a release-side workflow selects --payloads-only")
            if is_workflow and RELEASE_SIDE.match(path.name) and "GATE_BUNDLE_SELECTION" in line:
                faults.append(f"{where}: a release-side workflow sets the gate's bundle selection")
    return faults


def cmd_check_scope(args) -> int:
    root = Path(args.root)
    faults = scope_faults(root / ".github/workflows", root / ".github/actions")
    for fault in faults:
        print(f"FAIL: {fault}")
    if faults:
        return 1
    print("bundle binary cache scope: ci.yml's bundles job, the restore action (next only) and its listed callers; no release-side workflow selects --payloads-only")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", default=".")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("restore", "record"):
        p = sub.add_parser(name)
        p.add_argument("--bundle-set", required=True)
        p.add_argument("--profile", required=True)
        p.add_argument("--triple", default=TRIPLE_DEFAULT)
        p.add_argument("--plan", required=True)
        if name == "restore":
            p.add_argument("--source", choices=("next", "branch", "none"), default="next")
        else:
            p.add_argument("--target", required=True)
            p.add_argument("--out", required=True)
    sub.add_parser("check-scope")
    args = parser.parse_args(argv)
    if args.command == "restore":
        return cmd_restore(args)
    if args.command == "record":
        return cmd_record(args)
    return cmd_check_scope(args)


if __name__ == "__main__":
    sys.exit(main())
