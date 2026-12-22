#!/usr/bin/env python3
# ryeos:signed:2026-12-22T13:34:15Z:4e5c95da7c8855eb4ea6c2dd7bc2cf34b03dbf5bc95863a7518bd433e98cfc12:ed25519.qnQMd+oIOz+vsLkpgsaOmQBECDTks4yTYh7SXEoHPGGbigadjq+NMa76qmg+eVpnAQim38qYG2dMv7l/RpoBCA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority. Run it from a checkout of this repository.
"""Check the packaged Rune bridge's link targets against hostile input.

Loads the real `rune_bridge.js` (default: the committed browser package) in
Node under a small DOM stand-in and drives its exported `syncA11y` with link
items and text-run links. A hostile target (also one with outer white space
before it) must leave no `href` and no `target` on a mirror link (found by its key, and an
anchor) and no anchor on a text run (its text stays plain text), and a press
on the mirror link sends nothing to Rust: there is nothing to follow and
nothing to run. A run that carries an action but no target is an inert `#`
link whose press reaches Rust (`a11y_link`) with the browser's navigation
prevented. A web or mail target is set as given (and opens in a new tab on the
mirror when it is not a page). A target Rust trims (outer white space) is set
trimmed. A same-origin path is set as given and its press goes to Rust
(`a11y_press` for a mirror link, `a11y_link` for a text run) with the
navigation prevented.

Usage: check-bridge-links.py [path/to/rune_bridge.js]
Exit 0 when every case holds, 1 with one line per failed case otherwise.
"""
import os
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[6]
DEFAULT_BRIDGE = ROOT / "crates/clients/rune/pkg/rune_bridge.js"

HARNESS = r"""
import { pathToFileURL } from 'node:url';

class Text { constructor(t) { this.nodeType = 3; this.textContent = t; this.parent = null; } }

class El {
    constructor(tag) {
        this.tagName = tag.toUpperCase();
        this.nodes = [];
        this.parent = null;
        this.attrs = new Map();
        this.style = { cssText: '' };
        this.listeners = new Map();
        this.textContent = '';
    }
    setAttribute(n, v) { this.attrs.set(n, String(v)); }
    getAttribute(n) { return this.attrs.has(n) ? this.attrs.get(n) : null; }
    removeAttribute(n) { this.attrs.delete(n); }
    get href() { return this.getAttribute('href') ?? ''; }
    set href(v) { this.setAttribute('href', v); }
    get target() { return this.getAttribute('target') ?? ''; }
    set target(v) { this.setAttribute('target', v); }
    get rel() { return this.getAttribute('rel') ?? ''; }
    set rel(v) { this.setAttribute('rel', v); }
    get id() { return this.getAttribute('id') ?? ''; }
    set id(v) { this.setAttribute('id', v); }
    addEventListener(type, f) {
        if (!this.listeners.has(type)) this.listeners.set(type, []);
        this.listeners.get(type).push(f);
    }
    get children() { return this.nodes.filter(n => n instanceof El); }
    get firstElementChild() { return this.children[0] ?? null; }
    get nextElementSibling() {
        if (!this.parent) return null;
        const kids = this.parent.children;
        return kids[kids.indexOf(this) + 1] ?? null;
    }
    insertBefore(node, ref) {
        node.remove?.();
        node.parent = this;
        const at = ref ? this.nodes.indexOf(ref) : -1;
        if (at < 0) this.nodes.push(node); else this.nodes.splice(at, 0, node);
        return node;
    }
    append(...nodes) { for (const n of nodes) this.insertBefore(n, null); }
    remove() {
        if (!this.parent) return;
        this.parent.nodes.splice(this.parent.nodes.indexOf(this), 1);
        this.parent = null;
    }
    replaceChildren() { for (const n of [...this.nodes]) { n.parent = null; } this.nodes = []; }
    click() {
        const ev = { defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
        for (const f of this.listeners.get('click') ?? []) f(ev);
        return ev;
    }
}

Object.defineProperty(globalThis, 'navigator', { value: { platform: 'Linux' }, configurable: true, writable: true });
globalThis.matchMedia = () => ({ matches: false });
globalThis.document = { createElement: t => new El(t), createTextNode: t => new Text(t), title: '' };

const bridge = await import(pathToFileURL(process.env.BRIDGE_UNDER_TEST).href);

const HOSTILE = [
    'javascript:alert(1)', 'JaVaScRiPt:alert(1)', 'data:text/html,<p>x', 'vbscript:msgbox(1)',
    '//evil.example', '/\\evil.example', '/\t/evil.example', '/\n/evil.example', '/\r/evil.example',
    '\u0000/path', '/path\u007f', 42, ['/path'],
    // Outer white space is trimmed first, and the trimmed target is then checked like any other: a
    // bridge that trimmed and skipped the check would let these through.
    ' javascript:alert(1)', '\tjavascript:alert(1)', ' JaVaScRiPt:alert(1)', ' data:text/html,<p>x',
    ' vbscript:msgbox(1)', ' //evil.example', '\n//evil.example', ' /\\evil.example',
];
// No target at all: a mirror link has nothing to follow; a run that carries an action stays an
// inert link.
const EMPTY = ['', null];
// Outer white space is trimmed before the target is checked, as Rust's `open_url::check_href`
// does, and the trimmed value is what is set.
const TRIMMED = [[' /path', '/path'], [' https://example.org', 'https://example.org'], ['https://example.org/\t', 'https://example.org/']];
const WEB = ['https://example.org/a', 'http://example.org', 'mailto:a@example.org'];
const PATH = ['/path'];
const show = v => JSON.stringify(v);
const failures = [];

function hold(page) {
    const sent = [];
    return { sent, h: { disposed: false, page, a11y: new El('div'), a11yNodes: new Map(), a11yByPath: new Map(), a11yMasked: new Map(), scrollEls: new Map(), send: m => sent.push(m) } };
}

function mirrorLink(page, target) {
    const { sent, h } = hold(page);
    bridge.syncA11y(h, JSON.stringify([{ k: 'link', p: '0.1', r: [0, 0, 10, 10], t: 'go', h: target }]));
    // The element is found by the key the bridge keeps it under (tag and path), and must be an anchor.
    const el = h.a11yNodes.get('a:0.1');
    if (!el) throw new Error(`no node under a:0.1; the bridge holds ${show([...h.a11yNodes.keys()])}`);
    if (el.tagName !== 'A') throw new Error(`the link item is a ${el.tagName}, not an anchor`);
    return { el, sent, click: () => el.click() };
}

function runLink(page, target) {
    const { sent, h } = hold(page);
    bridge.syncA11y(h, JSON.stringify([{ k: 'text', p: '0.2', r: [0, 0, 10, 10], t: 'go', u: [{ t: 'go', h: target, p: '0.2', i: 3 }] }]));
    const el = h.a11yNodes.get('p:0.2');
    if (!el) throw new Error(`no node under p:0.2; the bridge holds ${show([...h.a11yNodes.keys()])}`);
    const a = el.children.find(c => c.tagName === 'A');
    const plain = el.nodes.some(n => n.nodeType === 3 && n.textContent === 'go');
    return { a, plain, sent, click: () => a.click() };
}

function expectLinks(page, target, want) {
    const where = `page=${page} target=${show(target)}`;
    let item;
    try { item = mirrorLink(page, target); } catch (e) { failures.push(`link ${where}: threw ${e}`); return; }
    if (!item.el) { failures.push(`link ${where}: no element`); return; }
    const ev = item.click();
    const href = item.el.getAttribute('href');
    if (want.href === null) {
        if (href !== null) failures.push(`link ${where}: href set to ${show(href)}`);
        if (item.el.getAttribute('target')) failures.push(`link ${where}: target set`);
        if (item.sent.length) failures.push(`link ${where}: a press reached Rust ${show(item.sent)}`);
        if (item.el.textContent !== 'go') failures.push(`link ${where}: a refused link lost its text: ${show(item.el.textContent)}`);
    } else {
        if (href !== want.href) failures.push(`link ${where}: href ${show(href)}, wanted ${show(want.href)}`);
        const tab = want.web && !page ? '_blank' : null;
        if (item.el.getAttribute('target') !== tab) failures.push(`link ${where}: target ${show(item.el.getAttribute('target'))}, wanted ${show(tab)}`);
        if (want.web) {
            if (ev.defaultPrevented || item.sent.length) failures.push(`link ${where}: a web link was held back`);
        } else if (!ev.defaultPrevented || item.sent.length !== 1 || item.sent[0].kind !== 'a11y_press' || item.sent[0].path !== '0.1') {
            failures.push(`link ${where}: a same-origin press went ${show(item.sent)}, prevented=${ev.defaultPrevented}`);
        }
    }

    let run;
    try { run = runLink(page, target); } catch (e) { failures.push(`run ${where}: threw ${e}`); return; }
    if (want.run === 'plain') {
        if (run.a) failures.push(`run ${where}: an anchor for a refused target`);
        if (!run.plain) failures.push(`run ${where}: a refused link's text is not left as plain text`);
        return;
    }
    if (!run.a) { failures.push(`run ${where}: no anchor`); return; }
    const rev = run.click();
    const rhref = run.a.getAttribute('href');
    if (want.run === 'web') {
        if (rhref !== want.href || run.a.getAttribute('target') !== '_blank') failures.push(`run ${where}: href ${show(rhref)} target ${show(run.a.getAttribute('target'))}`);
        if (rev.defaultPrevented || run.sent.length) failures.push(`run ${where}: a web link was held back`);
    } else {
        const wantHref = want.run === 'inert' ? '#' : want.href;
        if (rhref !== wantHref) failures.push(`run ${where}: href ${show(rhref)}, wanted ${show(wantHref)}`);
        if (!rev.defaultPrevented || run.sent.length !== 1 || run.sent[0].kind !== 'a11y_link' || run.sent[0].path !== '0.2') failures.push(`run ${where}: press went ${show(run.sent)}, prevented=${rev.defaultPrevented}`);
    }
}

for (const page of [false, true]) {
    for (const target of HOSTILE) expectLinks(page, target, { href: null, run: 'plain' });
    for (const target of EMPTY) expectLinks(page, target, { href: null, run: 'inert' });
    for (const [target, set] of TRIMMED) expectLinks(page, target, { href: set, web: set.startsWith('http'), run: set.startsWith('http') ? 'web' : 'path' });
    for (const target of WEB) expectLinks(page, target, { href: target, web: true, run: 'web' });
    for (const target of PATH) expectLinks(page, target, { href: target, web: false, run: 'path' });
}

for (const f of failures) console.log(f);
console.log(failures.length ? `bridge links: ${failures.length} failed` : 'bridge links: every case holds');
process.exit(failures.length ? 1 : 0);
"""


def main() -> int:
    bridge = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else DEFAULT_BRIDGE
    if not bridge.is_file():
        print(f"bridge links: no bridge at {bridge}", file=sys.stderr)
        return 2
    node = shutil.which("node")
    if node is None:
        print("bridge links: node is not installed", file=sys.stderr)
        return 2
    env = dict(os.environ, BRIDGE_UNDER_TEST=str(bridge))
    return subprocess.run([node, "--input-type=module", "-e", HARNESS], env=env, check=False).returncode


if __name__ == "__main__":
    sys.exit(main())
