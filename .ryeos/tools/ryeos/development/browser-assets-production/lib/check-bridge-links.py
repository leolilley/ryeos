#!/usr/bin/env python3
# ryeos:signed:2026-12-18T16:24:16Z:f5c0e1940f4dbd3b1c9a6ea9719f70fa516a7c56ba99eea031de750effe9b8aa:ed25519.2rfWrt2YcF9ze79mAtSLu6y+6NwGT2MtYGY+4aUTC8fAx1QUETC/ZO4DBuePqdgdtwSlqG/PmbYP6gLkUQabBA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority. Run it from a checkout of this repository.
"""Check the packaged Rune bridge's link targets against hostile input.

Loads the real `rune_bridge.js` (default: the committed browser package) in
Node under a small DOM stand-in and drives its exported `syncA11y` with link
items and text-run links. Every hostile target must leave the element at '#',
and a press on it must reach Rust (`a11y_press` for a mirror link, `a11y_link`
for a text run) with the browser's navigation prevented. Web, mail and
same-origin path targets must be set as given.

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

const REFUSED = [
    'javascript:alert(1)', 'JaVaScRiPt:alert(1)', 'data:text/html,<p>x', 'vbscript:msgbox(1)',
    '//evil.example', '/\\evil.example', '/\t/evil.example', '/\n/evil.example', '/\r/evil.example',
    ' /path', ' https://example.org', 'https://example.org/\t', '\u0000/path', '/path\u007f',
    '', 42, null, ['/path'],
];
const ALLOWED = ['https://example.org/a', 'http://example.org', 'mailto:a@example.org', '/path'];
const show = v => JSON.stringify(v);
const failures = [];

function hold() {
    const sent = [];
    return { sent, h: { disposed: false, page: false, a11y: new El('div'), a11yNodes: new Map(), scrollEls: new Map(), send: m => sent.push(m) } };
}

for (const page of [false, true]) {
    for (const target of [...REFUSED, ...ALLOWED]) {
        const refused = REFUSED.includes(target);
        const where = `page=${page} target=${show(target)}`;

        // A mirror link item.
        {
            const { sent, h } = hold();
            h.page = page;
            try { bridge.syncA11y(h, JSON.stringify([{ k: 'link', p: '0.1', r: [0, 0, 10, 10], t: 'go', h: target }])); }
            catch (e) { failures.push(`link ${where}: threw ${e}`); continue; }
            const el = h.a11yNodes.get('a:0.1');
            if (!el) { failures.push(`link ${where}: no element`); continue; }
            const ev = el.click();
            if (refused) {
                if (el.href !== '#') failures.push(`link ${where}: href set to ${show(el.href)}`);
                if (el.target) failures.push(`link ${where}: target set`);
                if (!ev.defaultPrevented) failures.push(`link ${where}: navigation not prevented`);
                if (sent.length !== 1 || sent[0].kind !== 'a11y_press' || sent[0].path !== '0.1') failures.push(`link ${where}: press sent ${show(sent)}`);
            } else {
                if (el.href !== target) failures.push(`link ${where}: href ${show(el.href)}`);
                if (ev.defaultPrevented || sent.length) failures.push(`link ${where}: an allowed link was held back`);
            }
        }

        // A text run's link.
        {
            const { sent, h } = hold();
            h.page = page;
            try { bridge.syncA11y(h, JSON.stringify([{ k: 'text', p: '0.2', r: [0, 0, 10, 10], t: 'go', u: [{ t: 'go', h: target, p: '0.2', i: 3 }] }])); }
            catch (e) { failures.push(`run ${where}: threw ${e}`); continue; }
            const el = h.a11yNodes.get('p:0.2');
            const a = el?.children.find(c => c.tagName === 'A');
            // A falsy target is no link at all: the run is plain text.
            if (!target) { if (a) failures.push(`run ${where}: an anchor for an empty target`); continue; }
            if (!a) { failures.push(`run ${where}: no anchor`); continue; }
            const web = typeof target === 'string' && !target.startsWith('/');
            if (refused || !web) {
                const ev = a.click();
                if (a.href !== '#') failures.push(`run ${where}: href set to ${show(a.href)}`);
                if (!ev.defaultPrevented) failures.push(`run ${where}: navigation not prevented`);
                if (sent.length !== 1 || sent[0].kind !== 'a11y_link' || sent[0].path !== '0.2') failures.push(`run ${where}: press sent ${show(sent)}`);
            } else if (a.href !== target) {
                failures.push(`run ${where}: href ${show(a.href)}`);
            }
        }
    }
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
