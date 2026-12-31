// Drives the browser client headless from a minted launch URL and fails on the
// first broken step: the launch redirect, the session read, the seat claim, the
// rewritten resume address, a page error, a refused Content-Security-Policy
// load, any failing /ui/api request, or the launcher not opening on Ctrl+K.
//
// It also covers the drawn Surface ground: the session's config read carries a
// theme catalogue with Surface grounds; the page fetches the granted pictures
// from /ui/art/<sha256> and gets 200 with the media type the catalogue named;
// an installed picture the session was not granted, a hash that names nothing
// and a request with no session are all refused; and the canvas differs from
// the same page reloaded with every picture fetch refused, which draws flat.
//
//   node smoke.mjs <launch-url> <screenshot-dir>
//
// RYEOS_SMOKE_PICTURE_BLOBS names the installed picture blob directory (each
// file is named by its SHA-256, with an image extension).
//
// Playwright resolves from PLAYWRIGHT_ROOT (a node_modules directory) when set,
// else from this directory.
import { createRequire } from 'node:module';
import { mkdirSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const [url, shots] = process.argv.slice(2);
if (!url || !shots) {
  console.error('usage: node smoke.mjs <launch-url> <screenshot-dir>');
  process.exit(2);
}
mkdirSync(shots, { recursive: true });
const require = createRequire(join(process.env.PLAYWRIGHT_ROOT || import.meta.dirname, 'node_modules') + '/');
const { chromium, request } = require('@playwright/test');

const failures = [];
const api = [];
const HASH = /^[0-9a-f]{64}$/;
const PICTURE_TYPES = ['image/webp', 'image/png', 'image/jpeg'];
// 'ground' until the pictures are refused on purpose, then 'flat'.
let phase = 'ground';
const art = { ground: [], flat: [] };
let catalogue = null;
const pending = [];
const browser = await chromium.launch({
  // A runner has no GPU; SwiftShader gives the page a WebGL2 context.
  args: ['--use-angle=swiftshader', '--enable-unsafe-swiftshader'],
});
const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
page.on('pageerror', (error) => failures.push(`page error: ${error.message}`));
// The renderer the idle-draw limit below was measured on: the CPU renderer a runner without a
// WebGPU adapter gets. Rune says so once, when it picks it.
let rendererLine = null;
page.on('console', (message) => {
  if (/^rune: the page draws on the CPU/.test(message.text())) rendererLine = message.text();
  if (message.type() !== 'error') return;
  // The browser reports a refused picture fetch as a console error; the flat
  // phase refuses them on purpose.
  if (phase === 'flat' && message.location().url.includes('/ui/art/')) return;
  // The browser's own text for a refused fetch carries no address, so say which
  // resource it was.
  const source = message.location().url;
  failures.push(`console error: ${message.text()}${source ? ` (${source})` : ''}`);
});
// Set while the page is being reloaded: leaving a page cancels what it still
// has open (its event stream, the seat's reads, the seat's give-back).
let reloading = false;
page.on('requestfailed', (request) => {
  if (reloading && request.failure()?.errorText === 'net::ERR_ABORTED') {
    console.log(`cancelled by the reload: ${new URL(request.url()).pathname}`);
    return;
  }
  failures.push(`request failed: ${new URL(request.url()).pathname} ${request.failure()?.errorText}`);
});
function findKey(value, key) {
  if (!value || typeof value !== 'object') return undefined;
  if (key in value) return value[key];
  for (const child of Object.values(value)) {
    const found = findKey(child, key);
    if (found !== undefined) return found;
  }
  return undefined;
}
page.on('response', (response) => {
  const path = new URL(response.url()).pathname;
  if (path.startsWith('/ui/art/')) {
    art[phase].push({
      hash: path.slice('/ui/art/'.length),
      status: response.status(),
      type: (response.headers()['content-type'] || '').split(';')[0].trim(),
    });
  }
  // The session's own config read, as the page made it.
  if (path === '/ui/api/invocations/dispatch' && response.status() === 200) {
    pending.push(
      response
        .json()
        .then((body) => {
          const found = findKey(body, 'theme_catalogue');
          if (found && !catalogue) catalogue = found;
        })
        .catch(() => {}),
    );
  }
  if (path.startsWith('/ui/api/')) {
    api.push(`${response.status()} ${response.request().method()} ${path}`);
    if (response.status() >= 400) failures.push(`api ${response.status()} ${path}`);
  }
});
await page.addInitScript(() => {
  document.addEventListener('securitypolicyviolation', (event) => {
    console.error(`CSP violation: ${event.violatedDirective} ${event.blockedURI}`);
  });
});

async function settle(predicate, label, ms = 30000) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (await predicate()) return true;
    await page.waitForTimeout(250);
  }
  failures.push(`timed out: ${label}`);
  return false;
}

// A runner draws in software, where each frame costs seconds of CPU and the
// frames queue in the GPU process. A navigation issued while it drains them
// waits for the drain, so the smoke waits for the GPU process to go idle and
// reports what that cost. A page that never goes idle fails.
const IDLE_CORES = 0.1;
const IDLE_WINDOW_MS = 10000;
const IDLE_BOUND_MS = 90000;
// The wait before the reload also drains the launcher's frames and is the
// longer one: 40 to 60 s over five hosted runs.
// The rule for this bound: at least about twice the slowest pre-reload wait
// observed, raised with the figures if a hosted run exceeds half of it.
const RELOAD_IDLE_BOUND_MS = 150000;
// Twice the drain after boot first measured on a hosted runner (about 30 s and
// 95 CPU-seconds): a client whose frames get costlier fails here.
const BOOT_DRAIN_SECONDS = 60;
const BOOT_DRAIN_CPU_SECONDS = 190;
const browserCdp = await browser.newBrowserCDPSession();
async function gpuCpuSeconds() {
  const { processInfo } = await browserCdp.send('SystemInfo.getProcessInfo');
  const gpu = processInfo.filter((entry) => entry.type === 'GPU');
  if (gpu.length === 0) throw new Error('the browser reports no GPU process');
  return gpu.reduce((total, entry) => total + entry.cpuTime, 0);
}
async function waitForIdleGpu(label, boundMs = IDLE_BOUND_MS) {
  const started = Date.now();
  const cpuAtStart = await gpuCpuSeconds();
  let windowStart = started;
  let before = cpuAtStart;
  while (windowStart - started < boundMs) {
    await page.waitForTimeout(IDLE_WINDOW_MS);
    const now = Date.now();
    const after = await gpuCpuSeconds();
    const cores = (after - before) / ((now - windowStart) / 1000);
    console.log(`${label}: GPU process used ${cores.toFixed(2)} cores over the last ${((now - windowStart) / 1000).toFixed(0)} s`);
    if (cores < IDLE_CORES) {
      const drain = { seconds: (windowStart - started) / 1000, cpuSeconds: after - cpuAtStart, total: after };
      console.log(`${label}: GPU idle after ${drain.seconds.toFixed(0)} s and ${drain.cpuSeconds.toFixed(0)} CPU-s (${drain.total.toFixed(0)} CPU-s since the browser started)`);
      return drain;
    }
    windowStart = now;
    before = after;
  }
  failures.push(`${label}: the GPU process never went idle within ${boundMs / 1000} s; the page keeps drawing`);
  return null;
}

// Every animation frame the page asks for is counted, so an idle page that
// keeps drawing is named by a number.
await page.addInitScript((pressOff) => {
  window.__frames = 0;
  // The bridge builds each message for Rust with JSON.stringify just before it hands it over, so
  // the accessibility presses and link presses that reach Rust are read off here.
  window.__rustPresses = [];
  const stringify = JSON.stringify;
  JSON.stringify = function (...args) {
    const text = stringify.apply(this, args);
    // RYEOS_SMOKE_PLANT_PRESS=off drops the accessibility presses from this record, as if a press never
    // reached Rust: the press check must then fail.
    if (typeof text === 'string' && /^\{"kind":"a11y_(press|link)"/.test(text) && !(pressOff && text.startsWith('{"kind":"a11y_press"'))) window.__rustPresses.push(text);
    return text;
  };
  window.__draws = 0;
  // The draw or upload calls made between one animation frame and the next, at most, since the last
  // `__resetFrameMax()`: what the busiest single frame of a measured redraw cost.
  window.__drawsLast = 0;
  window.__frameMax = 0;
  window.__resetFrameMax = () => { window.__frameMax = 0; window.__drawsLast = window.__draws; };
  window.__gpuSubmits = 0;
  // WebGL draws the CPU renderer's own presenter never makes: it draws one triangle that covers the
  // canvas (`drawArrays(TRIANGLES, 0, 3)`) after `texSubImage2D` uploads; any other draw call is a
  // renderer that draws scenes through WebGL.
  window.__webglScene = 0;
  // Every way Rune puts pixels on the canvas: WebGL draws and texture uploads, a WebGPU queue
  // submit, and the CPU renderer's canvas 2d uploads and draws. Which of them a runner takes
  // depends on its browser; the count is their sum, and the boot check below fails if it saw none.
  const wrap = (proto, names) => {
    if (!proto) return;
    for (const name of names) {
      const call = proto[name];
      if (typeof call === 'function') proto[name] = function (...args) { window.__draws += 1; return call.apply(this, args); };
    }
  };
  for (const proto of [globalThis.WebGL2RenderingContext?.prototype, globalThis.WebGLRenderingContext?.prototype]) {
    wrap(proto, ['drawArrays', 'drawElements', 'drawArraysInstanced', 'drawElementsInstanced', 'drawRangeElements', 'clear', 'texImage2D', 'texSubImage2D']);
  }
  wrap(globalThis.GPUQueue?.prototype, ['submit', 'writeTexture', 'copyExternalImageToTexture']);
  for (const proto of [globalThis.WebGL2RenderingContext?.prototype, globalThis.WebGLRenderingContext?.prototype]) {
    if (!proto) continue;
    const arrays = proto.drawArrays;
    if (typeof arrays === 'function') proto.drawArrays = function (mode, first, count, ...rest) {
      if (mode !== this.TRIANGLES || count !== 3) window.__webglScene += 1;
      return arrays.call(this, mode, first, count, ...rest);
    };
    for (const name of ['drawElements', 'drawArraysInstanced', 'drawElementsInstanced', 'drawRangeElements']) {
      const call = proto[name];
      if (typeof call === 'function') proto[name] = function (...args) { window.__webglScene += 1; return call.apply(this, args); };
    }
  }
  if (globalThis.GPUQueue?.prototype?.submit) {
    const submit = globalThis.GPUQueue.prototype.submit;
    globalThis.GPUQueue.prototype.submit = function (...args) { window.__gpuSubmits += 1; return submit.apply(this, args); };
  }
  for (const proto of [globalThis.CanvasRenderingContext2D?.prototype, globalThis.OffscreenCanvasRenderingContext2D?.prototype]) {
    wrap(proto, ['putImageData', 'drawImage']);
  }
  const raf = window.requestAnimationFrame.bind(window);
  window.requestAnimationFrame = (callback) => raf((time) => {
    window.__frames += 1;
    window.__frameMax = Math.max(window.__frameMax, window.__draws - window.__drawsLast);
    window.__drawsLast = window.__draws;
    return callback(time);
  });
}, process.env.RYEOS_SMOKE_PLANT_PRESS === 'off');
// Long enough to hold at least one renewal of the seat, which must draw
// nothing.
const IDLE_FRAME_WINDOW_MS = 90000;
// A minute boundary may draw in the window; the headroom is for that alone.
const IDLE_FRAME_LIMIT = 4;

await page.goto(url);
await settle(async () => api.some((line) => line.startsWith('200 POST /ui/api/session/seat/open')), 'seat open');
await settle(async () => new URL(page.url()).searchParams.has('presentation_id'), 'resume address');
await settle(async () => (await page.evaluate(() => document.getElementById('ryeos-status')?.textContent || '')) === '', 'boot status cleared');

// The ground: the catalogue arrived, the page fetched the pictures it was
// granted, and the canvas has had time to decode and draw them.
await settle(async () => (await Promise.all(pending), catalogue !== null), 'theme catalogue in the config read');
await settle(async () => art.ground.length > 0, 'a /ui/art picture fetch');
{
  const drain = await waitForIdleGpu('after boot');
  // The figure counted is all of the GPU process's time so far, which is the
  // whole cost of the first load's frames.
  if (drain && (drain.seconds > BOOT_DRAIN_SECONDS || drain.total > BOOT_DRAIN_CPU_SECONDS)) {
    failures.push(`drawing the first load cost ${drain.seconds.toFixed(0)} s of waiting and ${drain.total.toFixed(0)} CPU-s; the limits are ${BOOT_DRAIN_SECONDS} s and ${BOOT_DRAIN_CPU_SECONDS} CPU-s`);
  }
}
{
  const counts = () => page.evaluate(() => [window.__frames, window.__draws]);
  // The first paint uploads everything, so it says nothing about what one redraw of a settled
  // page costs. Once the load has settled, one known redraw is triggered (the window is made one
  // pixel wider and the page redraws at the new size) and its draw or upload calls are counted
  // until the count stops moving. The idle window may take as many such redraws as the frame
  // limit allows, with no headroom, and the limit is that count times the frame limit.
  // The wait for a page to stop drawing has a deadline: a page that never settles is a failure,
  // not a wait.
  const SETTLE_DEADLINE_MS = 60000;
  const quiet = async (label) => {
    const deadline = Date.now() + SETTLE_DEADLINE_MS;
    let [, last] = await counts();
    for (let stable = 0; stable < 4;) {
      if (Date.now() > deadline) {
        failures.push(`the page kept drawing for ${SETTLE_DEADLINE_MS / 1000} s ${label}: it never settled`);
        break;
      }
      await page.waitForTimeout(500);
      const [, now] = await counts();
      stable = now === last ? stable + 1 : 0;
      last = now;
    }
    return last;
  };
  await quiet('after load');
  const [, beforeRedraw] = await counts();
  const size = page.viewportSize();
  await page.evaluate(() => window.__resetFrameMax());
  await page.setViewportSize({ width: size.width + 1, height: size.height });
  const afterRedraw = await quiet('after the known redraw');
  // A one-pixel resize can take several frames; the limit is set from the busiest of them.
  const busiestFrame = await page.evaluate(() => window.__frameMax);
  const redrawCalls = afterRedraw - beforeRedraw;
  await page.setViewportSize(size);
  await quiet('after restoring the size');
  const drawLimit = IDLE_FRAME_LIMIT * busiestFrame;
  const [frames, draws] = await counts();
  // RYEOS_SMOKE_PLANT_IDLE_DRAW is 'at' (exactly the limit, which must pass) or 'over' (one more,
  // which must fail): the plant is a burst of canvas 2d uploads at the start of the idle window.
  const plant = process.env.RYEOS_SMOKE_PLANT_IDLE_DRAW;
  if (plant === 'at' || plant === 'over') {
    const extra = drawLimit + (plant === 'over' ? 1 : 0);
    console.log(`PLANT ON (${plant}): ${extra} extra canvas 2d uploads at the start of the idle window; the limit is ${drawLimit}, so the idle-draw check must ${plant === 'over' ? 'fail' : 'pass'}`);
    await page.evaluate((count) => {
      const scratch = document.createElement('canvas').getContext('2d');
      const pixel = scratch.createImageData(1, 1);
      for (let i = 0; i < count; i += 1) scratch.putImageData(pixel, 0, 0);
    }, extra);
  }
  await page.waitForTimeout(IDLE_FRAME_WINDOW_MS);
  const [framesAfter, drawsAfter] = await counts();
  const idle = framesAfter - frames;
  const drawCalls = drawsAfter - draws;
  console.log(`idle page: ${idle} animation frames and ${drawCalls} draw or upload calls in ${IDLE_FRAME_WINDOW_MS / 1000} s (${drawsAfter} draw calls and ${framesAfter} frames since the page loaded, one known redraw is ${redrawCalls} calls, at most ${busiestFrame} in one frame; limit ${drawLimit})`);
  if (!rendererLine) failures.push('the page did not draw on the CPU renderer this idle-draw limit was measured on; it draws another way, so the limit says nothing about it');
  // A counter that saw nothing on first load is blind, and a zero while idle would mean nothing.
  if (busiestFrame === 0) failures.push('no frame of the known redraw made a draw or upload call: it measured nothing, so there is no limit to hold the idle window to');
  if (await page.evaluate(() => window.__webglScene) > 0) failures.push('the page drew scenes through WebGL: the idle-draw limit was measured on the CPU renderer, whose WebGL presenter only draws one covering triangle, and says nothing about this one');
  if (await page.evaluate(() => window.__gpuSubmits) > 0) failures.push('the page drew through WebGPU: the idle-draw limit was measured on the CPU renderer and says nothing about this one');
  if (drawsAfter === 0) failures.push('the draw counter saw no draw or upload at all since the page loaded: it is not measuring the renderer this browser uses');
  if (idle > IDLE_FRAME_LIMIT) failures.push(`the idle page drew ${idle} frames in ${IDLE_FRAME_WINDOW_MS / 1000} s; the limit is ${IDLE_FRAME_LIMIT}`);
  if (drawCalls > drawLimit) failures.push(`the idle page made ${drawCalls} draw or upload calls in ${IDLE_FRAME_WINDOW_MS / 1000} s; the limit is ${drawLimit} (${IDLE_FRAME_LIMIT} frames at ${busiestFrame} calls)`);
}
await page.screenshot({ path: join(shots, 'shell.png'), timeout: 90000 });
// The view set the seat opened, read from the accessibility mirror's selected
// tab, so the record says which set the shell above landed on.
const landing = await page.evaluate(() => {
  const tab = document.querySelector('[data-rune-a11y] [role="tab"][aria-selected="true"]');
  return tab ? (tab.getAttribute('aria-label') || tab.textContent || '').trim() : null;
});
console.log(`landing view set: ${landing ?? 'none selected'}`);

const groundHashes = new Map();
for (const theme of catalogue?.themes ?? []) {
  for (const [surface, ground] of Object.entries(theme.surface_grounds ?? {})) {
    if (ground.picture_state === 'unavailable') failures.push(`ground unavailable: ${theme.ref} ${surface}`);
    const picture = ground.picture;
    if (!picture) continue;
    if (!HASH.test(picture.sha256) || !PICTURE_TYPES.includes(picture.media_type)) {
      failures.push(`malformed ground picture: ${theme.ref} ${surface} ${JSON.stringify(picture)}`);
      continue;
    }
    groundHashes.set(picture.sha256, picture.media_type);
  }
}
if (catalogue && groundHashes.size === 0) failures.push('the theme catalogue carries no Surface ground');
if (catalogue && !(catalogue.themes ?? []).every((theme) => /^theme:/.test(theme.ref))) {
  failures.push('the theme catalogue names a theme with no theme: ref');
}
for (const { hash, status, type } of art.ground) {
  if (!groundHashes.has(hash)) failures.push(`fetched a picture the catalogue did not grant: ${hash}`);
  else if (status !== 200) failures.push(`/ui/art/${hash} answered ${status}`);
  else if (type !== groundHashes.get(hash)) failures.push(`/ui/art/${hash} is ${type}, catalogue says ${groundHashes.get(hash)}`);
}

// Refusals, with the page's own session. A picture installed but never
// granted, a hash that names nothing, and no session at all.
const blobDir = process.env.RYEOS_SMOKE_PICTURE_BLOBS;
if (!blobDir) failures.push('RYEOS_SMOKE_PICTURE_BLOBS is not set');
else {
  const installed = readdirSync(blobDir).map((name) => name.split('.')[0]).filter((name) => HASH.test(name));
  if (installed.length === 0) failures.push(`no picture blobs installed under ${blobDir}`);
  const origin = new URL(page.url()).origin;
  const ungranted = installed.filter((hash) => !groundHashes.has(hash));
  let refused = 0;
  for (const hash of ungranted) {
    const status = (await page.request.get(`${origin}/ui/art/${hash}`)).status();
    if (status === 404) refused += 1;
    else if (status !== 200) failures.push(`ungranted picture ${hash} answered ${status}, not 404`);
  }
  // A picture some compiled binding names is legitimately served; at least one
  // installed picture must be neither granted nor bound.
  if (refused === 0) failures.push('no installed picture was refused as ungranted');
  const unknown = (await page.request.get(`${origin}/ui/art/${'0'.repeat(64)}`)).status();
  if (unknown !== 404) failures.push(`an unknown hash answered ${unknown}, not 404`);
  const granted = [...groundHashes.keys()][0];
  if (granted) {
    const anonymous = await request.newContext();
    const status = (await anonymous.get(`${origin}/ui/art/${granted}`)).status();
    if (status === 200) failures.push('a granted picture was served with no session');
    await anonymous.dispose();
  }
}

await page.keyboard.press('Control+k');
// The launcher's list in the accessibility mirror: it opened, and assistive
// technology reaches it.
await settle(
  () => page.evaluate(() => !!document.querySelector('[data-rune-a11y] [aria-label="Launch"]')),
  'launcher opens on Ctrl+K and is mirrored',
  10000,
);
await page.screenshot({ path: join(shots, 'launcher.png'), timeout: 90000 });

// A document offer is prepared through the product: the launcher's "New presentation document"
// sends the node one frozen request, and once the node confirms it the page offers an `Open Surface`
// link (a block anchor to this origin). The offer lives in this page's runtime, so the press check
// below runs before the reload. Whether the seat may open documents is printed on its own line.
if (process.env.RYEOS_SMOKE_PLANT_PRESS === 'off') console.log('PLANT ON (press off): the accessibility presses are dropped from the record of what reaches Rust, so the press check must fail');
let offerAppeared = false;
let launcherPressedToRust = false;
let preparedId = null;
const documentItem = await page.evaluate(() => {
  const launcher = document.querySelector('[data-rune-a11y] [aria-label="Launch"]');
  const named = [...(launcher ? launcher.querySelectorAll('*') : [])]
    .filter((el) => /New presentation document/.test(`${el.getAttribute('aria-label') ?? ''} ${el.textContent ?? ''}`));
  // The innermost element that names it is the item itself.
  const inner = named.find((el) => !named.some((other) => other !== el && el.contains(other)));
  // The element a press goes through is the nearest one the bridge gave a path (a button or a link).
  let item = inner;
  while (item && item._a11yPath === undefined) item = item.parentElement;
  if (!item) item = inner;
  if (!item) return { found: false, labels: [...(launcher ? launcher.querySelectorAll('*') : [])].map((el) => (el.getAttribute('aria-label') || el.textContent || '').trim()).filter(Boolean).slice(0, 40) };
  return { found: true, disabled: item.getAttribute('aria-disabled') === 'true' || item.disabled === true, role: item.getAttribute('role'), tag: item.tagName.toLowerCase() };
});
if (!documentItem.found) {
  console.log(`document offer: the launcher has no "New presentation document" item; it lists ${JSON.stringify(documentItem.labels)}`);
  failures.push('the launcher offers no "New presentation document": the press check has no link to press');
} else {
  console.log(`document offer: the seat may open documents: ${documentItem.disabled ? 'no (the launcher item is disabled)' : 'yes'} (${documentItem.tag}, role ${JSON.stringify(documentItem.role)})`);
  if (documentItem.disabled) failures.push('the launcher item "New presentation document" is disabled: the press check has no link to press');
  else {
    // The seat requests made from here on, so a missing offer says whether the press led to a request
    // and what the node answered.
    const seatCalls = [];
    const onSeatCall = async (response) => {
      if (!response.url().endsWith('/ui/api/session/seat/open')) return;
      seatCalls.push({ status: response.status(), request: (response.request().postData() ?? '').slice(0, 160), answer: (await response.text().catch(() => '')).slice(0, 240) });
    };
    page.on('response', onSeatCall);
    await page.evaluate(() => {
      const launcher = document.querySelector('[data-rune-a11y] [aria-label="Launch"]');
      const named = [...launcher.querySelectorAll('*')].filter((el) => /New presentation document/.test(`${el.getAttribute('aria-label') ?? ''} ${el.textContent ?? ''}`));
      const inner = named.find((el) => !named.some((other) => other !== el && el.contains(other)));
      let item = inner;
      while (item && item._a11yPath === undefined) item = item.parentElement;
      window.__rustPresses.length = 0;
      (item ?? inner).click();
    });
    await page.waitForTimeout(500);
    const launcherSent = (await page.evaluate(() => window.__rustPresses.slice())).map((text) => JSON.parse(text));
    console.log(`document offer: pressing the launcher item sent ${JSON.stringify(launcherSent)}`);
    // The press that reaches Rust in this check: the launcher item, which Rust answers with the node's
    // preparation request. (The Open Surface link itself is a link to another tab and sends nothing.)
    if (launcherSent.length === 1 && launcherSent[0].kind === 'a11y_press' && /item:/.test(String(launcherSent[0].path))) launcherPressedToRust = true;
    else failures.push(`pressing the launcher item must send exactly one a11y_press for the item; sent ${JSON.stringify(launcherSent)}`);
    // The launcher is a dialog that masks the rest of the mirror and stays open after its item is pressed,
    // so the offer is read once the node has answered the preparation and the launcher is closed.
    await settle(async () => seatCalls.some((call) => /"action":"prepare"/.test(call.request)), 'the node answers the document preparation', 30000);
    await page.keyboard.press('Escape');
    await settle(() => page.evaluate(() => !document.querySelector('[data-rune-a11y] [aria-label="Launch"]')), 'the launcher closes on Escape', 10000);
    const offered = await settle(
      () => page.evaluate(() => [...document.querySelectorAll('[data-rune-a11y] a')].some((a) => (a.textContent || '').trim() === 'Open Surface')),
      'the node confirms the document offer and the page offers an Open Surface link',
      60000,
    );
    page.off('response', onSeatCall);
    preparedId = seatCalls.map((call) => /"presentation_id":"([0-9a-f-]{36})"/.exec(call.answer)?.[1]).find(Boolean) ?? null;
    console.log(`document offer: seat requests after the press: ${JSON.stringify(seatCalls)}`);
    offerAppeared = offered;
    if (!offered) {
      failures.push('no Open Surface offer appeared within 60 s of pressing "New presentation document": there is no link for the press check, which is skipped');
      const status = await page.evaluate(() => [...document.querySelectorAll('[data-rune-a11y] *')].map((el) => (el.textContent || '').trim()).filter((text) => /Preparing|Preparation|prepared Surface/.test(text)).slice(0, 6));
      console.log(`document offer: no Open Surface link; the offer reads ${JSON.stringify(status)}`);
      const mirrorText = await page.evaluate(() => [...new Set([...document.querySelectorAll('[data-rune-a11y] *')].filter((el) => el.children.length === 0).map((el) => (el.textContent || '').trim()).filter((text) => /document|presentation|surface|prepar/i.test(text)))].slice(0, 12));
      console.log(`document offer: the mirror's text naming a document: ${JSON.stringify(mirrorText)}`);
    }
  }
}

// Every link the accessibility mirror carries on the shipped page is pressed, as assistive
// technology presses it, and what the press must do depends on the link's kind. The kinds are the
// ones `rune_bridge.js` builds (the block anchor in `syncA11y`, the text-run anchor in its run
// loop); the refusal of hostile targets is `check-bridge-links.py`'s, not repeated here.
//
//   kind           what it is                                   a press must
//   block-none     block anchor without an href (disabled,      send nothing, open nothing, leave the page
//                  refused target)
//   block-tab      block anchor, `target=_blank` (web link)     open a window and send nothing
//   block-hash     block anchor to `#...` in a page             send nothing, change at most the hash
//   block-press    block anchor to this origin, same tab        send exactly one `a11y_press` whose path is the
//                                                               anchor's own, open nothing, keep the URL
//   block-leaves   block anchor to a web address with no        not pressed: it would leave the page; counted
//                  target (page mode)                           and printed
//   run-none       text-run anchor, aria-disabled               send nothing, open nothing, keep the URL
//   run-tab        text-run anchor, `target=_blank`             open a window and send nothing
//   run-link       text-run anchor with a path or `#` (opaque)  send exactly one `a11y_link` with a path and
//                                                               an index, open nothing, keep the URL
if (!offerAppeared) console.log('press check skipped: no Open Surface offer appeared');
if (offerAppeared) {
  const classify = `(a) => {
    const href = a.getAttribute('href');
    const block = a._a11yPath !== undefined;
    if (block) {
      if (href === null) return 'block-none';
      if (a.getAttribute('target') === '_blank') return 'block-tab';
      if (href.startsWith('#')) return 'block-hash';
      const url = new URL(a.href, location.href);
      return url.origin === location.origin ? 'block-press' : 'block-leaves';
    }
    if (a.getAttribute('aria-disabled') === 'true') return 'run-none';
    if (a.getAttribute('target') === '_blank') return 'run-tab';
    return 'run-link';
  }`;
  const mirrorLinks = () => page.evaluate((source) => {
    const kindOf = eval(source);
    return [...document.querySelectorAll('[data-rune-a11y] a')].map((a) => ({
      kind: kindOf(a),
      href: a.getAttribute('href'),
      target: a.getAttribute('target'),
      label: a.getAttribute('aria-label') || a.textContent || '',
    }));
  }, classify);
  const links = await mirrorLinks();
  console.log(`accessibility mirror: ${links.length} links; ${JSON.stringify(links.map((link) => [link.kind, link.href]))}`);
  // What the mirror holds at this moment, so a page with no link says whether the mirror is empty
  // (not built yet) or built without links.
  const mirrorShape = await page.evaluate(() => {
    const root = document.querySelector('[data-rune-a11y]');
    const roles = {};
    for (const el of root ? root.querySelectorAll('*') : []) {
      const key = el.getAttribute('role') || el.tagName.toLowerCase();
      roles[key] = (roles[key] ?? 0) + 1;
    }
    return { present: root !== null, roles };
  });
  console.log(`accessibility mirror shape: ${JSON.stringify(mirrorShape)}`);
  // A page with no link to press has checked nothing.
  if (links.length === 0) failures.push('the accessibility mirror carries no link: the document offer did not appear, so the press check measured nothing');
  const popups = [];
  const onPage = (opened) => popups.push(opened);
  page.context().on('page', onPage);
  const here = new URL(page.url());
  const runLinkMessages = new Map();
  let pressedToRust = launcherPressedToRust ? 1 : 0;
  for (const [position, link] of links.entries()) {
    if (link.kind === 'block-leaves') {
      console.log(`mirror link ${JSON.stringify(link.href)}: block-leaves, not pressed: it would leave the page`);
      continue;
    }
    popups.length = 0;
    // A press can re-render the mirror, so the link is found again by what it is, just before it
    // is pressed, among the links with the same key (the nth of them, as it was listed).
    const same = (other) => other.kind === link.kind && other.href === link.href && other.target === link.target && other.label === link.label;
    const nth = links.slice(0, position).filter(same).length;
    await page.evaluate(() => { window.__rustPresses.length = 0; });
    const outcome = await page.evaluate(([wanted, nthLink, source]) => {
      const kindOf = eval(source);
      const matches = [...document.querySelectorAll('[data-rune-a11y] a')].filter((a) => a.getAttribute('href') === wanted.href
        && a.getAttribute('target') === wanted.target && (a.getAttribute('aria-label') || a.textContent || '') === wanted.label
        && kindOf(a) === wanted.kind);
      const el = matches[nthLink];
      if (!el) return { found: false };
      el.click();
      return { found: true, path: el._a11yPath ?? null };
    }, [link, nth, classify]);
    if (!outcome.found) { failures.push(`mirror link ${JSON.stringify(link)} was gone just before it was pressed`); continue; }
    await page.waitForTimeout(500);
    const sent = (await page.evaluate(() => window.__rustPresses.slice())).map((text) => JSON.parse(text));
    const now = new URL(page.url());
    const label = `${link.kind} ${JSON.stringify(link.href)}`;
    const urlMoved = link.kind === 'block-hash' ? now.origin + now.pathname + now.search !== here.origin + here.pathname + here.search : now.href !== here.href;
    if (urlMoved) failures.push(`pressing ${label} moved the page from ${here.href} to ${now.href}`);
    const opensTab = link.kind === 'block-tab' || link.kind === 'run-tab';
    if (popups.length !== (opensTab ? 1 : 0)) failures.push(`pressing ${label} opened ${popups.length} windows; it must open ${opensTab ? 'exactly one' : 'none'}`);
    if (link.kind === 'block-tab' && popups.length === 1 && link.label.trim() === 'Open Surface') {
      await popups[0].waitForURL(/presentation_id=/, { timeout: 15000 }).catch(() => {});
      const opened = new URL(popups[0].url(), here).searchParams.get('presentation_id');
      if (opened === null || opened !== preparedId) failures.push(`pressing Open Surface opened ${popups[0].url()}, not the document the node prepared (presentation_id ${preparedId})`);
      else console.log(`document offer: Open Surface opened the prepared document ${opened}`);
    }
    if (link.kind === 'block-press') {
      if (sent.length !== 1 || sent[0].kind !== 'a11y_press' || sent[0].path !== outcome.path) failures.push(`pressing ${label} must send exactly one a11y_press with the anchor's path ${JSON.stringify(outcome.path)}; sent ${JSON.stringify(sent)}`);
      else pressedToRust += 1;
    } else if (link.kind === 'run-link') {
      if (sent.length !== 1 || sent[0].kind !== 'a11y_link' || sent[0].path === undefined || typeof sent[0].link !== 'number') failures.push(`pressing ${label} must send exactly one a11y_link with a path and an index; sent ${JSON.stringify(sent)}`);
      else {
        // The run's own path and index are in the bridge's data, not in the page, so the message is
        // tied to its link by being the same each time that link is pressed and different from
        // every other text-run link's: a press that sent another link's message would collide.
        const mine = JSON.stringify([sent[0].path, sent[0].link]);
        const owner = runLinkMessages.get(mine);
        if (owner !== undefined && owner !== position) failures.push(`pressing ${label} (link ${position} in the list) sent the same a11y_link ${mine} as link ${owner} in the list`);
        runLinkMessages.set(mine, position);
        await page.evaluate(() => { window.__rustPresses.length = 0; });
        await page.evaluate(([wanted, nthLink, source]) => {
          const kindOf = eval(source);
          [...document.querySelectorAll('[data-rune-a11y] a')].filter((a) => a.getAttribute('href') === wanted.href
            && a.getAttribute('target') === wanted.target && (a.getAttribute('aria-label') || a.textContent || '') === wanted.label
            && kindOf(a) === wanted.kind)[nthLink]?.click();
        }, [link, nth, classify]);
        await page.waitForTimeout(300);
        const again = (await page.evaluate(() => window.__rustPresses.slice())).map((text) => JSON.parse(text));
        if (again.length !== 1 || JSON.stringify([again[0].path, again[0].link]) !== mine) failures.push(`pressing ${label} a second time sent ${JSON.stringify(again)}, not the same a11y_link as the first press`);
        pressedToRust += 1;
      }
    } else if (sent.length !== 0) {
      failures.push(`pressing ${label} must send nothing to Rust; sent ${JSON.stringify(sent)}`);
    }
    console.log(`mirror link ${JSON.stringify(link.href)}: ${link.kind}, ${popups.length} windows, sent ${JSON.stringify(sent)}`);
    for (const opened of popups) await opened.close().catch(() => {});
  }
  page.context().off('page', onPage);
  const openSurface = links.filter((link) => link.label.trim() === 'Open Surface');
  if (openSurface.length !== 1) failures.push(`the page lists ${openSurface.length} Open Surface links; the one offer it prepared must give exactly one`);
  else {
    const [only] = openSurface;
    if (only.kind !== 'block-tab') failures.push(`the Open Surface link is ${only.kind}; it must open the document in another tab (block-tab)`);
    if (preparedId === null) failures.push('the node answered no presentation_id to read the Open Surface address against');
    else if (!only.href.endsWith(`?presentation_id=${preparedId}`)) failures.push(`the Open Surface address ${only.href} does not end in the node's presentation_id ${preparedId}`);
  }
  // A press that should reach Rust and was never made checked nothing about the way to Rust.
  if (pressedToRust === 0) failures.push('no press reached Rust: neither the launcher item nor a link on the page; the Rust half of the press check measured nothing');
}

console.log('text-run links: no shipped view draws one, so the press check has none to press; check-bridge-links.py carries that half');

// The same session reloaded with every picture fetch refused draws the Surface
// flat; the grounded canvas must differ from it.
phase = 'flat';
await page.route('**/ui/art/**', (route) => route.fulfill({ status: 404, body: 'refused' }));
await waitForIdleGpu('before the reload', RELOAD_IDLE_BOUND_MS);
// A reload that does not finish is one more failure, not an end to the report.
reloading = true;
await page.reload().catch((error) => failures.push(`the reload did not finish: ${error.message.split('\n')[0]}`));
reloading = false;
await settle(async () => (await page.evaluate(() => document.getElementById('ryeos-status')?.textContent || '')) === '', 'boot status cleared after reload');
await settle(async () => art.flat.length > 0, 'a refused /ui/art fetch after reload');
await page.waitForTimeout(4000);
if (art.flat.some((entry) => entry.status !== 404)) failures.push('a picture fetch escaped the refusal after reload');
const flatPng = await page.screenshot({ path: join(shots, 'flat.png'), timeout: 90000 });
const groundPng = readFileSync(join(shots, 'shell.png'));
const changed = await page.evaluate(async ([a, b]) => {
  const decode = async (base64) => {
    const bytes = Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
    const bitmap = await createImageBitmap(new Blob([bytes], { type: 'image/png' }));
    const canvas = new OffscreenCanvas(bitmap.width, bitmap.height);
    const context = canvas.getContext('2d');
    context.drawImage(bitmap, 0, 0);
    return context.getImageData(0, 0, bitmap.width, bitmap.height);
  };
  const [one, two] = [await decode(a), await decode(b)];
  if (one.width !== two.width || one.height !== two.height) return { error: 'screenshot sizes differ' };
  let differing = 0;
  for (let i = 0; i < one.data.length; i += 4) {
    const delta = Math.max(
      Math.abs(one.data[i] - two.data[i]),
      Math.abs(one.data[i + 1] - two.data[i + 1]),
      Math.abs(one.data[i + 2] - two.data[i + 2]),
    );
    if (delta > 8) differing += 1;
  }
  return { fraction: differing / (one.width * one.height) };
}, [groundPng.toString('base64'), flatPng.toString('base64')]);
if (changed.error) failures.push(changed.error);
else {
  console.log(`ground differs from the flat Surface in ${(changed.fraction * 100).toFixed(1)}% of pixels`);
  if (changed.fraction < 0.03) failures.push(`the ground drew nothing visible: only ${(changed.fraction * 100).toFixed(2)}% of pixels differ from the flat Surface`);
}


await browser.close();
console.log(api.join('\n'));
if (failures.length) {
  console.error(`browser smoke failed:\n  ${failures.join('\n  ')}`);
  process.exit(1);
}
console.log('browser smoke passed');
