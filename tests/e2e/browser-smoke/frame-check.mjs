// Frames the UI from a page served by a second local server (another origin) and checks what the browser
// does with it.
//
//   node frame-check.mjs <node-origin> <blocked|framed> <framer-origin>
//
// `blocked`: the node lists no framer, so the frame never shows the shell and
// the page itself answers with `frame-ancestors 'none'` and `X-Frame-Options:
// DENY`. `framed`: the node lists the framer, so the frame shows the shell and
// the page answers with `frame-ancestors` naming it and no `X-Frame-Options`.
//
// Playwright resolves from PLAYWRIGHT_ROOT (a node_modules directory) when set,
// else from this directory.
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { createServer } from 'node:http';

const [nodeOrigin, expectation, framer] = process.argv.slice(2);
if (!nodeOrigin || !['blocked', 'framed'].includes(expectation) || !framer) {
  console.error('usage: node frame-check.mjs <node-origin> <blocked|framed> <framer-origin>');
  process.exit(2);
}
const require = createRequire(join(process.env.PLAYWRIGHT_ROOT || import.meta.dirname, 'node_modules') + '/');
const { chromium, request } = require('@playwright/test');

const failures = [];

// What the node itself says about the page.
const api = await request.newContext();
const answer = await api.get(`${nodeOrigin}/ui`);
const csp = answer.headers()['content-security-policy'] || '';
const frameOptions = answer.headers()['x-frame-options'];
if (answer.status() !== 200) failures.push(`GET /ui answered ${answer.status()}`);
if (expectation === 'blocked') {
  if (!csp.includes("frame-ancestors 'none'")) failures.push(`CSP lacks frame-ancestors 'none': ${csp}`);
  if (frameOptions !== 'DENY') failures.push(`X-Frame-Options is ${frameOptions}, not DENY`);
} else {
  if (!csp.includes(`frame-ancestors ${framer}`)) failures.push(`CSP does not name ${framer}: ${csp}`);
  if (frameOptions !== undefined) failures.push(`X-Frame-Options is ${frameOptions}, not absent`);
}

// What a browser does with it, on a page served from the framer's origin: a
// second local server, so the frame crosses origins as any other site's would.
const framerUrl = new URL(framer);
const framerServer = createServer((_request, response) => {
  response.setHeader('content-type', 'text/html');
  response.end(`<!doctype html><iframe id="ui" src="${nodeOrigin}/ui" width="800" height="600"></iframe>`);
});
await new Promise((resolve, reject) => {
  framerServer.once('error', reject);
  framerServer.listen(Number(framerUrl.port), framerUrl.hostname, resolve);
});
const browser = await chromium.launch({
  args: ['--use-angle=swiftshader', '--enable-unsafe-swiftshader'],
});
const page = await browser.newPage();
let blockedByResponse = false;
page.on('console', (message) => {
  console.log(`console ${message.type()}: ${message.text()}`);
  if (message.text().includes('frame-ancestors')) blockedByResponse = true;
});
page.on('requestfailed', (failed) => {
  const reason = failed.failure()?.errorText;
  console.log(`request failed: ${failed.url()} ${reason}`);
  if (failed.url().startsWith(`${nodeOrigin}/ui`) && reason === 'net::ERR_BLOCKED_BY_RESPONSE') {
    blockedByResponse = true;
  }
});
await page.goto(`${framer}/`);
await page.waitForTimeout(5000);
const frame = page.frames().find((candidate) => candidate !== page.mainFrame());
const frameUrl = frame ? frame.url() : '(no frame)';
const shell = frame
  ? await frame.evaluate(() => document.querySelectorAll('script[src]').length > 0).catch(() => false)
  : false;
console.log(`frame url: ${frameUrl}; shell scripts present: ${shell}`);
if (expectation === 'blocked') {
  if (shell || frameUrl.startsWith(`${nodeOrigin}/ui`)) failures.push(`the frame showed the shell: ${frameUrl}`);
  if (!blockedByResponse) {
    failures.push('the browser did not report the frame as blocked by the response (ERR_BLOCKED_BY_RESPONSE or a frame-ancestors console violation)');
  }
} else if (!shell || !frameUrl.startsWith(`${nodeOrigin}/ui`)) {
  failures.push(`the frame did not show the shell: ${frameUrl}`);
}
await browser.close();
framerServer.close();
await api.dispose();

if (failures.length) {
  for (const failure of failures) console.error(`FAIL: ${failure}`);
  process.exit(1);
}
console.log(`frame check passed (${expectation})`);
