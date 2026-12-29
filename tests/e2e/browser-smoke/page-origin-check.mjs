// Reads the node from pages served by two local servers on two ports (two
// origins), one of them listed in the signed ui_browser_sessions policy
// (page_origins) and one not, and quotes what the browser did.
//
//   node page-origin-check.mjs <node-origin> <none|listed> <listed-origin> <other-origin>
//
// `none`: the policy lists no page, so neither page can read /public-key and
// neither can send the signature headers. `listed`: the listed page reads
// /public-key and sends a request carrying the signature headers (which makes
// the browser send the pre-request first); the other page still cannot.
//
// Playwright resolves from PLAYWRIGHT_ROOT (a node_modules directory) when set,
// else from this directory.
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { createServer } from 'node:http';

const [nodeOrigin, expectation, listed, other] = process.argv.slice(2);
if (!nodeOrigin || !['none', 'listed'].includes(expectation) || !listed || !other) {
  console.error('usage: node page-origin-check.mjs <node-origin> <none|listed> <listed-origin> <other-origin>');
  process.exit(2);
}
const require = createRequire(join(process.env.PLAYWRIGHT_ROOT || import.meta.dirname, 'node_modules') + '/');
const { chromium } = require('@playwright/test');

const failures = [];
const servers = [];
async function serve(origin) {
  const url = new URL(origin);
  const server = createServer((_request, response) => {
    response.setHeader('content-type', 'text/html');
    response.end('<!doctype html><title>page</title>');
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(Number(url.port), url.hostname, resolve);
  });
  servers.push(server);
}
await serve(listed);
await serve(other);

const browser = await chromium.launch({
  args: ['--use-angle=swiftshader', '--enable-unsafe-swiftshader'],
});

// From a page at `pageOrigin`: one plain read of /public-key, then one read
// carrying the signature headers. Returns what the page itself saw.
async function fromPage(pageOrigin) {
  const page = await browser.newPage();
  const traffic = [];
  page.on('request', (r) => {
    if (r.url().startsWith(nodeOrigin)) traffic.push(`request ${r.method()} ${r.url()}`);
  });
  page.on('response', (r) => {
    if (r.url().startsWith(nodeOrigin)) {
      const h = r.headers();
      traffic.push(
        `response ${r.request().method()} ${r.status()} ${r.url()} allow-origin=${h['access-control-allow-origin']} allow-methods=${h['access-control-allow-methods']} allow-headers=${h['access-control-allow-headers']} max-age=${h['access-control-max-age']} vary=${h['vary']} allow-credentials=${h['access-control-allow-credentials']}`,
      );
    }
  });
  page.on('requestfailed', (r) => {
    if (r.url().startsWith(nodeOrigin)) traffic.push(`failed ${r.method()} ${r.url()} ${r.failure()?.errorText}`);
  });
  // The browser's own pre-request is not reported to the page's request
  // events; the protocol's network domain reports it.
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('Network.enable');
  cdp.on('Network.requestWillBeSent', (e) => {
    if (e.request.url.startsWith(nodeOrigin) && e.request.method === 'OPTIONS') {
      traffic.push(
        `preflight OPTIONS ${e.request.url} requested-method=${e.request.headers['Access-Control-Request-Method']} requested-headers=${e.request.headers['Access-Control-Request-Headers']} origin=${e.request.headers['Origin']}`,
      );
    }
  });
  cdp.on('Network.responseReceived', (e) => {
    if (e.response.url.startsWith(nodeOrigin) && e.response.requestHeaders?.['Access-Control-Request-Method']) {
      const h = e.response.headers;
      traffic.push(
        `preflight answered ${e.response.status} allow-origin=${h['access-control-allow-origin']} allow-methods=${h['access-control-allow-methods']} allow-headers=${h['access-control-allow-headers']} max-age=${h['access-control-max-age']} allow-credentials=${h['access-control-allow-credentials']}`,
      );
    }
  });
  await page.goto(`${pageOrigin}/`);
  const seen = await page.evaluate(async (node) => {
    const out = {};
    try {
      const r = await fetch(`${node}/public-key`);
      const body = await r.text();
      out.plain = { read: true, status: r.status, length: body.length };
    } catch (error) {
      out.plain = { read: false, error: String(error) };
    }
    try {
      const r = await fetch(`${node}/public-key`, {
        headers: {
          'x-ryeos-key-id': 'fp:browser-proof',
          'x-ryeos-timestamp': '1',
          'x-ryeos-nonce': 'browser-proof',
          'x-ryeos-signature': 'browser-proof',
        },
      });
      await r.text();
      out.signed = { read: true, status: r.status };
    } catch (error) {
      out.signed = { read: false, error: String(error) };
    }
    return out;
  }, nodeOrigin);
  await page.close();
  console.log(`page ${pageOrigin}: ${JSON.stringify(seen)}`);
  for (const line of traffic) console.log(`  ${line}`);
  return { seen, traffic };
}

const forListed = await fromPage(listed);
const forOther = await fromPage(other);

if (expectation === 'listed') {
  if (!forListed.seen.plain.read || forListed.seen.plain.status !== 200) {
    failures.push(`the listed page could not read /public-key: ${JSON.stringify(forListed.seen.plain)}`);
  }
  if (!forListed.seen.signed.read) {
    failures.push(`the listed page could not send the signature headers: ${JSON.stringify(forListed.seen.signed)}`);
  }
  // A cross-origin request with the signature headers cannot be answered to
  // the page unless the pre-request was accepted, so the signed read above is
  // the proof; the pre-request lines are quoted when the protocol reports them.
  if (!forListed.traffic.some((l) => l.includes(`allow-origin=${listed} `) || l.includes(`allow-origin=${listed}`))) {
    failures.push(`no answer named ${listed} as the allowed origin`);
  }
  if (forListed.traffic.some((l) => l.includes('allow-credentials=true'))) {
    failures.push('an answer allowed credentials');
  }
} else if (forListed.seen.plain.read || forListed.seen.signed.read) {
  failures.push(`the page at ${listed} read the node while no page was listed: ${JSON.stringify(forListed.seen)}`);
}
if (forOther.seen.plain.read || forOther.seen.signed.read) {
  failures.push(`the unlisted page at ${other} read the node: ${JSON.stringify(forOther.seen)}`);
}
if (forOther.traffic.some((l) => /allow-origin=[^u]/.test(l) || l.includes('allow-credentials=true'))) {
  failures.push(`an answer to ${other} carried a CORS allowance`);
}

await browser.close();
for (const server of servers) server.close();

if (failures.length) {
  for (const failure of failures) console.error(`FAIL: ${failure}`);
  process.exit(1);
}
console.log(`page origin check passed (${expectation})`);
