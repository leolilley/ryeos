import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import * as rc from "../.ryeos/tools/clients/typescript/lib/ryeos_client.ts";

const VECTORS_URL = new URL(
  "../../../crates/support/ryeos-request-signing/tests/vectors/request_signing.json",
  import.meta.url,
);
const VECTORS = JSON.parse(readFileSync(fileURLToPath(VECTORS_URL), "utf8"));

test("every signing vector reproduces", () => {
  const key = rc.keyFromSeed(Buffer.alloc(32, VECTORS.signing_key_seed_byte));
  assert.ok(VECTORS.vectors.length > 0);
  for (const v of VECTORS.vectors) {
    const canon = rc.canonicalPathAndQuery(v.path_and_query);
    assert.equal(canon, v.canonical_path, v.name);
    const digest = rc.bodyDigest(Buffer.from(v.body));
    assert.equal(digest, v.body_digest, v.name);
    const ts = String(v.timestamp);
    assert.equal(rc.stringToSign(v.method, canon, digest, ts, v.nonce, v.audience), v.string_to_sign, v.name);
    assert.equal(rc.contentHash(v.method, canon, digest, ts, v.nonce, v.audience), v.content_hash, v.name);
    const headers = rc.signatureHeaders(key, v.method, v.path_and_query, Buffer.from(v.body), v.audience, {
      timestamp: ts,
      nonce: v.nonce,
    });
    assert.equal(headers["x-ryeos-signature"], v.signature, v.name);
  }
});

test("the type of a refusal is error_code, then code, then none", () => {
  assert.equal(rc.errorKind({ error: "x", error_code: "a", code: "b" }), "a");
  assert.equal(rc.errorKind({ code: "not_found" }), "not_found");
  assert.equal(rc.errorKind({ error: "text only" }), null);
  assert.equal(rc.errorKind(null), null);
  const refusal = new rc.NodeError(403, { error: "t" }, "{}");
  assert.equal(refusal.kind, null);
  assert.equal(refusal.status, 403);
});

test("a u64 above 2^53 is a bigint, never a number", () => {
  const parsed: any = rc.parseJson('{"a": 9007199254740993, "b": 18446744073709551615, "c": [9007199254740993], "small": 5}');
  assert.equal(typeof parsed.a, "bigint");
  assert.equal(parsed.a, 9007199254740993n);
  assert.equal(typeof parsed.b, "bigint");
  assert.equal(parsed.b, 18446744073709551615n);
  assert.equal(typeof parsed.c[0], "bigint");
  assert.equal(typeof parsed.small, "number");
  assert.equal(parsed.small, 5);
});

test("a bigint is written by its digits", () => {
  const text = rc.stringifyJson({ n: 9007199254740993n, m: 18446744073709551615n, s: "x" });
  assert.ok(text.includes("9007199254740993"), text);
  assert.ok(text.includes("18446744073709551615"), text);
  assert.ok(!text.includes('"9007199254740993"'), text);
});

test("frames carry their ids, and a frame without one has none", () => {
  const lines = [
    "event: stream_started\n", "data: {}\n", "\n",
    "id: 4\n", "event: x\n", 'data: {"a":1}\n', "\n",
    ": keepalive\n", "\n",
    "id: 5\n", "data: y\n", "\n",
  ];
  const frames = [...rc.parseFrames(lines)];
  assert.deepEqual(frames.map((f) => f.id), [null, 4, 5]);
  assert.equal(frames[1].data, '{"a":1}');
});

test("launch ids are fresh and well formed", () => {
  const a = rc.newLaunchId();
  assert.notEqual(a, rc.newLaunchId());
  assert.match(a, /^L-[0-9a-f]{32}$/);
});

test("a u64 in a node reply is a bigint through call", async () => {
  const server = createServer((_req, res) => {
    const body = '{"a": 9007199254740993, "b": 18446744073709551615, "nested": {"c": [9007199254740993]}}';
    res.writeHead(200, { "content-type": "application/json" });
    res.end(body);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const port = (server.address() as any).port;
    const node = new rc.Client(`http://127.0.0.1:${port}`, "fp:x", rc.keyFromSeed(Buffer.alloc(32, 1)));
    const got = await node.call("GET", "/n");
    assert.equal(typeof got.a, "bigint");
    assert.equal(got.a, 9007199254740993n);
    assert.equal(got.b, 18446744073709551615n);
    assert.equal(got.nested.c[0], 9007199254740993n);
  } finally {
    server.close();
  }
});

test("a stream quiet past its read timeout ends the window", async () => {
  const server = createServer((_req, res) => {
    res.writeHead(200, { "content-type": "text/event-stream" });
    res.write("id: 7\nevent: x\ndata: {}\n\n");
    setTimeout(() => res.end(), 1500);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const port = (server.address() as any).port;
    const node = new rc.Client(`http://127.0.0.1:${port}`, "fp:x", rc.keyFromSeed(Buffer.alloc(32, 1)));
    const seen: Array<number | null> = [];
    const started = Date.now();
    for await (const frame of node.stream("/s", { readTimeoutMs: 300 })) seen.push(frame.id);
    assert.deepEqual(seen, [7]);
    assert.ok(Date.now() - started < 1400, "the window ended at the timeout, not at the stream's end");
  } finally {
    server.closeAllConnections();
    server.close();
  }
});
