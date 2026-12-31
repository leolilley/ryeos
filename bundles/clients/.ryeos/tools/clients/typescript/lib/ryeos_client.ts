// ryeos:signed:2026-12-18T16:24:29Z:5ce6c403aafc2da521017b05535db96626458bca2ca779543c19203f12d79327:ed25519.94n2B1RIIPkTtOzefBr23XX+Mhtu2I4aQhEXAl/CeZ/5OUkQ6rhdOUDek5unkFt0gbXfKvqXYWFpWppnO9aDCg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
// A TypeScript client for a node's signed HTTP API: signed requests, typed
// errors, launch cancel, stream reconnect, lost-acknowledgement discovery and
// exact 64-bit integers. Not directly invokable: a library item, signed with the
// bundle.
//
// A client for a node's signed HTTP API. It has no dependency: signing is
// Node's own Ed25519 (`node:crypto`) and the rest is the platform's `fetch`.
//
// Node 22.18.0 or later: the file is run directly, with Node's type stripping,
// which that release turned on without a flag. Only syntax that stripping can
// erase is used here: no `enum`, no `namespace`, no parameter properties, no
// decorators. A later edit that adds one stops the file loading.
//
// Integers: an integer in a reply that a JavaScript number cannot hold exactly
// is returned as a `bigint`; every other number is a `number`. A field that
// grows past 2^53 therefore changes type, so a caller that reads a counter
// compares through `BigInt(value)`. The reader needs `JSON.parse`'s reviver
// `context.source` (present in this Node line) and fails when it is missing.
// A `bigint` in a request is written as its digits.

import { createHash, createPrivateKey, createPublicKey, randomBytes, sign } from "node:crypto";
import type { KeyObject } from "node:crypto";

export const REQUEST_SIGNING_DOMAIN = "ryeos-request-v1";

// --- signed requests ------------------------------------------------------

export function bodyDigest(body: Uint8Array): string {
  return createHash("sha256").update(body).digest("hex");
}

/** The request target with its query pairs sorted bytewise as (key, value). */
export function canonicalPathAndQuery(pathAndQuery: string): string {
  const cut = pathAndQuery.indexOf("?");
  if (cut < 0) return pathAndQuery;
  const path = pathAndQuery.slice(0, cut);
  const query = pathAndQuery.slice(cut + 1);
  if (query === "") return path;
  const pairs = query.split("&").map((pair): [string, string] => {
    const eq = pair.indexOf("=");
    return eq < 0 ? [pair, ""] : [pair.slice(0, eq), pair.slice(eq + 1)];
  });
  const bytes = (text: string) => Buffer.from(text, "utf8");
  pairs.sort(
    (a, b) => Buffer.compare(bytes(a[0]), bytes(b[0])) || Buffer.compare(bytes(a[1]), bytes(b[1])),
  );
  return `${path}?${pairs.map(([k, v]) => (v === "" ? k : `${k}=${v}`)).join("&")}`;
}

export function stringToSign(
  method: string,
  canonicalPath: string,
  digest: string,
  timestamp: string,
  nonce: string,
  audience: string,
): string {
  return [REQUEST_SIGNING_DOMAIN, method.toUpperCase(), canonicalPath, digest, timestamp, nonce, audience].join("\n");
}

export function contentHash(
  method: string,
  canonicalPath: string,
  digest: string,
  timestamp: string,
  nonce: string,
  audience: string,
): string {
  return createHash("sha256")
    .update(stringToSign(method, canonicalPath, digest, timestamp, nonce, audience))
    .digest("hex");
}

// The fixed prefix of a PKCS8 Ed25519 private key; the 32-byte seed follows.
const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

export function keyFromSeed(seed: Uint8Array): KeyObject {
  if (seed.length !== 32) throw new Error("an Ed25519 seed is 32 bytes");
  return createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
}

/** Full sha256 hex of the key's raw public bytes. */
export function fingerprint(key: KeyObject): string {
  const jwk = createPublicKey(key).export({ format: "jwk" });
  return createHash("sha256").update(Buffer.from(String(jwk.x), "base64url")).digest("hex");
}

export function signatureHeaders(
  key: KeyObject,
  method: string,
  pathAndQuery: string,
  body: Uint8Array,
  audience: string,
  fixed?: { timestamp: string; nonce: string },
): Record<string, string> {
  const timestamp = fixed?.timestamp ?? String(Math.floor(Date.now() / 1000));
  const nonce = fixed?.nonce ?? randomBytes(8).toString("hex");
  const digest = contentHash(
    method,
    canonicalPathAndQuery(pathAndQuery),
    bodyDigest(body),
    timestamp,
    nonce,
    audience,
  );
  return {
    "x-ryeos-key-id": `fp:${fingerprint(key)}`,
    "x-ryeos-timestamp": timestamp,
    "x-ryeos-nonce": nonce,
    "x-ryeos-signature": sign(null, Buffer.from(digest), key).toString("base64"),
  };
}

// --- exact integers -------------------------------------------------------

// This Node must hand a reviver each number's source text. If it does not, the
// client refuses to load: it could not keep a u64 exact, and a silent fallback
// to `number` would lose digits.
const REVIVER_GIVES_SOURCE: unknown = JSON.parse("1", (_key, v, context?: { source?: string }) =>
  typeof context?.source === "string" ? "source" : v,
);
if (REVIVER_GIVES_SOURCE !== "source") {
  throw new Error("this Node's JSON.parse gives no number source text; Node 22.18.0 or later is required");
}

/** Parse JSON, keeping an integer a number cannot hold exactly as a bigint. */
export function parseJson(text: string): unknown {
  return JSON.parse(text, (_key, v, context?: { source?: string }) => {
    if (typeof v === "number" && typeof context?.source === "string") {
      if (/^-?\d+$/.test(context.source) && !Number.isSafeInteger(v)) return BigInt(context.source);
    }
    return v;
  });
}

/** Write JSON, a bigint as its digits. */
export function stringifyJson(value: unknown): string {
  const marker = "\u0000big:";
  const text = JSON.stringify(value, (_key, v) => (typeof v === "bigint" ? `${marker}${v}` : v));
  return text.replace(new RegExp(`"${marker}(-?\\d+)"`, "g"), "$1");
}

// --- errors ---------------------------------------------------------------

/** The refusal's type in the contract's order: `error_code`, else `code`, else none. */
export function errorKind(body: unknown): string | null {
  if (body !== null && typeof body === "object") {
    const record = body as Record<string, unknown>;
    for (const field of ["error_code", "code"]) {
      if (typeof record[field] === "string") return record[field] as string;
    }
  }
  return null;
}

export class NodeError extends Error {
  status: number;
  body: any;
  text: string;
  kind: string | null;
  constructor(status: number, body: any, text: string) {
    const kind = errorKind(body);
    super(`HTTP ${status}${kind ? ` ${kind}` : ""}`);
    this.status = status;
    this.body = body;
    this.text = text;
    this.kind = kind;
  }
}

/** A submission whose answer never arrived: read `launchStatus(launchId)` before submitting again. */
export class AckLost extends Error {
  launchId: string;
  constructor(launchId: string, cause: unknown) {
    super(`no answer for launch ${launchId}: ${String(cause)}`);
    this.launchId = launchId;
  }
}

// --- the client -----------------------------------------------------------

export type Reply = { status: number; text: string };

export function replyJson(reply: Reply): any {
  return parseJson(reply.text);
}

export type Frame = { id: number | null; event: string | null; data: string };

export function newLaunchId(): string {
  return `L-${randomBytes(16).toString("hex")}`;
}

/** Server-sent-event frames from the lines of a stream. */
export function* parseFrames(lines: Iterable<string>): Generator<Frame> {
  let id: number | null = null;
  let event: string | null = null;
  let data: string[] = [];
  for (const raw of lines) {
    const line = raw.replace(/\r?\n$/, "");
    if (line === "") {
      if (data.length > 0 || event !== null || id !== null) yield { id, event, data: data.join("\n") };
      id = null;
      event = null;
      data = [];
    } else if (line.startsWith(":")) {
      continue;
    } else {
      const cut = line.indexOf(":");
      const name = cut < 0 ? line : line.slice(0, cut);
      let value = cut < 0 ? "" : line.slice(cut + 1);
      if (value.startsWith(" ")) value = value.slice(1);
      if (name === "id") id = /^-?\d+$/.test(value) ? Number(value) : null;
      else if (name === "event") event = value;
      else if (name === "data") data.push(value);
    }
  }
}

export class Client {
  baseUrl: string;
  audience: string;
  key: KeyObject;
  timeoutMs: number;
  constructor(baseUrl: string, audience: string, key: KeyObject, timeoutMs = 60_000) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.audience = audience;
    this.key = key;
    this.timeoutMs = timeoutMs;
  }

  private async open(
    method: string,
    path: string,
    body: Uint8Array,
    extra: Record<string, string>,
    signal: AbortSignal,
  ): Promise<Response> {
    const headers: Record<string, string> = {
      ...signatureHeaders(this.key, method, path, body, this.audience),
      ...extra,
    };
    if (method !== "GET") headers["content-type"] = "application/json";
    return fetch(this.baseUrl + path, {
      method,
      headers,
      body: method === "GET" ? undefined : body,
      signal,
    });
  }

  /** One signed request. A refusal is returned, not thrown: see `call`. */
  async request(method: string, path: string, body?: unknown): Promise<Reply> {
    const bytes = body === undefined ? new Uint8Array() : Buffer.from(stringifyJson(body));
    const response = await this.open(method, path, bytes, {}, AbortSignal.timeout(this.timeoutMs));
    return { status: response.status, text: await response.text() };
  }

  /** One signed request whose answer is JSON; a refusal throws `NodeError`. */
  async call(method: string, path: string, body?: unknown): Promise<any> {
    const reply = await this.request(method, path, body);
    if (reply.status >= 400) {
      let parsed: unknown = null;
      try {
        parsed = parseJson(reply.text);
      } catch {
        parsed = null;
      }
      throw new NodeError(reply.status, parsed, reply.text);
    }
    return reply.text === "" ? null : parseJson(reply.text);
  }

  /** Submit `/execute/launch` under a launch id the caller already holds. */
  async launch(
    itemRef: string,
    executionPolicy: unknown,
    opts: { launchId?: string; parameters?: unknown; projectPath?: string; refBindings?: unknown } = {},
  ): Promise<any> {
    const launchId = opts.launchId ?? newLaunchId();
    const body: Record<string, unknown> = {
      item_ref: itemRef,
      launch_id: launchId,
      ref_bindings: opts.refBindings ?? {},
      parameters: opts.parameters ?? {},
      execution_policy: executionPolicy,
    };
    if (opts.projectPath !== undefined) body.project_path = opts.projectPath;
    try {
      return await this.call("POST", "/execute/launch", body);
    } catch (error) {
      if (error instanceof NodeError) throw error;
      throw new AckLost(launchId, error);
    }
  }

  launchStatus(launchId: string): Promise<any> {
    return this.call("GET", `/launches/${launchId}`);
  }

  cancelLaunch(launchId: string): Promise<any> {
    return this.call("POST", `/launches/${launchId}/cancel`);
  }

  /** A thread's record; a read that fails in transport is retried, the run never resubmitted. */
  async thread(threadId: string, attempts = 3): Promise<any> {
    for (let attempt = 1; ; attempt++) {
      try {
        return await this.call("GET", `/threads/${threadId}`);
      } catch (error) {
        if (error instanceof NodeError || attempt >= attempts) throw error;
        await new Promise((resolve) => setTimeout(resolve, 200 * attempt));
      }
    }
  }

  /**
   * Frames of a live stream, resumed after `lastEventId` when given. With
   * `readTimeoutMs`, a stream quiet for that long ends the iteration (a caller
   * reading a bounded window); without it a quiet stream stays open.
   */
  async *stream(path: string, opts: { lastEventId?: number; readTimeoutMs?: number } = {}): AsyncGenerator<Frame> {
    const controller = new AbortController();
    const extra: Record<string, string> = {};
    if (opts.lastEventId !== undefined) extra["Last-Event-ID"] = String(opts.lastEventId);
    const response = await this.open("GET", path, new Uint8Array(), extra, controller.signal);
    if (response.status >= 400) {
      const text = await response.text();
      let parsed: unknown = null;
      try {
        parsed = parseJson(text);
      } catch {
        parsed = null;
      }
      throw new NodeError(response.status, parsed, text);
    }
    const reader = response.body!.getReader();
    const decoder = new TextDecoder();
    let pending = "";
    try {
      for (;;) {
        const chunk = await readWithin(reader, opts.readTimeoutMs);
        if (chunk === "timeout" || chunk.done) break;
        pending += decoder.decode(chunk.value, { stream: true });
        const lines: string[] = [];
        let cut: number;
        while ((cut = pending.indexOf("\n")) >= 0) {
          lines.push(pending.slice(0, cut + 1));
          pending = pending.slice(cut + 1);
        }
        yield* parseFrames(lines);
      }
    } finally {
      controller.abort();
    }
  }
}

async function readWithin(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  ms?: number,
): Promise<ReadableStreamReadResult<Uint8Array> | "timeout"> {
  if (ms === undefined) return reader.read();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<"timeout">((resolve) => {
    timer = setTimeout(() => resolve("timeout"), ms);
  });
  try {
    return await Promise.race([reader.read(), timeout]);
  } finally {
    clearTimeout(timer);
  }
}
