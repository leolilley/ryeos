// The client contract's conformance cases, run through the TypeScript client.
//
// `node conformance.ts <case>` reads one JSON object on standard input (the
// node's address and audience, the keys, the launch policies and the tools'
// refs), runs the named case against that node using only `ryeos_client`, and
// exits 0 when the case holds. A case is named as the contract page names it.
// It judges the case itself, from the status and fields the client returns,
// never from a message's wording. Node 22.18.0 or later; erasable syntax only.

import * as rc from "../.ryeos/tools/clients/typescript/lib/ryeos_client.ts";

const CHAIN_ID_UNKNOWN = "T-00000000-0000-0000-0000-00000000dead";

type Config = Record<string, any>;

function clientFor(cfg: Config, seedKey: string): rc.Client {
  return new rc.Client(cfg.base_url, cfg.audience, rc.keyFromSeed(Buffer.from(cfg[seedKey], "hex")));
}

function expect(condition: boolean, what: string): void {
  if (!condition) throw new Error(what);
}

/** The NodeError a call raises; the call must be refused. */
async function refused(call: () => Promise<unknown>): Promise<rc.NodeError> {
  try {
    await call();
  } catch (error) {
    if (error instanceof rc.NodeError) return error;
    throw error;
  }
  throw new Error("the node accepted a call it should have refused");
}

function replayBody(cfg: Config) {
  return {
    item_ref: "service:events/chain_replay",
    ref_bindings: {},
    parameters: { chain_root_id: CHAIN_ID_UNKNOWN },
    execution_policy: cfg.policy_projectless_wait,
  };
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

async function waitForStatus(client: rc.Client, threadId: string, wanted: string[], seconds = 90) {
  const deadline = Date.now() + seconds * 1000;
  for (;;) {
    const record = await client.thread(threadId);
    if (wanted.includes(record.thread.status)) return record;
    expect(Date.now() < deadline, `thread ${threadId} never reached ${wanted}`);
    await sleep(100);
  }
}

async function accept(client: rc.Client, cfg: Config, tool: string, launchId: string) {
  const answer = await client.launch(cfg[`${tool}_ref`], cfg.policy_accepted, {
    launchId,
    projectPath: cfg.project_path,
  });
  expect(typeof answer.thread_id === "string", "the answer names a thread");
  return answer;
}

async function errors_error_code_shape(cfg: Config) {
  const error = await refused(() => clientFor(cfg, "limited_seed").call("POST", "/execute", replayBody(cfg)));
  expect(error.status === 403, `status ${error.status}`);
  expect(error.kind === "missing_required_capability", `kind ${error.kind}`);
  expect(
    error.body.required_capability === "ryeos.execute.service.events/chain_replay",
    "required_capability",
  );
}

async function errors_code_shape(cfg: Config) {
  const error = await refused(() => clientFor(cfg, "operator_seed").call("POST", "/execute", replayBody(cfg)));
  expect(error.status === 404, `status ${error.status}`);
  expect(error.kind === "not_found", `kind ${error.kind}`);
  expect("code" in error.body, "the type is in `code`");
}

async function errors_status_only_shape(cfg: Config) {
  const client = clientFor(cfg, "limited_seed");
  const error = await refused(async () => {
    for await (const _frame of client.stream(`/chains/${CHAIN_ID_UNKNOWN}/events/stream`)) {
      // a refusal throws before any frame
    }
  });
  expect(error.status === 403, `status ${error.status}`);
  expect("error" in error.body, "has `error`");
  expect(!("error_code" in error.body) && !("code" in error.body), "no type field");
  expect(error.kind === null, "the type is the status alone");
}

async function u64_value_above_2_pow_53_round_trips_by_digits(cfg: Config) {
  const client = clientFor(cfg, "operator_seed");
  for (const digits of [9007199254740993n, 18446744073709551615n]) {
    const reply = await client.request("POST", "/execute", {
      item_ref: cfg.echo_ref,
      ref_bindings: {},
      project_path: cfg.project_path,
      parameters: { n: digits },
      execution_policy: cfg.policy_live_wait,
    });
    expect(reply.status === 200, `status ${reply.status}`);
    expect(reply.text.includes(String(digits)), `${digits} is not in the response digit for digit`);
  }
}

async function lost_ack_launch_status_names_the_accepted_launch(cfg: Config) {
  const client = clientFor(cfg, "operator_seed");
  const launchId = rc.newLaunchId();
  const answer = await accept(client, cfg, "quick", launchId);
  // The caller discards the answer and asks by the id it kept.
  const record = await client.launchStatus(launchId);
  expect(record.launch_id === launchId, "launch_id");
  expect(record.thread_id === answer.thread_id, "thread_id");
}

async function lost_ack_thread_record_readable_after_a_lost_final_read(cfg: Config) {
  const client = clientFor(cfg, "operator_seed");
  const answer = await accept(client, cfg, "quick", rc.newLaunchId());
  const first = await waitForStatus(client, answer.thread_id, ["completed"]);
  const again = await client.thread(answer.thread_id);
  expect(JSON.stringify(first.result) === JSON.stringify(again.result), "the same result on a second read");
  expect(first.result !== null && typeof first.result === "object", "the result is an object");
}

async function cancel_launch_is_cancelled_and_second_cancel_is_answered(cfg: Config) {
  const client = clientFor(cfg, "operator_seed");
  const launchId = rc.newLaunchId();
  const answer = await accept(client, cfg, "slow", launchId);
  await waitForStatus(client, answer.thread_id, ["running"]);
  await client.cancelLaunch(launchId);
  await waitForStatus(client, answer.thread_id, ["cancelled"]);
  const error = await refused(() => client.cancelLaunch(launchId));
  expect(error.status === 400, `status ${error.status}`);
  expect(error.kind === "method_invalid_arg", `kind ${error.kind}`);
}

async function frameIds(client: rc.Client, chain: string, after?: number): Promise<number[]> {
  const ids: number[] = [];
  for await (const frame of client.stream(`/chains/${chain}/events/stream`, {
    lastEventId: after,
    readTimeoutMs: 4000,
  })) {
    if (frame.id !== null) ids.push(frame.id);
  }
  return ids;
}

async function reconnect_resume_after_last_event_id(cfg: Config) {
  const client = clientFor(cfg, "operator_seed");
  const answer = await accept(client, cfg, "quick", rc.newLaunchId());
  const record = await waitForStatus(client, answer.thread_id, ["completed"]);
  const chain = record.thread.chain_root_id ?? answer.thread_id;
  const every = await frameIds(client, chain);
  expect(every.length >= 3, `the chain has at least three events: ${every}`);
  expect(every.every((id, i) => i === 0 || every[i - 1] < id), `ids rise: ${every}`);
  const cut = every[1];
  const resumed = await frameIds(client, chain, cut);
  expect(JSON.stringify(resumed) === JSON.stringify(every.slice(2)), `after ${cut}: ${resumed} vs ${every}`);
}

const CASES: Record<string, (cfg: Config) => Promise<void>> = {
  errors_error_code_shape,
  errors_code_shape,
  errors_status_only_shape,
  u64_value_above_2_pow_53_round_trips_by_digits,
  lost_ack_launch_status_names_the_accepted_launch,
  lost_ack_thread_record_readable_after_a_lost_final_read,
  cancel_launch_is_cancelled_and_second_cancel_is_answered,
  reconnect_resume_after_last_event_id,
};

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString("utf8");
}

const name = process.argv[2];
if (process.argv.length !== 3 || !(name in CASES)) {
  console.error(`usage: conformance.ts <case>; cases: ${Object.keys(CASES).join(", ")}`);
  process.exit(2);
}
await CASES[name](JSON.parse(await readStdin()));
console.log(`${name}: ok`);
