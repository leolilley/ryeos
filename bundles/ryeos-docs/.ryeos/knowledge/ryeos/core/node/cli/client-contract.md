<!-- ryeos:signed:2026-12-14T06:58:54Z:ba6f462503d42801502a0d3d9b544f0950a2609923e1407068f0db33d7defa8d:GtDp/627Wo7S3pgcugIHFO95me7068qx63E+XR9M4GifXwloI1B61l+LzsbnL6OLh1YgxuvzKKuNVHEVKk4yBA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/node/cli
tags: [reference, client, contract, errors, u64, reconnect]
version: "1.0.0"
description: >
  Reference: what any client of the node must do, in any language: typed errors, cancel, reconnect, lost-acknowledgement discovery and exact 64-bit integers. Each guarantee names the conformance case that checks it.
---

# The client contract

Part of the [CLI reference](../cli-reference.md).

This page is the language-neutral part of the client contract. A client in any
language, the CLI included, does the things below. Each guarantee names its
conformance case; the case names are the contract, and the Rust daemon tests
that run them are one implementation of the cases. A client reads only the
typed fields the wire carries: never a program's standard error and never the
wording of a message.

## Typed errors

A refusal carries its type in one of three shapes today. A client reads them in
this order and falls back to the HTTP status alone when none is present.

| Shape | Where it comes from | The type is |
|---|---|---|
| `{"error": "<text>", "error_code": "<code>"}` | route refusals that name a code (a node that is not ready, a contract violation) | `error_code` |
| `{"code": "<code>", ...}` | service answers (a chain that is not yours, or does not exist, is `404 {"code": "not_found"}`) | `code` |
| `{"error": "<text>"}` | refusals with only a status: `400`, `401`, `403`, `409`, `500` | none: the HTTP status |

A capability refusal is `403` with the first-listed shape's text form only: it
has no typed code on the wire, so a client treats `403` as "refused" and does
not parse its text. Naming the missing capability in a typed field is a
separate change; this page does not promise it.

Conformance cases: `errors/error_code_shape`, `errors/code_shape`,
`errors/status_only_shape`, `errors/capability_refusal_has_no_type_field`.

## Cancel

`POST /launches/{launch_id}/cancel` asks the node to stop a launch the caller
owns. Conformance case: `cancel/launch_is_cancelled_and_second_cancel_is_answered`.
The answer to a second cancel is stated here once the case fixes it.

## Reconnect

A live stream resumes with the `Last-Event-ID` header set to the last
`chain_seq` read. The frames after it follow, none repeated. See
[Usage and outcome events](events.md) for the frame fields and what a frame
without an id means. Conformance case: `reconnect/resume_after_last_event_id`.

## Lost-acknowledgement discovery

A caller of `/execute/launch` chooses and keeps its `launch_id` before it
submits. When the answer is lost, `GET /launches/{launch_id}` says whether the
node accepted it and names the thread. A streamed run whose final read of
`GET /threads/{thread_id}` fails after the terminal event has still finished:
the record is on the node and the caller reads it again; it does not run the
request again. Conformance cases: `lost_ack/launch_status_names_the_accepted_launch`,
`lost_ack/thread_record_readable_after_a_lost_final_read`.

The CLI states the second case in its exit status: see below.

## Exact 64-bit integers

The node writes a 64-bit unsigned integer as a JSON integer, never as a float.
A client reads integers into a 64-bit type, or an arbitrary-width integer where
it has none, and writes them back the same way. A client that parses numbers as
floats loses every value above 2^53. Conformance case:
`u64/value_above_2_pow_53_round_trips_by_digits`.

## The CLI's exit status for a lost final result

When a streamed run reaches its terminal event and the read of its final result
then fails, `ryeos` exits 76, not 1 and not 75. The run finished, so a program
that sees 76 reads the record (`ryeos thread tail <thread>`, or
`GET /threads/<thread>`) and does not run the command again, which a 75 would
invite. The full table is in the [CLI reference](../cli-reference.md#exit-statuses).
