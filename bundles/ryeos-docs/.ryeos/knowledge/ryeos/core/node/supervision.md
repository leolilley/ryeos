<!-- ryeos:signed:2026-12-24T22:11:05Z:822e870136cd751105ab207a25819a667aeb2ffaa8f1ae8b9196f6414f5e11d9:ed25519.DnKQvobX+HdF95mB811eN/I/w33Fv68/as3olBIXedarPJg9Wm6RMyC4ssh5IWDu8+wPtc7al5Q1TBq8y5soCQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/node
tags: [node, supervision, embedding, start, stop, status, restart, readiness]
version: "1.0.0"
description: >
  The steps an application that embeds a ryeos node takes to bring it up,
  know it is ready, and roll it over: init, start, the status read, and a
  planned restart as a stop followed by a start.
---

# Supervising a node from an application

An application that runs its own ryeos node needs four things from it: a node
that exists, a node that is up, a way to know it is ready, and a planned
rollover that does not lose work. Each is an ordinary lifecycle verb. There is
no `restart` verb and the application needs none.

## Bring up

```bash
ryeos init --node-profile standard --host-class local   # once, on a fresh app root
ryeos start                                              # returns when the node is ready
```

`ryeos init` is run once for an app root. `ryeos start` returns only after the node
reports `running`, so a script that runs the next command after it has a
ready node. A start on a node that is already running succeeds at once, so the
application may call it every time it launches. See
[Lifecycle verbs](cli/lifecycle.md) for the flags and for the supervised-host
form.

## Readiness

```bash
ryeos node status --json
```

The read is side-effect free. The node is ready exactly when the report says
`running`; a node that is not up makes the command fail. An application that
needs to wait runs it until it reports `running`. It does not read
`daemon.json`, which is only a hint and may be stale after a crash.

## Planned restart

```bash
ryeos stop --timeout-secs 60
ryeos start
```

A planned restart is a stop and then a start, in that order. The stop is
orderly: it closes new work, stops the listeners and lets the node settle.
`--force` is only for a node that does not stop within the wait. A worker run
that is held open when the node stops is not lost: the node records the run as
still going, and under the next start the same run goes on and ends once,
without a second turn. The application does not resubmit it.

That is not true of every run. A model call that was in flight when the node
stopped has an outcome nobody recorded; it is retried after the start only
when the directive, the route and the retry policy allow it, and otherwise the
run fails with `provider_attempt_outcome_unknown`. The rule is in
[Execution configuration](../../standard/execution-config.md); read it before
relying on a run to survive a rollover.

A node on a native-capacity issuance stops itself when its service window
ends (see the service window in [Lifecycle verbs](cli/lifecycle.md)); the
application's part of that rollover is the start.

The steps never use provider-environment names: the application does not set,
read or pass any of them to init, start, stop or status.

## Not covered here

Unlocking the node's secret store comes with the identity vault and is not one
of these steps yet. A secret stored with `ryeos vault set` is only stored.
