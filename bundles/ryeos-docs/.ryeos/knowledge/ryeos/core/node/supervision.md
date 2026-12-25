<!-- ryeos:signed:2026-12-25T05:46:30Z:49c69bd3593b7e1fd74b7f27fbea2bddc57ab615d28da412653df788db82353e:ed25519.XvBfKTzJgAQ7dARN4NMt+Om2I6FhRFNc5vhY5GmUaHFwmb1ERL3mWVT9qHJp9KPUk/kKFArXQ5Qr7ClGtZEyDg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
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
`--force` is only for a node that does not stop within the wait.

What happens to a run depends on where it is at the stop:

- A run that is between steps, waiting with no worker turn open, is kept. The
  node records it as still going, and under the next start the same run
  resumes from the state it had: the steps that finished do not run again and
  the run completes. The application does not resubmit it.
- A turn in flight at the stop is cut. For a local worker the turn is
  abandoned under the next start and the run ends cancelled; no turn is run
  twice. The application resubmits the work if it wants it.
- A model call in flight at the stop has an outcome nobody recorded. It is
  retried after the start only when the directive, the route and the retry
  policy allow it, and otherwise the run fails with
  `provider_attempt_outcome_unknown`. The rule is in
  [Execution configuration](../../standard/execution-config.md).

A node on a native-capacity issuance stops itself when its service window
ends (see the service window in [Lifecycle verbs](cli/lifecycle.md)); the
application's part of that rollover is the start.

The steps never use provider-environment names: the application does not set,
read or pass any of them to init, start, stop or status.

## A refused start

A planned stop can, today, leave the next start refused. A node that stopped
itself because something it could not settle was left behind records a restart
inhibition, and `ryeos start` then refuses with a message like this:

```text
start refused: this node stopped itself at <time> with `<reason>` and must not
be restarted automatically; inspect `ryeos node doctor`, resolve the cause,
then run `ryeos node allow-restart` to permit the next start
restart inhibition record: <app root>/.ryeos/state/restart-inhibited.json
```

The command exits non-zero, and the record names the reason. The application
does not loop on `ryeos start` and does not run `ryeos node allow-restart`
itself. It shows a person the message and waits.

One reason is a known fault. A `ryeos stop` with a worker turn open, on a busy
host, has been seen to end with `native_custody_unresolved`: the node could not
settle everything it held before it exited, and `ryeos stop` still reported
the node stopped. For that reason `ryeos node doctor` shows only the record, not
what was left unsettled, so a person has nothing to resolve. `ryeos node
allow-restart` clears the record; it checks nothing about what was left, and
that a node starts soundly after it has not been fully proved. On a CI
runner, in trials where the start was refused for this reason, `ryeos node
allow-restart` followed by `ryeos start` started the node, and the run's record
afterwards was the one the case above expects (one end, no turn or step run
twice). Whether the node's capacity ledger settles after such a recovery
was not checked. Treat a refusal with this reason as a fault to report; a
person may clear it and start only knowing that.

## Not covered here

Unlocking the node's secret store comes with the identity vault and is not one
of these steps yet. A secret stored with `ryeos vault set` is only stored.
