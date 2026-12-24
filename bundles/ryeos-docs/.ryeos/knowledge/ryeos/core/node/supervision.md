<!-- ryeos:signed:2026-12-24T21:55:11Z:b8c5a755dbe3105b13d1132c8993c8bba79fc050891fc12e976f3f7178fbdad6:ed25519.HjGDsSmV89Qx1TEoaCjoMWAkSeVQqoS7k6lEDIcMsm5JWWDuzn9SE58jPhikkxCnKKDOU2yxMCBPSV2BLWgPDQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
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
`running`. Anything else is not ready: exit status 69 means initialized and not
running, 75 means the node is starting or not answering (try again). An
application that needs to wait polls this read; it does not read `daemon.json`,
which is only a hint and may be stale after a crash.

## Planned restart

```bash
ryeos stop --timeout-secs 60
ryeos start
```

A planned restart is a stop and then a start, in that order, with the status
read between them if the application wants to see the node go down. The stop
is orderly: it closes new work, stops the listeners and lets the node settle.
`--force` is only for a node that does not stop within the wait. A run that is
still in flight when the node stops is still there when it is started again and
carries on to its end; the application does not resubmit it. The stop and start
steps are the whole procedure, and a native-capacity node's own planned
rollover (see `ryeos node status`) is the same pair.

The steps never use provider-environment names: the application does not set,
read or pass any of them to init, start, stop or status.

## Not covered here

Unlocking the node's secret store after a start is a separate step and is not
part of these. A secret stored with `ryeos vault set` is only stored; it is not
unlocked by it.
